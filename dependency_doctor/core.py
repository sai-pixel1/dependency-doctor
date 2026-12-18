"""Core logic: parsing, a curated knowledge base, and the two agent modes.

Design point (the thing Sentry traces make visible):
- naive mode: one LLM call per package, full file context every time.
- smart mode: deterministic tools first (parse + KB lookup), then ONE LLM
  synthesis call for the flagged packages only.
Same answer quality, far fewer model calls / tokens. The --json-stats line
quantifies it; Sentry Agent Tracing shows it per-span.
"""
from __future__ import annotations

import os
import re
import time
from dataclasses import dataclass, field

# ---------------------------------------------------------------- parsing

_REQ_RE = re.compile(
    r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*"
    r"(==|>=|<=|~=|!=|>|<)?\s*([A-Za-z0-9.!+*-]+)?"
)


@dataclass
class Requirement:
    name: str
    specifier: str = ""
    version: str = ""

    @property
    def key(self) -> str:
        return self.name.lower().replace("_", "-")


def parse_requirements(text: str) -> list[Requirement]:
    out: list[Requirement] = []
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()
        if not line or line.startswith("-"):
            continue
        m = _REQ_RE.match(line)
        if m:
            out.append(Requirement(m.group(1), m.group(2) or "", m.group(3) or ""))
    return out


def version_tuple(v: str) -> tuple[int, ...]:
    parts = []
    for chunk in re.split(r"[.!+*-]", v):
        if chunk.isdigit():
            parts.append(int(chunk))
        else:
            break
    return tuple(parts) or (0,)


# ---------------------------------------------------------- knowledge base
# Curated, conservative: only well-known upgrade hazards. `below` = versions
# strictly below this are flagged. This is a demo KB, not a vuln database --
# the README says so, and the agent is told not to invent CVEs beyond it.

@dataclass
class Finding:
    package: str
    pinned: str
    severity: str  # urgent | high | medium | ok | unknown
    headline: str
    detail: str
    upgrade_to: str = ""


KB: dict[str, dict] = {
    "jinja2": dict(
        below=(3, 1, 6), severity="urgent", upgrade_to=">=3.1.6",
        headline="Template sandbox-escape fixes landed after this pin",
        detail=("Jinja2 3.1.3-3.1.6 shipped a series of sandbox-escape and "
                "escaping fixes (xmlattr key filtering, str.format / attr "
                "filter escapes, filename handling). If you render any "
                "user-influenced templates, an old Jinja2 is the classic "
                "SSTI-to-RCE path. It is also a leaf dependency: upgrading "
                "rarely breaks app code, so cost-of-fix is tiny vs risk."),
    ),
    "werkzeug": dict(
        below=(3, 0, 3), severity="high", upgrade_to=">=3.0.3",
        headline="Debugger / multipart parsing fixes after this pin",
        detail=("Old Werkzeug pins predate fixes around the interactive "
                "debugger and multipart form parsing (DoS). Upgrade together "
                "with Flask, they move in lockstep."),
    ),
    "flask": dict(
        below=(3, 0, 0), severity="medium", upgrade_to=">=3.0",
        headline="Flask 2.2 is EOL-era; 3.x drops old Python/itsdangerous",
        detail="Plan a Flask 3 upgrade with Werkzeug; mostly mechanical."),
    "pydantic": dict(
        below=(2, 0, 0), severity="high", upgrade_to="2.x (migration)",
        headline="Pydantic v1 -> v2 is a breaking migration, not a bump",
        detail=("v2 rewrote the core in Rust and changed APIs: "
                "BaseSettings moved to pydantic-settings, .dict()/.json() "
                "became .model_dump()/.model_dump_json(), validators became "
                "field_validator/model_validator, strictness and coercion "
                "rules changed, and FastAPI <0.100 does not support v2. "
                "Budget real migration time and run the codemod "
                "(bump-pydantic)."),
    ),
    "fastapi": dict(
        below=(0, 100, 0), severity="medium", upgrade_to=">=0.110",
        headline="Pre-0.100 FastAPI pins pydantic v1",
        detail="FastAPI >=0.100 is required for pydantic v2 support."),
    "starlette": dict(
        below=(0, 27, 0), severity="medium", upgrade_to="via FastAPI",
        headline="Old Starlette; upgrade via FastAPI pin",
        detail="Let FastAPI choose the Starlette version."),
    "sqlalchemy": dict(
        below=(2, 0, 0), severity="medium", upgrade_to="2.x (migration)",
        headline="SQLAlchemy 1.4 -> 2.0 changes query/session idioms",
        detail="1.4 was the bridge release; 2.0 removes legacy Query patterns."),
    "requests": dict(
        below=(2, 31, 0), severity="medium", upgrade_to=">=2.32",
        headline="Old requests/urllib3 pair",
        detail="Upgrade requests and urllib3 together; proxy/auth fixes."),
    "urllib3": dict(
        below=(2, 0, 0), severity="high", upgrade_to=">=2.2",
        headline="urllib3 1.x is EOL",
        detail="1.26.x no longer gets fixes; 2.x needs requests >=2.29-ish."),
    "cryptography": dict(
        below=(42, 0, 0), severity="high", upgrade_to=">=42",
        headline="Old cryptography bundles an old OpenSSL",
        detail=("cryptography wheels bundle OpenSSL; staying on 39.x means "
                "missing years of TLS/crypto fixes. Usually a drop-in bump."),
    ),
    "pillow": dict(
        below=(10, 0, 0), severity="high", upgrade_to=">=10.3",
        headline="Pillow image-parsing CVEs fixed after 9.x",
        detail=("If you process untrusted images, old Pillow is a steady "
                "source of buffer-overflow CVEs in decoders."),
    ),
    "pyyaml": dict(
        below=(6, 0, 1), severity="medium", upgrade_to=">=6.0.1",
        headline="PyYAML 6.0 build/install issues; always safe_load",
        detail="Bump it, and grep for yaml.load without SafeLoader."),
    "uvicorn": dict(
        below=(0, 23, 0), severity="medium", upgrade_to=">=0.29",
        headline="Old uvicorn",
        detail="Routine bump; check h11/websockets pairing."),
    "python-multipart": dict(
        below=(0, 0, 7), severity="high", upgrade_to=">=0.0.9",
        headline="Multipart parsing DoS fixes after 0.0.6",
        detail="Upload endpoints are exposed surface; keep this current."),
}

SEVERITY_RANK = {"urgent": 0, "high": 1, "medium": 2, "ok": 3, "unknown": 4}


def lookup(req: Requirement) -> Finding:
    entry = KB.get(req.key)
    if entry is None:
        return Finding(req.name, req.version, "unknown",
                       "Not in the demo knowledge base",
                       "No curated guidance; check the project's changelog.")
    if req.version and version_tuple(req.version) < entry["below"]:
        return Finding(req.name, req.version, entry["severity"],
                       entry["headline"], entry["detail"], entry["upgrade_to"])
    return Finding(req.name, req.version, "ok", "Pin looks current enough",
                   "No curated hazard for this version.")


def triage(reqs: list[Requirement]) -> list[Finding]:
    return sorted((lookup(r) for r in reqs),
                  key=lambda f: SEVERITY_RANK[f.severity])


# ------------------------------------------------------------------- stats

@dataclass
class Stats:
    mode: str
    packages: int = 0
    llm_calls: int = 0
    tool_calls: int = 0
    input_tokens: int = 0
    output_tokens: int = 0
    latency_ms: int = 0
    model: str = "mock"
    provider: str = "mock"
    mock: bool = True
    tokens_estimated: bool = True

    def line(self) -> str:
        import json
        return "--- " + json.dumps(self.__dict__, sort_keys=True)


def estimate_tokens(text: str) -> int:
    return max(1, len(text) // 4)


# --------------------------------------------------------------- LLM layer

# Free, no-card defaults (checked 2026-12-18): Groq Free plan and
# OpenRouter :free models need no payment method. Cerebras is supported
# for completeness but its trial now requires a payment method, so it is
# NOT a no-card route. Gemini kept for anyone with AI Studio free tier.
PROVIDERS = {
    "groq": dict(env="GROQ_API_KEY", model_env="GROQ_MODEL",
                 base_url="https://api.groq.com/openai/v1",
                 default_model="openai/gpt-oss-20b"),
    "openrouter": dict(env="OPENROUTER_API_KEY", model_env="OPENROUTER_MODEL",
                       base_url="https://openrouter.ai/api/v1",
                       default_model="openrouter/free"),
    "cerebras": dict(env="CEREBRAS_API_KEY", model_env="CEREBRAS_MODEL",
                     base_url="https://api.cerebras.ai/v1",
                     default_model="gpt-oss-120b"),
    "gemini": dict(env="GEMINI_API_KEY", model_env="GEMINI_MODEL",
                   base_url=None, default_model="gemini-2.5-flash"),
    # Any other OpenAI-compatible endpoint: LLM_BASE_URL + LLM_API_KEY + LLM_MODEL
    "openai-compatible": dict(env="LLM_API_KEY", model_env="LLM_MODEL",
                              base_url=None, default_model=""),
}
_AUTO_ORDER = ["groq", "openrouter", "cerebras", "gemini", "openai-compatible"]


class LLM:
    """Provider switch via LLM_PROVIDER, else auto-detect by API key present.

    groq/openrouter/cerebras/openai-compatible use the OpenAI SDK with a
    custom base_url, so Sentry's OpenAIIntegration traces them. Gemini
    uses google-genai + GoogleGenAIIntegration. No key = labelled mock.
    """

    def __init__(self, provider: str | None = None, client=None) -> None:
        provider = (provider or os.environ.get("LLM_PROVIDER", "")).lower().strip()
        if provider in ("", "auto"):
            provider = next((n for n in _AUTO_ORDER
                             if os.environ.get(PROVIDERS[n]["env"])), "mock")
        if provider == "mock":
            self.provider, self.api_key, self.model = "mock", "", "mock"
            self.base_url, self.mock, self._client = None, True, client
            return
        if provider not in PROVIDERS:
            raise ValueError(f"unknown LLM_PROVIDER {provider!r}; "
                             f"choose {sorted(PROVIDERS)} or mock")
        cfg = PROVIDERS[provider]
        self.provider = provider
        self.api_key = os.environ.get(cfg["env"], "")
        self.model = os.environ.get(cfg["model_env"], "") or cfg["default_model"]
        self.base_url = (os.environ.get("LLM_BASE_URL", "") or cfg["base_url"])
        self.mock = not self.api_key
        self._client = client
        if self.mock:
            self.provider, self.model = "mock", "mock"

    def call(self, prompt: str, stats: Stats, tracer) -> str:
        stats.llm_calls += 1
        with tracer.span("gen_ai.request", f"chat {self.model}",
                         {"gen_ai.request.model": self.model,
                          "gen_ai.system": self.provider}):
            if self.mock:
                text = self._mock_reply(prompt)
                stats.input_tokens += estimate_tokens(prompt)
                stats.output_tokens += estimate_tokens(text)
                return text
            if self.provider == "gemini":
                return self._gemini(prompt, stats)
            return self._openai_compatible(prompt, stats)

    def _openai_compatible(self, prompt: str, stats: Stats) -> str:
        if self._client is None:
            from openai import OpenAI  # optional dep, lazily imported
            self._client = OpenAI(api_key=self.api_key, base_url=self.base_url)
        resp = self._client.chat.completions.create(
            model=self.model,
            messages=[{"role": "user", "content": prompt}])
        text = resp.choices[0].message.content or ""
        usage = getattr(resp, "usage", None)
        if usage is not None:
            stats.input_tokens += getattr(usage, "prompt_tokens", 0) or 0
            stats.output_tokens += getattr(usage, "completion_tokens", 0) or 0
            stats.tokens_estimated = False
        else:
            stats.input_tokens += estimate_tokens(prompt)
            stats.output_tokens += estimate_tokens(text)
        return text

    def _gemini(self, prompt: str, stats: Stats) -> str:
        if self._client is None:
            from google import genai
            self._client = genai.Client(api_key=self.api_key)
        resp = self._client.models.generate_content(
            model=self.model, contents=prompt)
        usage = getattr(resp, "usage_metadata", None)
        if usage is not None:
            stats.input_tokens += getattr(usage, "prompt_token_count", 0) or 0
            stats.output_tokens += getattr(usage, "candidates_token_count", 0) or 0
            stats.tokens_estimated = False
        else:
            stats.input_tokens += estimate_tokens(prompt)
            stats.output_tokens += estimate_tokens(resp.text or "")
        return resp.text or ""

    @staticmethod
    def _mock_reply(prompt: str) -> str:
        return ("[mock LLM reply -- set GROQ_API_KEY (free, no card) or "
                "OPENROUTER_API_KEY for a real model call]\n"
                "Synthesis based only on the tool findings above; see the "
                "ranked list. Urgent/high items first, breaking migrations "
                "(pydantic v2, SQLAlchemy 2) scheduled separately from "
                "drop-in security bumps.")


# ------------------------------------------------------------------- agent

@dataclass
class Report:
    findings: list[Finding]
    synthesis: str
    stats: Stats


def _findings_text(findings: list[Finding]) -> str:
    return "\n".join(
        f"- [{f.severity}] {f.package}=={f.pinned}: {f.headline}. {f.detail}"
        for f in findings)


def run_agent(text: str, mode: str, llm: LLM, tracer) -> Report:
    stats = Stats(mode=mode, model=llm.model, provider=llm.provider,
                  mock=llm.mock)
    start = time.time()
    with tracer.span("gen_ai.invoke_agent", "invoke_agent dependency-doctor",
                     {"gen_ai.agent.name": "dependency-doctor"}):
        with tracer.span("gen_ai.execute_tool", "execute_tool parse_requirements",
                         {"gen_ai.tool.name": "parse_requirements"}):
            reqs = parse_requirements(text)
        stats.tool_calls += 1
        stats.packages = len(reqs)

        if mode == "naive":
            # Anti-pattern on purpose: full context, one call per package.
            replies = []
            for req in reqs:
                prompt = (f"You are a dependency expert. Full requirements:\n"
                          f"{text}\n\nAssess only {req.name}=={req.version}: "
                          f"risk, urgency, upgrade path. Be brief.")
                replies.append(llm.call(prompt, stats, tracer))
            findings = triage(reqs)  # for display only; agent didn't use tools
            synthesis = "\n\n".join(replies)
        else:
            with tracer.span("gen_ai.execute_tool", "execute_tool kb_lookup",
                             {"gen_ai.tool.name": "kb_lookup"}):
                findings = triage(reqs)
            stats.tool_calls += 1
            flagged = [f for f in findings if f.severity in
                       ("urgent", "high", "medium")]
            prompt = (
                "You are Dependency Doctor. Using ONLY these tool findings "
                "(do not invent CVEs), write a short upgrade plan: drop-in "
                "security bumps first, breaking migrations separately, "
                "order by risk/effort.\n\n" + _findings_text(flagged))
            synthesis = llm.call(prompt, stats, tracer)
    stats.latency_ms = int((time.time() - start) * 1000)
    return Report(findings, synthesis, stats)


def answer_question(question: str, text: str, llm: LLM, tracer) -> tuple[str, Stats]:
    stats = Stats(mode="chat", model=llm.model, provider=llm.provider,
                  mock=llm.mock)
    start = time.time()
    q = question.lower()
    with tracer.span("gen_ai.invoke_agent", "invoke_agent dependency-doctor",
                     {"gen_ai.agent.name": "dependency-doctor"}):
        with tracer.span("gen_ai.execute_tool", "execute_tool kb_lookup",
                         {"gen_ai.tool.name": "kb_lookup"}):
            findings = triage(parse_requirements(text))
        stats.tool_calls += 1
        stats.packages = len(findings)
        relevant = [f for f in findings if f.package.lower() in q]
        if "pydantic" in q:
            relevant = [f for f in findings
                        if f.package.lower() in ("pydantic", "fastapi")]
        context = _findings_text(relevant or findings)
        if llm.mock:
            # Deterministic, KB-grounded answer; no fake model call counted
            # as real -- stats.mock stays True and tokens are estimates.
            stats.llm_calls += 1
            stats.input_tokens += estimate_tokens(question + context)
            body = "\n".join(f"{f.package}=={f.pinned} [{f.severity}]: "
                             f"{f.headline}. {f.detail}" for f in
                             (relevant or findings))
            answer = ("[mock mode -- answer composed from tool findings, "
                      "set GROQ_API_KEY for a real model]\n" + body)
            stats.output_tokens += estimate_tokens(answer)
        else:
            answer = llm.call(
                "Answer using ONLY these findings, do not invent CVEs.\n\n"
                f"{context}\n\nQuestion: {question}", stats, tracer)
    stats.latency_ms = int((time.time() - start) * 1000)
    return answer, stats
