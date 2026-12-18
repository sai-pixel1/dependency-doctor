import json
from pathlib import Path

from dependency_doctor.core import (LLM, answer_question, parse_requirements,
                                    run_agent, triage, version_tuple)
from dependency_doctor.tracing import Tracer

EXAMPLE = (Path(__file__).parent.parent / "examples"
           / "requirements-old.txt").read_text()


def test_parse():
    reqs = parse_requirements(EXAMPLE)
    assert len(reqs) == 14
    jinja = next(r for r in reqs if r.key == "jinja2")
    assert jinja.version == "3.1.2"
    assert parse_requirements("# comment\n-r other.txt\n\nflask>=3\n")[0].name == "flask"


def test_version_tuple():
    assert version_tuple("3.1.2") < version_tuple("3.1.6")
    assert version_tuple("1.10.13") < version_tuple("2.0")


def test_triage_flags_jinja_urgent_first():
    findings = triage(parse_requirements(EXAMPLE))
    assert findings[0].package == "Jinja2"
    assert findings[0].severity == "urgent"
    pyd = next(f for f in findings if f.package == "pydantic")
    assert pyd.severity == "high" and "breaking" in pyd.headline


def test_naive_uses_one_call_per_package_smart_uses_one(monkeypatch):
    for k in ("GEMINI_API_KEY","GROQ_API_KEY","OPENROUTER_API_KEY","CEREBRAS_API_KEY","LLM_API_KEY","LLM_PROVIDER"): monkeypatch.delenv(k, raising=False)
    monkeypatch.delenv("SENTRY_DSN", raising=False)
    naive = run_agent(EXAMPLE, "naive", LLM(), Tracer())
    smart = run_agent(EXAMPLE, "smart", LLM(), Tracer())
    assert naive.stats.llm_calls == naive.stats.packages == 14
    assert smart.stats.llm_calls == 1
    assert smart.stats.tool_calls == 2
    assert smart.stats.input_tokens < naive.stats.input_tokens
    assert smart.stats.mock is True


def test_stats_line_is_json():
    report = run_agent(EXAMPLE, "smart", LLM(), Tracer())
    line = report.stats.line()
    assert line.startswith("--- ")
    data = json.loads(line[4:])
    assert data["mode"] == "smart" and data["llm_calls"] == 1


def test_chat_answers_from_kb(monkeypatch):
    for k in ("GEMINI_API_KEY","GROQ_API_KEY","OPENROUTER_API_KEY","CEREBRAS_API_KEY","LLM_API_KEY","LLM_PROVIDER"): monkeypatch.delenv(k, raising=False)
    ans, stats = answer_question("why is jinja2 urgent?", EXAMPLE,
                                 LLM(), Tracer())
    assert "sandbox" in ans.lower()
    ans2, _ = answer_question("what breaks if I move pydantic to 2?",
                              EXAMPLE, LLM(), Tracer())
    assert "model_dump" in ans2 and "pydantic-settings" in ans2
    assert stats.mock is True


class _FakeUsage: prompt_tokens, completion_tokens = 111, 22
class _FakeMsg: content = "fake synthesis"
class _FakeChoice: message = _FakeMsg()
class _FakeResp: choices, usage = [_FakeChoice()], _FakeUsage()
class _FakeCompletions:
    def create(self, model, messages): return _FakeResp()
class _FakeChat: completions = _FakeCompletions()
class _FakeClient: chat = _FakeChat()

def test_groq_provider_via_openai_compatible(monkeypatch):
    monkeypatch.setenv("GROQ_API_KEY", "test-key")
    monkeypatch.delenv("LLM_PROVIDER", raising=False)
    llm = LLM(client=_FakeClient())
    assert llm.provider == "groq" and not llm.mock
    assert llm.base_url == "https://api.groq.com/openai/v1"
    report = run_agent(EXAMPLE, "smart", llm, Tracer())
    assert report.stats.provider == "groq"
    assert report.stats.input_tokens == 111 and report.stats.output_tokens == 22
    assert report.stats.tokens_estimated is False
    assert "fake synthesis" in report.synthesis

def test_openrouter_explicit_and_unknown(monkeypatch):
    monkeypatch.setenv("OPENROUTER_API_KEY", "test-key")
    llm = LLM(provider="openrouter", client=_FakeClient())
    assert llm.model == "openrouter/free"
    try:
        LLM(provider="nope"); assert False
    except ValueError: pass
