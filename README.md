# Dependency Doctor

An AI agent that triages a stale `requirements.txt` — built for the
[Sentry Agent Tracing Challenge on DEV](https://dev.to/challenges/sentry-2026-12-02)
(3 × $1,000, deadline 27 Dec 2026 11:59 PM PST = 28 Dec 1:29 PM IST).

AI-assisted build, reviewed and tested by Sai Teja.

## The idea

Most "AI dependency checker" demos send the whole file to an LLM once per
package. That is slow, expensive, and hard to debug. Dependency Doctor has
two modes so Sentry Agent Tracing can show the difference:

- `--mode naive` — anti-pattern: one LLM call per package, full file
  context every time.
- smart (default) — deterministic tools first (`parse_requirements`,
  `kb_lookup` against a curated upgrade-hazard knowledge base), then **one**
  LLM synthesis call for the flagged packages only.

`--chat` answers follow-ups ("why is jinja2 urgent?", "what breaks if I
move pydantic to 2?") grounded in the tool findings — the model is
instructed not to invent CVEs beyond the KB.

## Sentry instrumentation

With `SENTRY_DSN` set, `sentry-sdk` is initialised with
`traces_sample_rate=1.0` and `OpenAIIntegration` + `GoogleGenAIIntegration`, so model
calls, token usage and latency appear in Sentry's AI Agents dashboard.
Manual `gen_ai.invoke_agent` / `gen_ai.execute_tool` spans wrap the agent
run and its tools, so a trace reads:
invoke_agent → execute_tool (parse) → execute_tool (kb_lookup) →
gen_ai.request → gen_ai.chat (provider).

## Run it

```bash
pip install -e ".[test]" && pytest -q          # offline, mock LLM
pip install -e ".[agent]"                       # + google-genai, sentry-sdk

export LLM_PROVIDER=openrouter
export OPENROUTER_API_KEY=...
export OPENROUTER_MODEL=nvidia/nemotron-3.5-lightning:free
export SENTRY_DSN=...       # free Sentry Developer plan, Python project

dependency-doctor examples/requirements-old.txt --mode naive --json-stats
dependency-doctor examples/requirements-old.txt --json-stats
dependency-doctor examples/requirements-old.txt --chat
```

Without keys it runs in clearly-labelled mock mode (deterministic answers,
estimated tokens) so tests and demos work offline. Mock numbers are never
presented as real measurements — the stats line carries `"mock": true`.

## Honest limitations

- The knowledge base is curated and small (14 well-known hazards), not a
  vulnerability database. Unknown packages are reported as unknown.
- Severity is editorial judgement, not CVSS.
- It suggests upgrade targets; it does not edit your requirements file.

## Providers

`LLM_PROVIDER=groq|openrouter|cerebras|gemini|openai-compatible|mock`,
or omit it and the first API key found wins (Groq first). Groq/OpenRouter/
Cerebras go through the OpenAI SDK with a custom `base_url`, so Sentry's
`OpenAIIntegration` traces model, tokens and latency automatically.

- **Groq (recommended):** Free plan, no payment method; `openai/gpt-oss-20b`
  default. Free limits ~10-30 RPM / 100-1,000 RPD / 8K TPM / 200K TPD
  (changed Dec 2026, check console) — naive mode's 14 calls fits, but
  pace runs to avoid 429s.
- **OpenRouter:** `:free` models / `openrouter/free` router, no card,
  20 RPM, 50 req/day without ever buying credits. Naive+smart+2 chat
  questions = ~17 requests, fits in a day; don't re-run naive repeatedly.
- **Cerebras:** supported in code, but trial now requires a verified
  payment method — not a no-card route, skip if avoiding cards.
- **Gemini:** kept; only if AI Studio free tier is available to you.
