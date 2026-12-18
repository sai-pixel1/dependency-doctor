"""Sentry Agent Tracing instrumentation.

With SENTRY_DSN set: sentry-sdk init with traces_sample_rate=1.0 and the
OpenAIIntegration (Groq/OpenRouter/Cerebras via OpenAI-compatible API) and GoogleGenAIIntegration, so model calls (model, tokens, latency) land in
Sentry's AI Agents dashboard automatically. On top of that we emit manual
gen_ai.invoke_agent / gen_ai.execute_tool spans so the agent's tool use is
visible next to the model calls.

Without a DSN (or without sentry-sdk installed) everything is a no-op, so
the tool and its tests run fully offline.
"""
from __future__ import annotations

import contextlib
import os


class Tracer:
    def __init__(self) -> None:
        self.enabled = False
        self._sdk = None
        dsn = os.environ.get("SENTRY_DSN", "")
        if not dsn:
            return
        try:
            import sentry_sdk
        except ImportError:
            print("SENTRY_DSN set but sentry-sdk not installed; "
                  "run: pip install -e '.[agent]'")
            return
        integrations = []
        # OpenAIIntegration traces any OpenAI-SDK call, including custom
        # base_url providers (Groq, OpenRouter, Cerebras).
        for mod, name in [("sentry_sdk.integrations.openai", "OpenAIIntegration"),
                          ("sentry_sdk.integrations.google_genai", "GoogleGenAIIntegration")]:
            try:
                import importlib
                integrations.append(getattr(importlib.import_module(mod), name)())
            except Exception:
                pass  # older SDK: manual gen_ai spans below still report
        sentry_sdk.init(
            dsn=dsn,
            traces_sample_rate=1.0,
            integrations=integrations,
            # Prompts here contain only the user's own requirements file.
            # Keep PII off unless the user opts in explicitly.
            send_default_pii=os.environ.get("SENTRY_SEND_PII") == "1",
        )
        self._sdk = sentry_sdk
        self.enabled = True

    @contextlib.contextmanager
    def span(self, op: str, name: str, attributes: dict | None = None):
        if not self.enabled:
            yield
            return
        # start_span nests under the current transaction when there is one
        # (invoke_agent -> execute_tool / gen_ai.request), and creates the
        # root transaction otherwise.
        with self._sdk.start_span(op=op, name=name) as span:
            for key, value in (attributes or {}).items():
                try:
                    span.set_data(key, value)
                except Exception:
                    pass
            yield

    def flush(self) -> None:
        if self.enabled:
            self._sdk.flush(timeout=5)
