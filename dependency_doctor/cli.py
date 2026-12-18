"""CLI: dependency-doctor [requirements.txt] [--mode naive|smart]
        [--json-stats] [--chat]

Examples:
  dependency-doctor examples/requirements-old.txt --mode naive --json-stats
  dependency-doctor examples/requirements-old.txt --json-stats
  dependency-doctor examples/requirements-old.txt --chat
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .core import LLM, answer_question, run_agent
from .tracing import Tracer


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="dependency-doctor")
    parser.add_argument("requirements", nargs="?",
                        default="examples/requirements-old.txt")
    parser.add_argument("--mode", choices=["naive", "smart"], default="smart",
                        help="naive = one LLM call per package (anti-pattern); "
                             "smart = tools first, one synthesis call")
    parser.add_argument("--json-stats", action="store_true",
                        help="print a final '--- {json}' stats line")
    parser.add_argument("--chat", action="store_true",
                        help="interactive Q&A about the findings")
    args = parser.parse_args(argv)

    path = Path(args.requirements)
    if not path.exists():
        print(f"not found: {path}", file=sys.stderr)
        return 2
    text = path.read_text()

    tracer = Tracer()
    llm = LLM()
    if llm.mock:
        print("(mock LLM: set GROQ_API_KEY or OPENROUTER_API_KEY, free no-card)")
    if not tracer.enabled:
        print("(Sentry off: set SENTRY_DSN to send agent traces)")

    try:
        if args.chat:
            print("Ask about the findings. Ctrl-D / 'quit' to exit.")
            print('Try: "why is jinja2 urgent?" / '
                  '"what breaks if I move pydantic to 2?"')
            while True:
                try:
                    question = input("\n> ").strip()
                except EOFError:
                    break
                if not question or question.lower() in ("quit", "exit"):
                    break
                answer, stats = answer_question(question, text, llm, tracer)
                print(answer)
                if args.json_stats:
                    print(stats.line())
            return 0

        report = run_agent(text, args.mode, llm, tracer)
        print(f"\nDependency Doctor ({args.mode} mode) -- {path}\n")
        for f in report.findings:
            print(f"[{f.severity:>7}] {f.package}=={f.pinned}  {f.headline}"
                  + (f"  -> {f.upgrade_to}" if f.upgrade_to else ""))
        print("\n--- agent synthesis ---")
        print(report.synthesis)
        if args.json_stats:
            print(report.stats.line())
        return 0
    finally:
        tracer.flush()


if __name__ == "__main__":
    raise SystemExit(main())
