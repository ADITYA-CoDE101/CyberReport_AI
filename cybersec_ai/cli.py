from __future__ import annotations

import argparse
import os
import sys

from . import __version__
from .ollama_client import OllamaConfig, OllamaError
from .offline_report import render_markdown_report
from .rag import build_retriever, chunk_text, summarize_input_stats
from .report import ReportRequest, generate_report_markdown


def _read_input(path: str | None) -> str:
    if path:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            return f.read()
    # stdin (paste)
    if sys.stdin.isatty():
        return ""
    return sys.stdin.read()


def _guess_input_type(text: str) -> str:
    t = text.lower()
    if "nmap" in t and ("scan report" in t or "starting nmap" in t):
        return "nmap"
    if "nikto" in t and ("nikto v" in t or "server:" in t):
        return "nikto/http"
    if "http/" in t or "\nserver:" in t or "\nset-cookie:" in t:
        return "http headers"
    if "tls" in t or "ssl" in t:
        return "tls/ssl output"
    return "unknown"


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="cai", description="Cybersecurity AI Assistant (local, Ollama-based)")
    p.add_argument("-i", "--input", help="Path to a text file containing scan output. If omitted, reads stdin.")
    p.add_argument("-t", "--target", default="unknown", help="Target hostname/IP/URL (for the report header).")
    p.add_argument("--model", default=os.getenv("CAI_MODEL", "dolphin-llama3:v2.9"), help="Ollama model to use.")
    p.add_argument(
        "--embed-model",
        default=os.getenv("CAI_EMBED_MODEL", "nomic-embed-text"),
        help="Ollama embedding model (optional; BM25 fallback if unavailable).",
    )
    p.add_argument("--ollama-url", default=os.getenv("OLLAMA_HOST", "http://127.0.0.1:11434"), help="Ollama base URL.")
    p.add_argument(
        "--timeout",
        type=int,
        default=int(os.getenv("CAI_TIMEOUT", "300")),
        help="Ollama request timeout in seconds (increase if model is slow to load).",
    )
    p.add_argument("--no-embeddings", action="store_true", help="Disable embeddings and use BM25 retrieval.")
    p.add_argument(
        "--offline",
        action="store_true",
        help="Generate a deterministic report without calling Ollama (best for low-resource machines).",
    )
    p.add_argument("-o", "--output", help="Write report markdown to this path (optional).")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    text = _read_input(args.input)
    if not text.strip():
        sys.stderr.write(
            "No input provided.\n"
            "Provide a file with -i, or pipe/paste into stdin.\n"
            "Example: cat nmap.txt | python -m cybersec_ai.cli -t 10.10.10.10\n"
        )
        return 2

    chunks = chunk_text(text)
    if args.offline:
        report_md = render_markdown_report(target=args.target, raw_text=text)
    else:
        cfg = OllamaConfig(
            base_url=args.ollama_url,
            model=args.model,
            embed_model=args.embed_model,
            timeout_s=args.timeout,
        )
        retriever = build_retriever(chunks, config=cfg, prefer_embeddings=not args.no_embeddings)

        req = ReportRequest(target=args.target, raw_input_type=_guess_input_type(text))
        try:
            report_md = generate_report_markdown(req=req, retriever=retriever, config=cfg)
        except OllamaError as e:
            sys.stderr.write(f"Ollama error: {e}\n")
            sys.stderr.write(f"Input stats: {summarize_input_stats(text, chunks)}\n")
            return 1

    if args.output:
        os.makedirs(os.path.dirname(args.output) or ".", exist_ok=True)
        with open(args.output, "w", encoding="utf-8") as f:
            f.write(report_md.rstrip() + "\n")
    else:
        sys.stdout.write(report_md.rstrip() + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

