import argparse
import sys
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from src.pipeline import ThreatTriagePipeline
from src.report_exporter import export_dossier_json, export_dossier_markdown


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Autonomous SOC Threat Triage Agent — Headless CLI Runner",
    )
    parser.add_argument(
        "--log",
        type=str,
        required=True,
        help="Raw security telemetry or SIEM alert log text to analyze.",
    )
    parser.add_argument(
        "--alert-id",
        type=str,
        default="CLI-ALERT-001",
        help="Optional incident or alert identifier (default: CLI-ALERT-001).",
    )
    parser.add_argument(
        "--format",
        type=str,
        choices=["json", "markdown"],
        default="markdown",
        help="Output dossier format: json or markdown (default: markdown).",
    )
    parser.add_argument(
        "--output",
        type=str,
        default="",
        help="Optional file path to write the rendered dossier instead of stdout.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if not args.log.strip():
        print("Error: --log must not be empty.", file=sys.stderr)
        return 1

    pipeline = ThreatTriagePipeline()
    dossier = pipeline.run_triage(log_text=args.log, alert_id=args.alert_id)

    rendered = (
        export_dossier_json(dossier)
        if args.format == "json"
        else export_dossier_markdown(dossier)
    )

    if args.output:
        out_path = Path(args.output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(rendered, encoding="utf-8")
        print(f"Dossier written to {out_path}")
    else:
        print(rendered)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())