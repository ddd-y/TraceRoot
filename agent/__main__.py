import argparse
import sys
from pathlib import Path

from .analysis import analyze_baseline
from .contracts import InputError, read_json, write_json, write_text
from .html_report import render_html
from .report import generate_report


def main() -> int:
    parser = argparse.ArgumentParser(description="KernSight 性能诊断 Agent")
    commands = parser.add_subparsers(dest="command", required=True)
    analyze = commands.add_parser("analyze", help="从初筛结果生成探针建议")
    analyze.add_argument("--catalog", type=Path, help="ProbeCatalog::toJsonForPrompt() 导出的 JSON")
    report = commands.add_parser("report", help="从深挖结果生成诊断报告")
    report.add_argument("--html", type=Path, help="同时输出可直接打开的 HTML 报告")
    for command in (analyze, report):
        command.add_argument("--input", type=Path, required=True, help="输入 JSON 文件")
        command.add_argument("--output", type=Path, required=True, help="输出 JSON 文件")
    args = parser.parse_args()

    try:
        document = read_json(args.input)
        if args.command == "analyze":
            catalog = read_json(args.catalog) if args.catalog else None
            if args.catalog and not isinstance(catalog, list):
                raise InputError("探针 catalog 必须是 JSON 数组")
            result = analyze_baseline(document, catalog=catalog)
        else:
            if args.html and args.html.resolve() == args.output.resolve():
                raise InputError("HTML 和 JSON 需要两个不同的输出路径")
            result = generate_report(document)
        write_json(args.output, result)
        if args.command == "report":
            if args.html:
                write_text(args.html, render_html(result))
            if notice := result.get("model_notice"):
                print(notice, file=sys.stderr)
    except (InputError, OSError, UnicodeError) as error:
        print(f"kernsight-agent: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
