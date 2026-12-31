"""Интерфейс командной строки linux-audit."""

from __future__ import annotations

import argparse
import os
import sys

from linux_audit import __version__
from linux_audit.checks.registry import load_checks
from linux_audit.engine import run_scan, should_fail_exit
from linux_audit.host import Host
from linux_audit.reports import (
    diff_reports,
    render_diff_html,
    render_diff_text,
    render_fix_script,
    render_html,
    render_terminal,
    write_json,
)
from linux_audit.reports.diff import load_report


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="linux-audit",
        description="Аудит безопасности Linux-сервера по CIS Ubuntu 22.04/24.04. Только чтение, без зависимостей.",
    )
    parser.add_argument("--version", action="version", version=f"linux-audit {__version__}")
    sub = parser.add_subparsers(dest="command")

    scan = sub.add_parser("scan", help="Прогнать проверки и выдать отчёт")
    scan.add_argument("--root", default="/", help="Корень файловой системы или дерево фикстуры")
    scan.add_argument("--json", dest="json_path", metavar="PATH", help="Записать JSON-отчёт")
    scan.add_argument("--html", dest="html_path", metavar="PATH", help="Записать HTML-отчёт (офлайн)")
    scan.add_argument("--fix-script", dest="fix_path", metavar="PATH", help="Записать черновик bash-исправлений (не применяется)")
    scan.add_argument("--only", action="append", default=[], help="Только эти id или категории (можно несколько)")
    scan.add_argument("--skip", action="append", default=[], help="Пропустить id или категории")
    scan.add_argument("--min-severity", default="low", choices=["critical", "high", "medium", "low"])
    scan.add_argument(
        "--fail-on",
        default="low",
        choices=["critical", "high", "medium", "low", "never"],
        help="Ненулевой код выхода при FAIL этой серьёзности или выше (по умолчанию любой FAIL)",
    )
    scan.add_argument("--quiet", action="store_true", help="Не печатать сводку в терминал")
    scan.add_argument("--no-color", action="store_true")

    diff = sub.add_parser("diff", help="Сравнить два JSON-отчёта")
    diff.add_argument("old_json")
    diff.add_argument("new_json")
    diff.add_argument("--html", dest="html_path", metavar="PATH")

    listed = sub.add_parser("list", help="Показать каталог проверок")
    listed.add_argument("--category")
    return parser


def _flatten(values: list[str]) -> list[str]:
    out: list[str] = []
    for value in values:
        out.extend(part.strip() for part in value.split(",") if part.strip())
    return out


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    # удобный вызов без подкоманды: linux-audit --html out.html
    if argv and argv[0] not in {"scan", "diff", "list", "-h", "--help", "--version"} and not argv[0].startswith("scan"):
        argv = ["scan", *argv]
    elif not argv:
        argv = ["scan"]

    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "list":
        return cmd_list(args)
    if args.command == "diff":
        return cmd_diff(args)
    return cmd_scan(args)


def cmd_scan(args: argparse.Namespace) -> int:
    root = os.path.abspath(args.root)
    host = Host(root=root)
    report = run_scan(
        host,
        only=_flatten(args.only),
        skip=_flatten(args.skip),
        min_severity=args.min_severity,
    )
    if not args.quiet:
        sys.stdout.write(render_terminal(report, color=False if args.no_color else None))
    if args.json_path:
        write_json(report, args.json_path)
        if not args.quiet:
            print(f"JSON: {args.json_path}")
    if args.html_path:
        render_html(report, args.html_path)
        if not args.quiet:
            print(f"HTML: {args.html_path}")
    if args.fix_path:
        render_fix_script(report, args.fix_path)
        if not args.quiet:
            print(f"черновик исправлений: {args.fix_path}")
    if args.fail_on == "never":
        return 0
    return 1 if should_fail_exit(report, fail_on=args.fail_on) else 0


def cmd_diff(args: argparse.Namespace) -> int:
    old = load_report(args.old_json)
    new = load_report(args.new_json)
    items = diff_reports(old, new)
    sys.stdout.write(render_diff_text(old, new, items))
    if args.html_path:
        render_diff_html(old, new, items, args.html_path)
        print(f"HTML: {args.html_path}")
    if any(i.change == "regressed" for i in items):
        return 1
    return 0


def cmd_list(args: argparse.Namespace) -> int:
    specs = load_checks()
    if args.category:
        specs = [s for s in specs if s.category == args.category]
    for spec in specs:
        mitre = ",".join(spec.mitre)
        reference = spec.cis.removeprefix("CIS ")
        print(f"{spec.id:<8} {spec.severity:<8} CIS {reference:<16} {spec.category:<10} {spec.title}  [{mitre}]")
    print(f"всего: {len(specs)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
