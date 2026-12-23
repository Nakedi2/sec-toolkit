import argparse
import json
from datetime import datetime, timezone
from pathlib import Path

from rich.console import Console
from rich.table import Table

from sec_toolkit.diffing import diff_reports, load_report
from sec_toolkit.dns_enum import audit_dns
from sec_toolkit.header_audit import audit_url


def save_report(prefix: str, target: str, payload: dict) -> Path:
    reports_dir = Path("reports")
    reports_dir.mkdir(exist_ok=True)
    safe_target = "".join(c if c.isalnum() or c in "-." else "_" for c in target)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    out_path = reports_dir / f"{prefix}_{safe_target}_{stamp}.json"
    out_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return out_path


def main() -> None:
    parser = argparse.ArgumentParser(prog="sec-audit", description="Unified security audit CLI.")
    subparsers = parser.add_subparsers(dest="command", required=True)

    web_p = subparsers.add_parser("web", help="Audit HTTP security headers and TLS certificate.")
    web_p.add_argument("target", help="URL or domain")
    web_p.add_argument("--json", action="store_true", help="Print JSON")
    web_p.add_argument("--save", action="store_true", help="Save JSON report under reports/")

    dns_p = subparsers.add_parser("dns", help="Audit DNS records and SPF/DMARC posture.")
    dns_p.add_argument("domain", help="Domain name")
    dns_p.add_argument("--nameservers", nargs="+", help="Custom DNS servers")
    dns_p.add_argument("--json", action="store_true", help="Print JSON")
    dns_p.add_argument("--save", action="store_true", help="Save JSON report under reports/")

    diff_p = subparsers.add_parser("diff", help="Compare two saved JSON reports.")
    diff_p.add_argument("old_report", help="Path to earlier JSON report")
    diff_p.add_argument("new_report", help="Path to later JSON report")
    diff_p.add_argument("--json", action="store_true", help="Print JSON")

    args = parser.parse_args()
    console = Console()

    if args.command == "web":
        report = audit_url(args.target)
        if args.save:
            path = save_report("web", args.target, report)
            console.print(f"[dim]Saved: {path}[/dim]")
        if args.json:
            print(json.dumps(report, indent=2))
            return

        console.print(f"\n[bold]Target:[/bold] {report['final_url']} (HTTP {report['status_code']})")
        table = Table(title="Security Headers")
        table.add_column("Header")
        table.add_column("Status")
        table.add_column("Value")
        for name, value in report["headers"].items():
            if value:
                table.add_row(name, "[green]PRESENT[/green]", value[:80])
            else:
                table.add_row(name, "[red]MISSING[/red]", "-")
        console.print(table)
        if report["tls"]:
            tls = report["tls"]
            console.print(
                f"\n[bold]TLS:[/bold] {tls['protocol']} | "
                f"Issuer: {tls['issuer_cn']} | "
                f"Expires: {tls['expires_utc']} ({tls['days_remaining']} days left)"
            )

    elif args.command == "dns":
        report = audit_dns(args.domain, nameservers=args.nameservers)
        if args.save:
            path = save_report("dns", args.domain, report)
            console.print(f"[dim]Saved: {path}[/dim]")
        if args.json:
            print(json.dumps(report, indent=2))
            return

        table = Table(title=f"DNS Records: {report['domain']}")
        table.add_column("Type")
        table.add_column("Values")
        for rtype, values in report["records"].items():
            rendered = "\n".join(values) if values else "[dim]none[/dim]"
            table.add_row(rtype, rendered)
        console.print(table)
        email_sec = report["email_security"]
        spf_status = "[green]PRESENT[/green]" if email_sec["spf"] else "[red]MISSING[/red]"
        dmarc_status = "[green]PRESENT[/green]" if email_sec["dmarc"] else "[red]MISSING[/red]"
        console.print(f"\n[bold]SPF:[/bold] {spf_status} | [bold]DMARC:[/bold] {dmarc_status}")

    elif args.command == "diff":
        old = load_report(args.old_report)
        new = load_report(args.new_report)
        delta = diff_reports(old, new)
        if args.json:
            print(json.dumps(delta, indent=2))
            return
        console.print(json.dumps(delta, indent=2))


if __name__ == "__main__":
    main()
