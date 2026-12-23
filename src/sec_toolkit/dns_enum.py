import argparse
import json
import os

import dns.resolver
from rich.console import Console
from rich.table import Table

RECORD_TYPES = ["A", "AAAA", "MX", "NS", "TXT"]
DEFAULT_NAMESERVERS = ["1.1.1.1", "8.8.8.8"]


def build_resolver(nameservers: list[str] | None = None, timeout: float = 4.0) -> dns.resolver.Resolver:
    prefix_resolv = os.path.join(os.environ.get("PREFIX", ""), "etc", "resolv.conf")
    if nameservers:
        resolver = dns.resolver.Resolver(configure=False)
        resolver.nameservers = nameservers
    elif os.path.exists("/etc/resolv.conf"):
        resolver = dns.resolver.Resolver(filename="/etc/resolv.conf")
    elif os.path.exists(prefix_resolv):
        resolver = dns.resolver.Resolver(filename=prefix_resolv)
    else:
        resolver = dns.resolver.Resolver(configure=False)
        resolver.nameservers = DEFAULT_NAMESERVERS

    resolver.lifetime = timeout
    return resolver


def query_records(
    domain: str,
    rtype: str,
    nameservers: list[str] | None = None,
    timeout: float = 4.0,
) -> list[str]:
    resolver = build_resolver(nameservers=nameservers, timeout=timeout)
    try:
        answers = resolver.resolve(domain, rtype)
        return [rdata.to_text().strip('"') for rdata in answers]
    except (
        dns.resolver.NoAnswer,
        dns.resolver.NXDOMAIN,
        dns.resolver.NoNameservers,
        dns.exception.Timeout,
    ):
        return []


def audit_dns(domain: str, nameservers: list[str] | None = None) -> dict:
    domain = domain.strip().lower().removeprefix("https://").removeprefix("http://").split("/")[0]
    records = {rtype: query_records(domain, rtype, nameservers=nameservers) for rtype in RECORD_TYPES}

    txt_records = records.get("TXT", [])
    spf_present = any("v=spf1" in r.lower() for r in txt_records)

    dmarc_records = query_records(f"_dmarc.{domain}", "TXT", nameservers=nameservers)
    dmarc_present = any("v=dmarc1" in r.lower() for r in dmarc_records)

    return {
        "domain": domain,
        "records": records,
        "email_security": {
            "spf": spf_present,
            "dmarc": dmarc_present,
            "dmarc_records": dmarc_records,
        },
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Check DNS records and basic SPF/DMARC posture.")
    parser.add_argument("domain", help="Domain name to inspect")
    parser.add_argument(
        "--nameservers",
        nargs="+",
        help="Custom DNS servers (default: Termux/system resolv.conf or 1.1.1.1, 8.8.8.8)",
    )
    parser.add_argument("--json", action="store_true", help="Output raw JSON")
    args = parser.parse_args()

    report = audit_dns(args.domain, nameservers=args.nameservers)
    if args.json:
        print(json.dumps(report, indent=2))
        return

    console = Console()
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


if __name__ == "__main__":
    main()
