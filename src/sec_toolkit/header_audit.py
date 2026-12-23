import argparse
import json
import socket
import ssl
from datetime import datetime, timezone
from urllib.parse import urlparse

import requests
from cryptography import x509
from cryptography.hazmat.backends import default_backend
from rich.console import Console
from rich.table import Table

SECURITY_HEADERS = [
    "Content-Security-Policy",
    "Strict-Transport-Security",
    "X-Content-Type-Options",
    "X-Frame-Options",
    "Referrer-Policy",
    "Permissions-Policy",
]


def fetch_tls_info(host: str, port: int = 443, timeout: float = 5.0) -> dict:
    ctx = ssl.create_default_context()
    with socket.create_connection((host, port), timeout=timeout) as sock:
        with ctx.wrap_socket(sock, server_hostname=host) as ssock:
            der_cert = ssock.getpeercert(binary_form=True)
            protocol = ssock.version()

    cert = x509.load_der_x509_certificate(der_cert, default_backend())
    not_after = cert.not_valid_after_utc
    days_left = (not_after - datetime.now(timezone.utc)).days

    subject_cn = cert.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME)
    issuer_cn = cert.issuer.get_attributes_for_oid(x509.NameOID.COMMON_NAME)

    return {
        "protocol": protocol,
        "subject_cn": subject_cn[0].value if subject_cn else None,
        "issuer_cn": issuer_cn[0].value if issuer_cn else None,
        "expires_utc": not_after.isoformat(),
        "days_remaining": days_left,
    }


def audit_url(url: str, timeout: float = 8.0) -> dict:
    if not url.startswith(("http://", "https://")):
        url = f"https://{url}"

    parsed = urlparse(url)
    resp = requests.get(url, timeout=timeout, allow_redirects=True)
    headers_lower = {k.lower(): v for k, v in resp.headers.items()}

    header_results = {
        h: headers_lower.get(h.lower()) for h in SECURITY_HEADERS
    }

    tls_info = None
    if parsed.scheme == "https" or resp.url.startswith("https://"):
        final_host = urlparse(resp.url).hostname
        if final_host:
            tls_info = fetch_tls_info(final_host)

    return {
        "requested_url": url,
        "final_url": resp.url,
        "status_code": resp.status_code,
        "headers": header_results,
        "tls": tls_info,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Audit HTTP security headers and TLS cert.")
    parser.add_argument("target", help="URL or domain you own or are authorized to test")
    parser.add_argument("--json", action="store_true", help="Output raw JSON")
    args = parser.parse_args()

    report = audit_url(args.target)
    if args.json:
        print(json.dumps(report, indent=2))
        return

    console = Console()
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


if __name__ == "__main__":
    main()
