import argparse
import json
import xml.etree.ElementTree as ET
from pathlib import Path

from rich.console import Console
from rich.table import Table


def parse_nmap_xml(xml_text: str) -> dict:
    root = ET.fromstring(xml_text)
    hosts = []

    for host_el in root.findall("host"):
        status_el = host_el.find("status")
        state = status_el.attrib.get("state", "unknown") if status_el is not None else "unknown"

        addresses = [
            {"addr": addr.attrib.get("addr"), "type": addr.attrib.get("addrtype")}
            for addr in host_el.findall("address")
        ]

        hostnames = [
            hn.attrib.get("name")
            for hn in host_el.findall("./hostnames/hostname")
            if hn.attrib.get("name")
        ]

        ports = []
        for port_el in host_el.findall("./ports/port"):
            state_el = port_el.find("state")
            port_state = state_el.attrib.get("state", "unknown") if state_el is not None else "unknown"
            if port_state != "open":
                continue

            service_el = port_el.find("service")
            ports.append(
                {
                    "port": int(port_el.attrib.get("portid", "0")),
                    "protocol": port_el.attrib.get("protocol", "tcp"),
                    "state": port_state,
                    "service": service_el.attrib.get("name") if service_el is not None else None,
                    "product": service_el.attrib.get("product") if service_el is not None else None,
                    "version": service_el.attrib.get("version") if service_el is not None else None,
                }
            )

        hosts.append(
            {
                "state": state,
                "addresses": addresses,
                "hostnames": hostnames,
                "open_ports": ports,
            }
        )

    return {"scanner": root.attrib.get("scanner", "nmap"), "hosts": hosts}


def load_nmap_report(path: str | Path) -> dict:
    content = Path(path).read_text(encoding="utf-8")
    return parse_nmap_xml(content)


def main() -> None:
    parser = argparse.ArgumentParser(description="Summarize an Nmap XML report.")
    parser.add_argument("xml_file", help="Path to Nmap XML output (-oX)")
    parser.add_argument("--json", action="store_true", help="Print JSON")
    args = parser.parse_args()

    report = load_nmap_report(args.xml_file)
    if args.json:
        print(json.dumps(report, indent=2))
        return

    console = Console()
    for host in report["hosts"]:
        addrs = ", ".join(a["addr"] for a in host["addresses"] if a.get("addr")) or "unknown"
        names = ", ".join(host["hostnames"])
        title = f"Host: {addrs}" + (f" ({names})" if names else "") + f" [{host['state']}]"

        table = Table(title=title)
        table.add_column("Port")
        table.add_column("Proto")
        table.add_column("Service")
        table.add_column("Product / Version")

        for p in host["open_ports"]:
            banner = " ".join(x for x in (p["product"], p["version"]) if x) or "-"
            table.add_row(str(p["port"]), p["protocol"], p["service"] or "-", banner)

        console.print(table)


if __name__ == "__main__":
    main()
