import unittest

from sec_toolkit.port_report import parse_nmap_xml

SAMPLE_XML = """<?xml version="1.0"?>
<nmaprun scanner="nmap">
  <host>
    <status state="up"/>
    <address addr="192.168.1.10" addrtype="ipv4"/>
    <hostnames><hostname name="lab.local"/></hostnames>
    <ports>
      <port protocol="tcp" portid="22">
        <state state="open"/>
        <service name="ssh" product="OpenSSH" version="9.6"/>
      </port>
      <port protocol="tcp" portid="80">
        <state state="closed"/>
      </port>
    </ports>
  </host>
</nmaprun>
"""


class TestPortReport(unittest.TestCase):
    def test_parses_only_open_ports(self) -> None:
        report = parse_nmap_xml(SAMPLE_XML)
        self.assertEqual(len(report["hosts"]), 1)
        open_ports = report["hosts"][0]["open_ports"]
        self.assertEqual(len(open_ports), 1)
        self.assertEqual(open_ports[0]["port"], 22)
        self.assertEqual(open_ports[0]["product"], "OpenSSH")


if __name__ == "__main__":
    unittest.main()
