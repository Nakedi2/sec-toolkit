# sec-toolkit

Lightweight Python CLI for authorized security posture checks, DNS/TLS snapshots, and report diffing (built and tested in Termux).

## Usage
~~~bash
sec-audit web https://example.com --save
sec-audit dns example.com --save
sec-audit diff reports/<old>.json reports/<new>.json
~~~

## Scope
Read-only reconnaissance and configuration hygiene only. Only scan or audit systems you own or have explicit permission to test.
