# 🔍 Network Vulnerability Scanner

A lightweight, educational network vulnerability scanner written in Python.
Scans hosts for open ports, grabs service banners, optionally runs a deeper
`nmap`-powered service/version scan, and cross-references detected service
versions against the **NVD (National Vulnerability Database)** to surface
known CVEs.

Built as a learning project to understand networking fundamentals, the
TCP handshake, service fingerprinting, and how vulnerability databases
are queried in real security tooling.

> ⚠️ **Only scan systems you own or are explicitly authorized to test.**
> See [LEGAL.md](LEGAL.md).

---

## Features

- ⚡ **Fast multithreaded TCP port scanner** (pure Python `socket`, no dependencies needed for basic mode)
- 🏷️ **Banner grabbing** — reads service self-identification strings
- 🛰️ **Deep scan mode** — wraps `nmap -sV` for accurate service/version fingerprinting
- 🖥️ **OS fingerprinting** — optional `nmap -O` guess at the target's operating system, with confidence scores
- 🌐 **CIDR/subnet scanning** — scan an entire network range (e.g. `192.168.1.0/24`) with fast two-phase host discovery
- 🔁 **Scan diffing** — compare a new scan against a saved report to catch newly opened ports, closed ports, or new CVEs
- 📡 **UDP scanning** — probe common UDP services (DNS, SNMP, NTP, etc.) with honest open/closed/filtered classification
- 🛡️ **CVE lookup** — queries the NVD API for known vulnerabilities matching detected service versions
- 📄 **Reports** — export results as JSON or a styled HTML report
- ✅ **Tested** — unit tests using a local throwaway TCP server (no external scanning needed for CI)

## Demo

```
$ python main.py scanme.nmap.org --deep --output report.html

[!] You are about to scan: scanme.nmap.org
    Do you own this system or have explicit written authorization to test it? [y/N]: y

[*] Running nmap service/version scan against scanme.nmap.org...
[*] Open services found: 2

  PORT 80     http         Apache httpd 2.4.7
      -> CVE-2017-XXXX [HIGH] score 7.5
  PORT 443    ssl/http     Apache httpd 2.4.7

[*] Report saved to report.html
[*] Scan complete.
```

## Installation

```bash
git clone https://github.com/<your-username>/network-vuln-scanner.git
cd network-vuln-scanner
pip install -r requirements.txt
```

For deep scan mode you'll also need the `nmap` binary installed:

```bash
# Debian/Ubuntu
sudo apt install nmap

# macOS
brew install nmap
```

## Usage

**Basic scan** (no nmap required, checks common ports, grabs banners):

```bash
python main.py <target>
```

**Deep scan** (nmap service/version detection + CVE lookup):

```bash
python main.py <target> --deep
```

**Deep scan with OS fingerprinting** (requires root/admin):

```bash
sudo python main.py <target> --deep --os-detect
```

**Scan an entire subnet** (fast host discovery, then port scan each live host):

```bash
python main.py 192.168.1.0/24
```
> Note: `--deep`/`--os-detect` currently only work against a single host, not a CIDR range.

**Compare against a previous scan** (spot new open ports, closed ports, or new CVEs):

```bash
# First scan, save a baseline
python main.py <target> --output baseline.json

# Later, diff a fresh scan against the baseline
python main.py <target> --diff-against baseline.json
```

**Include a UDP scan** (common UDP services: DNS, DHCP, SNMP, NTP, etc.):

```bash
python main.py <target> --udp
```
> UDP scanning is inherently ambiguous - a lack of response is reported as
> `open|filtered` rather than a false "open", since a silent firewall and
> a real open port both look the same from outside. This matches how
> `nmap -sU` reports results, and is a real limitation of the protocol,
> not a bug in this tool.

**Custom port range + save HTML report:**

```bash
python main.py <target> --deep --ports 1-1024 --output report.html
```

**Skip CVE lookups (faster, no NVD API calls):**

```bash
python main.py <target> --deep --no-cve
```

**Full option list:**

```bash
python main.py --help
```

### Optional: NVD API key

The NVD API works without a key but is rate-limited to ~5 requests/30s.
[Request a free key](https://nvd.nist.gov/developers/request-an-api-key)
and set it to raise that to 50/30s:

```bash
export NVD_API_KEY="your-key-here"
```

## Project structure

```
network-vuln-scanner/
├── main.py                  # CLI entry point
├── scanner/
│   ├── port_scanner.py      # Raw-socket multithreaded port scanner
│   ├── nmap_scan.py         # nmap-powered service/version detection
│   ├── cve_lookup.py        # NVD API integration
│   ├── cidr_scan.py         # Subnet/CIDR range scanning (host discovery + per-host scan)
│   ├── diff.py              # Compare two scan reports, highlight changes
│   ├── udp_scan.py          # UDP port scanning (DNS, SNMP, NTP, etc.)
│   └── report.py            # JSON/HTML report generation
├── tests/
│   └── test_port_scanner.py
├── requirements.txt
├── LEGAL.md
└── README.md
```

## How it works

1. **Basic scan**: attempts a TCP connection to each port using Python's
   `socket` module (a "connect scan"). If the connection succeeds, the port
   is open. It then reads any data the service sends immediately
   (its "banner"), which often reveals the software and version.
2. **Deep scan**: hands off to `nmap -sV`, which uses a much larger
   fingerprint database to more reliably identify service and version.
3. **CVE lookup**: takes the detected `product + version` string and
   queries the NVD API's keyword search, returning any matching CVEs
   along with their CVSS severity score.

## Roadmap / ideas for extension

- [x] OS fingerprinting (`nmap -O`)
- [x] Multi-host / CIDR range scanning
- [x] Scheduled scans + diffing against previous results (diffing done; scheduling still manual/cron)
- [x] UDP port scanning
- [ ] Deep scan (`--deep`/`--os-detect`) support for CIDR ranges
- [ ] UDP scanning for CIDR ranges
- [ ] Slack/email alerting on new open ports or new CVEs

## Disclaimer

This project is for educational purposes and authorized security testing
only. See [LEGAL.md](LEGAL.md) for details. The author is not responsible
for misuse.

## License

[MIT](LICENSE)
