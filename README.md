# PCAP-Scan v0.2

PCAP-Scan is an offline Python network traffic analysis tool built with Scapy and
colorama. It reads a packet capture, flags traffic matching explicit detection
rules, and prints a colored terminal report. It is intended for traffic analysis,
experimentation, and learning; an alert is an indicator for investigation, not
proof of an attack.

## Features

- Port-scan detection using distinct destination ports in a sliding window.
- SYN-flood indicators based on SYN packets without an observed complete handshake.
- ICMP sweep detection based on distinct echo-request destinations.
- Heuristic DNS tunneling indicators based on query-name length and query volume.
- Chronological packet processing and duplicate-alert suppression.
- A capture-wide summary of IPv4 source addresses and the top five sources by
  distinct destination port count.

## Project structure

```text
PCAP-Scan/
├── detect.py             # Detectors, command-line execution, and terminal report
├── test_detect.py        # Automated unittest suite and generated test captures
├── requirements.txt      # External Python dependencies
├── README.md
├── .gitignore
└── samples/
    └── sample.pcap       # Example capture
```

## Installation

Use Python 3 in a virtual environment. Release validation used Python 3.13.13,
Scapy 2.7.0, and colorama 0.4.6. Other versions have not been validated here.

From the repository directory:

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements.txt
```

On Windows, activate the environment with `.venv\Scripts\activate.bat` in Command
Prompt or `.venv\Scripts\Activate.ps1` in PowerShell. `scapy` and `colorama` are
the only external Python dependencies; the tests use the standard-library
`unittest` framework. Dependencies are not pinned to a reproducible lock file.
Offline analysis requires read access to the capture, not live-capture privileges.

## Usage

```sh
python detect.py samples/sample.pcap
python detect.py /path/to/capture.pcap
python detect.py
```

With no argument, the tool loads `samples/sample.pcap` relative to `detect.py`.
The first positional argument selects another capture. Terminal messages remain
in Portuguese. Alerts include their rule type, source IP, and relevant count or
DNS name; the report ends with a capture-wide traffic summary.

There are no threshold flags, JSON output, or live capture options in v0.2.
Thresholds are constants near the top of `detect.py`. Detection does not set a
special process exit code when alerts are found.

## Detection methodology

The entire capture is loaded into memory and stably sorted by packet timestamp
before detection. Equal timestamps retain their capture order. Detector functions
expect chronologically ordered input; direct callers must sort their packets too.
All rules currently require an IPv4 layer.

### Port scan

For each source IP, a queue tracks TCP/UDP packets in the trailing 10 seconds.
Per-port occurrence counts ensure that repeated access counts as one distinct
port and that a port remains active while any occurrence is still in the window.
Packets older than the window are removed before evaluating the threshold.
Both endpoints are included: packets exactly 10 seconds apart can contribute to
the same alert. Earlier traffic does not prevent detection of a later burst.

Ports are grouped by source IP across destination hosts and protocols. TCP port
53 and UDP port 53 therefore count as one port number. All TCP flags are eligible;
the rule is not restricted to connection-opening SYNs. The internal `dst` field
identifies the packet that triggered the alert, not necessarily the only target.
An alerted set limits reporting to one port-scan alert per source per run,
including when sources are interleaved or later bursts occur.

### SYN flood

The detector tracks initial SYN packets, including retransmissions, and matches
SYN-ACK and final ACK packets using addresses, ports, and TCP sequence and
acknowledgment numbers. Sequence-number wraparound is handled. An unrelated ACK
does not complete a tracked handshake. SYN packets belonging to completed
handshakes are excluded; remaining SYN packets are evaluated in a per-source
sliding window. The entire capture is considered, so a matching final ACK later
in the capture can exclude an earlier attempt. This is an offline observation,
not a simulation of server connection state or resource exhaustion.

### ICMP sweep

IPv4 ICMP echo requests (type 8) are grouped by source. The rule counts distinct
destination IPs in a sliding window; repeated pings to one host count once.
Echo replies do not contribute.

### DNS tunneling indicators

Only decoded DNS queries (`qr=0`) with a DNS question are considered. Query-name
length is measured in bytes after stripping trailing root dots. For a packet with
multiple questions, the longest name is checked. Query volume counts eligible
query packets per source, not individual questions. DNS responses are ignored.
Length and volume are independent indicators; either can generate an alert.
No entropy calculation or confirmation of tunneled data is performed.

## Detection thresholds

| Rule | Trigger | Window | Duplicate suppression |
| --- | --- | --- | --- |
| Port scan | ≥15 distinct TCP/UDP destination port numbers per source | 10 seconds | Once per source per run |
| SYN flood | ≥100 SYN packets without a matched complete handshake per source | 10 seconds | Once per source per run |
| ICMP sweep | ≥20 distinct echo-request destination IPs per source | 10 seconds | Once per source per run |
| DNS long name | Query name >50 bytes, excluding trailing root dots | Per query packet | Once per source and reason per run |
| DNS high volume | ≥100 query packets per source | 10 seconds | Once per source and reason per run |

All time windows include their endpoints. Alert counts describe the first
threshold crossing, not the maximum or total over the capture. DNS can produce
two alerts for a source, one for each reason.

## Automated testing

Run the full suite from the repository directory:

```sh
python -m unittest discover -v
```

The 18 tests cover:

- 14 distinct ports without an alert and 15 with an alert.
- Repeated ports, window boundaries, expired packets, and recent repeats surviving
  expiration of older occurrences.
- A later burst following older traffic, per-source isolation, and duplicate
  suppression across interleaved sources and later bursts.
- TCP/UDP port-number aggregation and multiple destination hosts.
- SYN thresholds, complete handshakes, unrelated ACKs, retransmissions, and
  sequence-number wraparound.
- ICMP distinct destinations, repeated destinations, and expiration.
- DNS length and volume thresholds, response filtering, and separate alert reasons.
- CLI processing of an out-of-order temporary PCAP and preservation of reporting.

Tests build synthetic packets locally and write temporary captures. They do not
transmit network traffic. Passing tests verify these cases, not comprehensive
attack coverage.

## Example capture

`samples/sample.pcap` contains 279 packets spanning approximately 1.28 seconds.
Its observed IPv4 sources are `10.10.10.251` and `10.10.10.49`. Running v0.2 on
this file produces:

```text
[OK] Nenhuma anomalia detectada.

[*] IPs únicos vistos: 2
[*] Top 5 IPs por número de portas acessadas:
    10.10.10.251          → 3 porta(s)
    10.10.10.49           → 1 porta(s)
```

This is a usage example, not an attack-detection benchmark. Absence of alerts does
not establish that a capture is harmless. An attack-focused `attack.pcap` is future
work; it is not included in v0.2.

## Known limitations

- Static thresholds can be bypassed by low-and-slow activity. Thresholds do not
  guarantee complete attack detection and can flag legitimate high-volume traffic.
- DNS tunneling detection is currently heuristic and based on query length/volume.
  Long legitimate names or bursts can alert; short, sparse, or encrypted DNS can
  evade these rules. Only DNS that Scapy decodes is evaluated.
- IPv6 is not analyzed. There is no application-stream reassembly, fragment
  reassembly pipeline, payload classification, or threat-intelligence enrichment.
- Port scanning is inferred from destination port diversity, including ordinary
  TCP response traffic. Scans of one port across many hosts do not satisfy this
  rule. Aggregating multiple destinations can also combine unrelated activity.
- Missing packets, asymmetric capture, spoofed sources, NAT, timestamp inaccuracies,
  and capture boundaries can distort attribution and handshake results. The SYN
  rule does not model resets, timeouts, or a full TCP state machine.
- Alert suppression hides subsequent bursts from the same source within a run.
  Results are grouped by detector, rather than globally ordered by alert time.
- Loading and sorting the full capture, plus retaining per-source and handshake
  state, can consume substantial memory on large or adversarial captures. There
  are no resource limits or streaming mode.
- CLI execution occurs at module scope, so importing `detect.py` also reads a
  capture and prints a report. The CLI has no structured argument validation or
  friendly error handling for missing, unreadable, or malformed capture files.
- The summary counts IPv4 source addresses, not every endpoint. It uses distinct
  port numbers across the entire capture, independently of detection windows.
- Captures can contain private addresses, identifiers, and payload data. The
  bundled capture has not received a comprehensive privacy/provenance audit.
  Review and sanitize captures before redistributing them.

## Roadmap

These are possible next steps, not committed delivery dates.

- **v0.2:** Sliding-window port-scan detection, explicit duplicate suppression,
  chronological processing, automated regressions, dependency declaration, and
  technical release documentation.
- **Future sample coverage:** Add a sanitized, labeled malicious-traffic
  `attack.pcap` sample and representative benign/attack fixtures.
- **Configuration and architecture:** Configurable thresholds, a modular detector
  architecture, an import-safe CLI entry point, and clearer input errors.
- **Reporting:** Improved reporting with timestamps and context, plus JSON output.
- **Detection research:** DNS-name entropy analysis, combined signals, adaptive
  thresholds, and statistical detection evaluated against representative data.
- **Capture and scalability:** Live traffic capture, bounded state, and streaming
  analysis with an explicit policy for out-of-order packets.

## Development approach

The code was generated with AI assistance; I reviewed, studied, and validated the implementation, detection logic, tests, and documented behavior.

The project uses explicit detection rules and automated regression tests to make
its behavior inspectable. Validation is limited to the tested cases and capture
examples; it does not establish production IDS effectiveness.

## Disclaimer

Use PCAP-Scan only with traffic you are authorized to inspect. It is an
experimental analysis aid, not a replacement for a production IDS/IPS or a
security investigation. Interpret alerts in context and independently validate
findings. No guarantee of complete detection or absence of false positives is
provided.

No license file is currently included. Public repository visibility alone does
not grant an open-source license; a license should be chosen by the project owner
before presenting the project as open source.
