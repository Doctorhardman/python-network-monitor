# Python Network Monitor

A Python-based defensive network monitoring tool built with **Scapy**. This project captures and analyzes network traffic, tracks TCP connections, monitors DNS activity, detects suspicious network behavior, and generates security alerts and reports.

Developed and tested on Kali Linux as a hands-on cybersecurity learning project.

## Project Overview

The Python Network Monitor is designed to help users understand network activity and identify potentially suspicious behavior on networks they own or are authorized to monitor.

The project has evolved through three development levels:

- **Level 1:** Basic packet capture and network logging.
- **Level 2:** Traffic analysis, thresholds, and rotating log files.
- **Level 3:** Security detection features, TCP tracking, DNS monitoring, ARP monitoring, alert severity, and a live dashboard.

## Features

### 1. Network Packet Monitoring
- Captures network packets using Scapy.
- Monitors IPv4 and ARP traffic.
- Uses configurable network and packet-capture filters.
- Records packet information for later analysis.

### 2. Traffic Analysis
- Tracks packet counts and network activity.
- Identifies high-volume traffic sources.
- Tracks frequently communicating hosts and network flows.
- Generates periodic network summaries.

### 3. Port Scan Detection
- Tracks unique destination ports contacted by a source.
- Detects potential port scanning based on configurable thresholds.
- Uses a rolling time window.
- Generates HIGH severity security alerts when the configured threshold is reached.

Default threshold: 15 unique destination ports within 60 seconds.

### 4. TCP Connection Tracking
Tracks observed TCP connection activity through states including:

- SYN_SENT
- SYN_ACK_RECEIVED
- ESTABLISHED
- CLOSING
- RESET

Also monitors repeated TCP connection attempts.

Default repeated-connection threshold: 10 attempts within 60 seconds.

### 5. DNS Monitoring
- Identifies DNS queries.
- Records observed DNS query names.
- Tracks unique DNS names.
- Excludes DNS responses from the query count.

### 6. ARP Monitoring
- Tracks IP-to-MAC address mappings.
- Detects changes in observed ARP mappings.
- Generates HIGH severity alerts for potentially suspicious mapping changes.
- Supports allowlisted MAC addresses.

An ARP mapping change is an indicator for investigation, not proof of spoofing.

### 7. Security Alert System

Security alerts are assigned severity levels:

| Severity | Meaning |
|---|---|
| LOW | Informational event |
| MEDIUM | Activity that may deserve investigation |
| HIGH | Potentially suspicious activity requiring review |

Detected events are recorded in a dedicated security alert log.

### 8. Live Terminal Dashboard

The interactive dashboard displays current monitoring information, including:

- Total packets captured.
- Protocol activity.
- Top observed source addresses.
- DNS activity.
- Network statistics.

### 9. Network Reporting

The monitor generates a JSON report containing network statistics and collected monitoring information.

### 10. Configuration and Allowlists

The monitor uses a local `config.json` file for settings such as:

- Authorized network.
- Capture interface.
- Packet capture filter.
- Detection thresholds.
- Monitoring time windows.
- Log rotation settings.
- Dashboard refresh interval.
- Allowlisted IP addresses and MAC addresses.

## Technology Stack

- Python 3
- Scapy
- Kali Linux
- Linux networking
- TCP/IP
- ARP
- DNS
- JSON and JSONL
- Git and GitHub

## Project Structure

```text
network-monitor/
├── network_monitor.py
├── requirements.txt
├── README.md
├── LICENSE
├── .gitignore
├── config.json                 # Local configuration; not committed
├── logs/
│   ├── packet_logs.jsonl
│   ├── network_summaries.jsonl
│   ├── security_alerts.jsonl
│   └── network_report.json
└── reports/
    └── sample_network_logs.json
```

Generated logs, local configuration, backups, and the Python virtual environment are excluded from Git.

## Installation

### 1. Clone the repository

```bash
git clone https://github.com/Doctorhardman/python-network-monitor.git
cd python-network-monitor
```

### 2. Create a virtual environment

```bash
python3 -m venv venv
```

### 3. Activate the virtual environment

```bash
source venv/bin/activate
```

### 4. Install dependencies

```bash
pip install -r requirements.txt
```

## Configuration

On its first run, the program creates `config.json` if the file does not already exist.

Review the configuration and adjust it to match the network you are authorized to monitor.

Example configuration:

```json
{
    "authorized_network": "192.168.1.0/24",
    "interface": "wlan0",
    "capture_filter": "net 192.168.1.0/24 or arp",
    "window_seconds": 60,
    "high_traffic_threshold": 500,
    "repeated_connection_threshold": 10,
    "port_scan_threshold": 15,
    "port_scan_window_seconds": 60,
    "log_max_bytes": 5242880,
    "log_backup_count": 5,
    "summary_interval_seconds": 60,
    "dashboard_refresh_seconds": 2,
    "allowlisted_ips": [],
    "allowlisted_macs": []
}
```

Replace the example subnet and interface with values appropriate for your environment.

The capture filter should match the authorized network being monitored.

## Running the Monitor

### Check configuration

```bash
python network_monitor.py --check-config
```

### Start normal monitoring

```bash
sudo "$(which python)" network_monitor.py
```

### Start the interactive dashboard

```bash
sudo "$(which python)" network_monitor.py --dashboard
```

The `$(which python)` command helps ensure that elevated execution uses the Python interpreter from the active virtual environment.

Press `Ctrl+C` to stop monitoring.

## Log Files and Reports

The program generates the following files inside the `logs/` directory:

| File | Purpose |
|---|---|
| `packet_logs.jsonl` | Captured packet information |
| `network_summaries.jsonl` | Periodic network statistics |
| `security_alerts.jsonl` | Detected security events and severity levels |
| `network_report.json` | Final network monitoring report |

JSONL files contain one JSON record per line, making them suitable for programmatic analysis.

Log rotation is configured with a default maximum file size of 5 MB and five backup files.

## Testing and Validation

Level 3 development included syntax checks, synthetic packet tests, configuration checks, JSON validation, and live capture testing.

Validated functionality included:

- Python syntax and module imports.
- DNS query and response handling.
- Port scan detection.
- Duplicate destination-port handling.
- Port scan time-window behavior.
- TCP handshake state tracking.
- Repeated TCP connection detection.
- High traffic detection.
- ARP mapping change detection.
- Alert severity and logging.
- Configuration loading.
- JSON report generation.
- JSONL record validation.
- Live dashboard operation.
- Live packet capture and log generation.
- Final regression checks.

A live dashboard test captured 121 packets during its test session, including TCP and UDP traffic.

Synthetic performance testing processed 1,000 packets at approximately 4,564 packets per second with disk logging disabled. This is a controlled test result, not a measurement of sustained live network throughput.

## Security Considerations and Limitations

This project is a defensive monitoring and educational tool.

Important limitations:

- Packet visibility depends on the network interface, network topology, and capture permissions.
- A normal Wi-Fi client may not see all unicast traffic between other devices.
- Detection thresholds can produce false positives or miss activity below configured thresholds.
- ARP mapping changes do not independently establish that spoofing has occurred.
- TCP connection tracking is based on observed packets and does not guarantee visibility into every connection state.
- DNS monitoring only identifies queries visible to the capture interface.
- Alerts are indicators for investigation, not definitive proof of malicious activity.

Only monitor networks and systems you own or have explicit permission to monitor.

## Skills Demonstrated

This project demonstrates practical experience with:

- Python programming.
- Linux administration.
- Network packet analysis.
- TCP/IP fundamentals.
- DNS and ARP monitoring.
- Network traffic inspection.
- Security event detection.
- JSON and JSONL logging.
- Configuration management.
- Error handling.
- Git and GitHub.
- Defensive cybersecurity monitoring.
- Testing and troubleshooting.

## Development Roadmap

Future improvements may include:

- Automated regression test suite.
- More advanced TCP connection analysis.
- Improved alert correlation.
- Dashboard enhancements.
- Exportable reports.
- Additional detection rules.
- Improved configuration validation.
- Performance testing under sustained traffic.

## Author

Developed as an independent cybersecurity and Python networking project.

**GitHub Repository:**
https://github.com/Doctorhardman/python-network-monitor
