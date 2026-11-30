# Python Network Monitor

A Python-based network monitoring tool built with Scapy on Kali Linux. This project captures IPv4 packets on an authorized network, analyzes traffic, identifies common services, detects selected traffic patterns, and stores structured records in JSON Lines format.

Built as a hands-on cybersecurity learning project to develop practical skills in Python, Linux, packet analysis, network monitoring, and defensive security.

## Features

### Packet Monitoring
- Live IPv4 packet capture using Scapy
- Source and destination IP extraction
- TCP, UDP, ICMP, and OTHER protocol identification
- Source and destination port identification
- Packet size and UTC timestamp recording
- Network interface identification

### Network Intelligence
- Authorized subnet filtering using Python's `ipaddress` module
- Internal and external IP classification
- Common service identification using port numbers
- Selected destination-port review indicators

### Traffic Analysis
- Packet counts by source IP
- Protocol statistics
- Rolling 60-second traffic analysis
- High traffic volume detection
- Repeated TCP connection-attempt detection

### Logging and Reliability
- Structured JSON Lines packet logs
- Separate network summary logs
- Log rotation using `RotatingFileHandler`
- 5 MB maximum log-file size with up to 5 backup files
- Capture and packet-processing error handling
- Graceful shutdown with final statistics

## Technologies

- Python 3
- Scapy
- Kali Linux
- ipaddress
- json
- datetime
- collections
- logging
- pathlib
- Git and GitHub

## Project Structure

```text
python-network-monitor/
├── network_monitor.py
├── requirements.txt
├── README.md
├── LICENSE
├── .gitignore
├── reports/
│   └── sample_network_logs.json
└── logs/  (generated locally; not published)
    ├── packet_logs.jsonl
    └── network_summaries.jsonl
```

The Level 1 backup and live network logs are kept locally and excluded from the public repository.

## Installation

### 1. Clone the repository

```bash
git clone https://github.com/Doctorhardman/python-network-monitor.git
cd python-network-monitor
```

### 2. Install system dependencies

```bash
sudo apt update && sudo apt install -y python3 python3-venv python3-pip libpcap-dev
```

### 3. Create and activate a virtual environment

```bash
python3 -m venv venv && source venv/bin/activate
```

### 4. Install Python dependencies

```bash
pip install -r requirements.txt
```

## Configuration

Before starting the monitor, configure the authorized subnet and capture interface in `network_monitor.py`.

Example:

```python
AUTHORIZED_NETWORK = ipaddress.ip_network("10.0.0.0/24", strict=False)
CAPTURE_INTERFACE = "wlan0"
```

Replace these settings with the subnet and interface for a network you own or are explicitly authorized to monitor.

## Running the Monitor

From the project directory, with the virtual environment activated:

```bash
sudo "$(which python)" network_monitor.py
```

The monitor displays its configuration and begins capturing matching traffic.

Press `CTRL+C` to stop monitoring. The program displays final statistics and closes its log handlers.

## Viewing the Logs

The monitor creates two JSON Lines files inside the local `logs/` directory:

- `packet_logs.jsonl` — individual packet records.
- `network_summaries.jsonl` — traffic summaries and alert events.

View packet records:

```bash
cat logs/packet_logs.jsonl
```

View summary records:

```bash
cat logs/network_summaries.jsonl
```

Validate packet log JSON:

```bash
python -c 'import json; [json.loads(line) for line in open("logs/packet_logs.jsonl") if line.strip()]; print("Packet log JSON is valid")'
```

## Traffic Detection

The monitor includes these traffic-analysis indicators:

- **High traffic volume:** flags a source after 500 packets within a rolling 60-second window.
- **Repeated TCP connection attempts:** flags 10 initial SYN attempts to the same destination and port within 60 seconds.
- **Selected destination ports:** identifies traffic to ports 23 and 3389 for review.

These indicators are intended for investigation, not proof of malicious activity.

## Testing and Validation

Level 2 testing included:

- TCP, UDP, and ICMP packet identification.
- Authorized subnet filtering.
- Multiple source IP addresses.
- Repeated TCP SYN detection using synthetic packets.
- Rolling 60-second traffic analysis.
- High traffic volume detection.
- JSON Lines record validation.
- Log rotation testing.
- Invalid-interface exception handling.
- Capture-error logging and shutdown handling.
- Python syntax validation.

### Performance Benchmark

A controlled benchmark processed 1,000 synthetic TCP packets.

| Measurement | Result |
|---|---:|
| Packets tested | 1,000 |
| Packets processed | 1,000 |
| Processing time | 0.2191 seconds |
| Processing rate | Approximately 4,564 packets/second |

Disk logging was disabled during this synthetic benchmark. This measures processing logic, not sustained live-capture throughput.

## Security and Limitations

- Only monitor networks you own or have explicit permission to monitor.
- Packet capture may require administrator privileges.
- On ordinary Wi-Fi connections, the adapter may not see all unicast traffic between other devices.
- Logs may contain private IP addresses and device information. Do not publish unsanitized logs.
- High packet counts and repeated connection attempts are review indicators, not proof of an attack.
- This educational project is not a replacement for a professional intrusion detection system.

## Skills Demonstrated

- Python programming
- Linux command-line administration
- Virtual environments and dependency management
- Network protocols and packet capture
- IP address analysis and subnet filtering
- Traffic analysis and detection logic
- JSON Lines logging and log rotation
- Exception handling and graceful shutdown
- Testing and performance measurement
- Git and GitHub version control

## Project Development

**Level 1:** Basic packet capture, protocol identification, and JSON logging.

**Level 2:** Network intelligence, traffic analysis, detection indicators, structured logging, error handling, and performance testing.
