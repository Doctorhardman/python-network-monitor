# Python Network Monitor

A Python-based network monitoring tool built with Scapy on Kali Linux. It captures IPv4 packets, identifies network protocols, extracts source and destination IP addresses, and saves monitoring records to JSON.

This project was built as a hands-on cybersecurity learning project to practice Python, Linux, packet analysis, and network monitoring.

## Features

- Live IPv4 packet capture using Scapy
- Source and destination IP extraction
- TCP, UDP, ICMP, and OTHER protocol identification
- UTC timestamp recording
- JSON logging
- Authorized subnet filtering
- Basic packet-volume review alerts

## Technologies

- Python 3
- Scapy
- Kali Linux
- JSON
- Git and GitHub

## Project Structure

```text
python-network-monitor/
├── network_monitor.py
├── requirements.txt
├── README.md
├── .gitignore
└── reports/
    └── sample_network_logs.json
```

The live `network_logs.json` file and virtual environment are generated locally and are not included in the public repository.

## Installation

### 1. Clone the repository

```bash
git clone https://github.com/doctorhardman/python-network-monitor.git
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

Before starting the monitor, open `network_monitor.py` and update the network settings to match a network you own or are authorized to monitor.

For example:

```python
AUTHORIZED_NETWORK = "192.168.1.0/24"
LOCAL_IP = "192.168.1.25"
```

These are example values. Replace them with your own authorized subnet and the IP address of the computer running the monitor.

## Running the Monitor

From the project directory, with the virtual environment activated:

```bash
sudo "$(which python)" network_monitor.py
```

The monitor captures visible IPv4 traffic and records timestamps, source IPs, destination IPs, and protocol information.

Press `CTRL+C` to stop packet capture.

## Viewing the Logs

The program creates `network_logs.json` when it captures packets.

To view the JSON records:

```bash
python -m json.tool network_logs.json
```

## Testing

Check the Python script for syntax errors:

```bash
python -m py_compile network_monitor.py
```

A sanitized example of the expected JSON record format is available in `reports/sample_network_logs.json`.

## Security and Limitations

- Only monitor networks you own or have explicit permission to monitor.
- Packet capture may require administrator privileges.
- On ordinary Wi-Fi connections, the adapter may not see all unicast traffic between other devices.
- High packet counts are review indicators, not proof of malicious activity.
- This is an educational monitoring project, not a replacement for a professional intrusion detection system.
- Real network logs may contain private information and should not be published publicly.

## Skills Demonstrated

- Python programming
- Linux command-line administration
- Virtual environments and dependency management
- Network protocols and packet capture
- IP address analysis
- JSON data handling
- Basic traffic monitoring and alerting
- Git and GitHub version control
