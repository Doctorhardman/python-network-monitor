# Python Network Monitor

## Project Overview

A Python-based network monitoring tool built with Scapy on Kali Linux. The application captures IPv4 network packets, extracts relevant packet information, identifies protocols, and saves captured traffic to a JSON log file.

It also includes a basic traffic-volume detection rule that flags local devices when they reach a configurable packet threshold.

## Technologies Used

- Python
- Scapy
- Kali Linux
- JSON
- Linux virtual environments

## Features

- Live network packet capture
- Source IP address extraction
- Destination IP address extraction
- TCP, UDP, ICMP, and OTHER protocol identification
- UTC timestamp generation
- JSON logging
- Authorized subnet filtering
- Basic high-volume device detection

## Project Files

- `network_monitor.py` — Main monitoring application.
- `network_logs.json` — Captured network traffic records.
- `venv/` — Python virtual environment.

## Network Configuration

The configured monitoring subnet is:

`10.0.0.0/24`

The local machine address is configured as:

`10.0.0.18`

The detection threshold is 50 packets per source device during a monitoring session.

## Installation

Create and activate a virtual environment:

```bash
python -m venv venv
source venv/bin/activate
```

Install Scapy:

```bash
pip install scapy
```

## Running the Application

From the project directory, activate the virtual environment and run:

```bash
sudo "$(which python)" network_monitor.py
```

Stop packet capture with `CTRL + C`.

## Testing

The application was tested using live network traffic.

Validation included:

- Successful Scapy packet capture
- Source and destination IP extraction
- Protocol identification
- JSON file creation and validation
- Required field verification
- Python syntax compilation
- Basic traffic-volume detection

## Security Considerations

This application is intended for authorized network monitoring and educational use.

A high packet count is a review indicator, not proof of malicious activity. The application is a beginner monitoring project, not a replacement for a full intrusion detection system.

## Skills Demonstrated

- Python programming
- Linux command-line administration
- Network protocols
- Packet analysis
- JSON data handling
- Basic security monitoring
- Troubleshooting and debugging
## Installation and Usage

### Requirements
- Linux system (tested on Kali Linux)
- Python 3
- Git
- Administrator privileges for packet capture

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

### 5. Configure the network

Before running the monitor, open `network_monitor.py` and update these settings to match your own authorized network:

```python
AUTHORIZED_NETWORK = "10.0.0.0/24"
LOCAL_IP = "10.0.0.18"
```

Use your own subnet and the IP address of the computer running the monitor. Only monitor networks you own or have permission to monitor.

### 6. Start the network monitor

```bash
sudo "$(which python)" network_monitor.py
```

The program captures IPv4 packet information, identifies the protocol, records timestamps and IP addresses, and writes the results to `network_logs.json`.

Press `CTRL+C` to stop the monitor.

### 7. View the captured logs

```bash
python -m json.tool network_logs.json
```

### 8. Check Python syntax

```bash
python -m py_compile network_monitor.py
```

### Notes
- Run packet capture with administrator privileges.
- The `venv` directory is created locally and is not included in the repository.
- `network_logs.json` is generated when the monitor runs and is excluded from Git because it may contain private network information.
- The packet threshold alert is a basic traffic-review indicator. High packet counts do not automatically mean malicious activity.
