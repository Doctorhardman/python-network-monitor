
from scapy.all import sniff, IP, TCP, UDP, ICMP
from collections import Counter
from datetime import datetime, timezone
import json
import os

# Configuration
LOG_FILE = "network_logs.json"

# Only monitor this authorized lab network.
# Change this to match your lab subnet.
AUTHORIZED_NETWORK = "10.0.0.0/24"

# Store captured packets
network_logs = []
source_counts = Counter()
ALERT_THRESHOLD = 50
LOCAL_IP = "10.0.0.18"

def process_packet(packet):

    # Only process IPv4 packets
    if IP in packet:

        source_ip = packet[IP].src
        destination_ip = packet[IP].dst
        if source_ip.startswith("10.0.0.") and source_ip != LOCAL_IP:
            source_counts[source_ip] += 1

            if source_counts[source_ip] == ALERT_THRESHOLD:
                print(f"REVIEW ALERT: {source_ip} reached {ALERT_THRESHOLD} packets")
        # Identify protocol
        if TCP in packet:
            protocol = "TCP"
        elif UDP in packet:
            protocol = "UDP"
        elif ICMP in packet:
            protocol = "ICMP"
        else:
            protocol = "OTHER"

        # Capture timestamp
        timestamp = datetime.now(timezone.utc).isoformat()

        # Build packet record
        packet_info = {
            "timestamp": timestamp,
            "source_ip": source_ip,
            "destination_ip": destination_ip,
            "protocol": protocol
        }

        # Save record in memory
        network_logs.append(packet_info)

        print(packet_info)

        # Save records to JSON
        with open(LOG_FILE, "w") as log_file:
            json.dump(network_logs, log_file, indent=4)


def main():

    print("Starting Network Monitor...")
    print(f"Monitoring authorized network: {AUTHORIZED_NETWORK}")

    # Capture only traffic involving the authorized subnet
    sniff(
        filter=f"net {AUTHORIZED_NETWORK}",
        prn=process_packet,
        store=False
    )


if __name__ == "__main__":
    main()
