
from scapy.all import sniff, IP, TCP, UDP, ICMP
from collections import Counter, defaultdict, deque
from datetime import datetime, timezone
from logging.handlers import RotatingFileHandler
from pathlib import Path
import ipaddress
import logging
import json


# ==================================================
# 1. CONFIGURATION
# ==================================================

AUTHORIZED_NETWORK = ipaddress.ip_network(
    "10.0.0.0/24",
    strict=False
)

CAPTURE_INTERFACE = "wlan0"
BPF_FILTER = f"net {AUTHORIZED_NETWORK}"

LOG_DIRECTORY = Path("logs")
PACKET_LOG_FILE = LOG_DIRECTORY / "packet_logs.jsonl"
SUMMARY_LOG_FILE = LOG_DIRECTORY / "network_summaries.jsonl"

MAX_LOG_SIZE = 5 * 1024 * 1024
BACKUP_COUNT = 5

WINDOW_SECONDS = 60
HIGH_TRAFFIC_THRESHOLD = 500
REPEATED_CONNECTION_THRESHOLD = 10

REVIEW_DESTINATION_PORTS = {23, 3389}

COMMON_PORTS = {
    ("TCP", 20): "FTP-DATA",
    ("TCP", 21): "FTP",
    ("TCP", 22): "SSH",
    ("TCP", 23): "TELNET",
    ("TCP", 25): "SMTP",
    ("TCP", 53): "DNS",
    ("TCP", 80): "HTTP",
    ("TCP", 110): "POP3",
    ("TCP", 143): "IMAP",
    ("TCP", 443): "HTTPS",
    ("TCP", 445): "SMB",
    ("TCP", 3389): "RDP",
    ("TCP", 3306): "MYSQL",
    ("TCP", 5432): "POSTGRESQL",
    ("TCP", 8080): "HTTP-ALT",
    ("TCP", 8443): "HTTPS-ALT",

    ("UDP", 53): "DNS",
    ("UDP", 67): "DHCP-SERVER",
    ("UDP", 68): "DHCP-CLIENT",
    ("UDP", 123): "NTP",
    ("UDP", 161): "SNMP",
    ("UDP", 443): "QUIC",
    ("UDP", 1900): "SSDP",
    ("UDP", 5353): "MDNS"
}


# ==================================================
# 2. LOGGING SETUP
# ==================================================

LOG_DIRECTORY.mkdir(parents=True, exist_ok=True)


def create_logger(name, filename):

    logger = logging.getLogger(name)
    logger.setLevel(logging.INFO)
    logger.propagate = False

    if not logger.handlers:

        handler = RotatingFileHandler(
            filename,
            maxBytes=MAX_LOG_SIZE,
            backupCount=BACKUP_COUNT,
            encoding="utf-8"
        )

        handler.setFormatter(
            logging.Formatter("%(message)s")
        )

        logger.addHandler(handler)

    return logger


packet_logger = create_logger(
    "packet_monitor",
    PACKET_LOG_FILE
)

summary_logger = create_logger(
    "network_summaries",
    SUMMARY_LOG_FILE
)


# ==================================================
# 3. TRAFFIC STATISTICS
# ==================================================

total_packets = 0

source_packet_counts = Counter()
protocol_counts = Counter()
connection_attempt_counts = Counter()
flow_packet_counts = Counter()

recent_source_packets = defaultdict(deque)
recent_tcp_connections = defaultdict(deque)

last_summary_time = None


# ==================================================
# 4. NETWORK INTELLIGENCE
# ==================================================

def classify_ip(address):

    ip = ipaddress.ip_address(address)

    if ip.is_private:
        return "internal"

    return "external"


def identify_service(protocol, port):

    if port is None:
        return None

    return COMMON_PORTS.get(
        (protocol, port),
        "UNKNOWN"
    )


def is_authorized_packet(source_ip, destination_ip):

    source = ipaddress.ip_address(source_ip)
    destination = ipaddress.ip_address(destination_ip)

    return (
        source in AUTHORIZED_NETWORK
        or destination in AUTHORIZED_NETWORK
    )


# ==================================================
# 5. TRAFFIC ANALYSIS HELPERS
# ==================================================

def remove_old_events(events, current_time):

    while (
        events
        and current_time - events[0] > WINDOW_SECONDS
    ):
        events.popleft()


def write_summary(event_type, details=None):

    record = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "event": event_type,
        "total_packets": total_packets,
        "packets_by_protocol": dict(protocol_counts),
        "packets_by_source": dict(source_packet_counts),
        "tcp_connection_attempts": dict(connection_attempt_counts)
    }

    if details:
        record["details"] = details

    summary_logger.info(
        json.dumps(record)
    )


def generate_alert(alert_type, details):

    alert = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "event": "traffic_alert",
        "alert_type": alert_type,
        "details": details
    }

    summary_logger.info(
        json.dumps(alert)
    )

    print(
        f"REVIEW ALERT: {alert_type} - {details}"
    )


# ==================================================
# 6. TRAFFIC ANALYSIS
# ==================================================

def analyze_traffic(
    packet,
    source_ip,
    destination_ip,
    destination_port,
    protocol,
    packet_time
):

    # ----------------------------------------------
    # Count packets per source IP
    # ----------------------------------------------

    source_packet_counts[source_ip] += 1

    recent_source_packets[source_ip].append(
        packet_time
    )

    source_events = recent_source_packets[source_ip]

    remove_old_events(
        source_events,
        packet_time
    )

    # ----------------------------------------------
    # Detect high traffic within 60 seconds
    # ----------------------------------------------

    if len(source_events) == HIGH_TRAFFIC_THRESHOLD:

        generate_alert(
            "HIGH_TRAFFIC_VOLUME",
            {
                "source_ip": source_ip,
                "packets_in_60_seconds": len(source_events)
            }
        )

    # ----------------------------------------------
    # Count network flows
    # ----------------------------------------------

    flow_key = (
        source_ip,
        destination_ip,
        destination_port,
        protocol
    )

    flow_packet_counts[flow_key] += 1

    # ----------------------------------------------
    # Detect repeated TCP connection attempts
    # ----------------------------------------------

    if protocol == "TCP":

        connection_key = (
            source_ip,
            destination_ip,
            destination_port
        )

        connection_events = recent_tcp_connections[
            connection_key
        ]

        remove_old_events(
            connection_events,
            packet_time
        )

        # TCP SYN = initial connection request.
        # ACK must be absent for this to count as
        # an initial SYN attempt.

        flags = int(packet[TCP].flags)

        is_initial_syn = (
            (flags & 0x02) != 0
            and (flags & 0x10) == 0
        )

        if is_initial_syn:

            connection_events.append(packet_time)

            connection_attempt_counts[connection_key] += 1

            if (
                len(connection_events)
                == REPEATED_CONNECTION_THRESHOLD
            ):

                generate_alert(
                    "REPEATED_CONNECTION_ATTEMPTS",
                    {
                        "source_ip": source_ip,
                        "destination_ip": destination_ip,
                        "destination_port": destination_port,
                        "attempts_in_60_seconds": len(connection_events)
                    }
                )

    # ----------------------------------------------
    # Review selected destination ports
    # ----------------------------------------------

    if (
        destination_port in REVIEW_DESTINATION_PORTS
        and protocol == "TCP"
    ):

        flags = int(packet[TCP].flags)

        if (flags & 0x02) and not (flags & 0x10):

            generate_alert(
                "REVIEW_DESTINATION_PORT",
                {
                    "source_ip": source_ip,
                    "destination_ip": destination_ip,
                    "destination_port": destination_port
                }
            )


# ==================================================
# 7. PACKET PROCESSING
# ==================================================

def process_packet(packet):

    global total_packets
    global last_summary_time

    try:

        # Only process IPv4 packets
        if IP not in packet:
            return

        source_ip = packet[IP].src
        destination_ip = packet[IP].dst

        # Verify authorized network
        if not is_authorized_packet(
            source_ip,
            destination_ip
        ):
            return

        # ------------------------------------------
        # Identify protocol and ports
        # ------------------------------------------

        source_port = None
        destination_port = None

        if TCP in packet:

            protocol = "TCP"
            source_port = packet[TCP].sport
            destination_port = packet[TCP].dport

        elif UDP in packet:

            protocol = "UDP"
            source_port = packet[UDP].sport
            destination_port = packet[UDP].dport

        elif ICMP in packet:

            protocol = "ICMP"

        else:

            protocol = "OTHER"

        # ------------------------------------------
        # Capture timestamp
        # ------------------------------------------

        packet_time = float(packet.time)

        timestamp = datetime.fromtimestamp(
            packet_time,
            timezone.utc
        ).isoformat()

        # ------------------------------------------
        # Measure packet size
        # ------------------------------------------

        packet_size = len(packet)

        # ------------------------------------------
        # Identify network interface
        # ------------------------------------------

        network_interface = (
            getattr(packet, "sniffed_on", None)
            or CAPTURE_INTERFACE
            or "unknown"
        )

        # ------------------------------------------
        # Classify IP addresses
        # ------------------------------------------

        source_scope = classify_ip(source_ip)

        destination_scope = classify_ip(
            destination_ip
        )

        # ------------------------------------------
        # Identify services
        # ------------------------------------------

        source_service = identify_service(
            protocol,
            source_port
        )

        destination_service = identify_service(
            protocol,
            destination_port
        )

        # ------------------------------------------
        # Build packet record
        # ------------------------------------------

        packet_info = {
            "timestamp": timestamp,
            "source_ip": source_ip,
            "destination_ip": destination_ip,
            "source_scope": source_scope,
            "destination_scope": destination_scope,
            "source_port": source_port,
            "destination_port": destination_port,
            "source_service": source_service,
            "destination_service": destination_service,
            "protocol": protocol,
            "packet_size": packet_size,
            "network_interface": network_interface
        }

        # ------------------------------------------
        # Update statistics
        # ------------------------------------------

        total_packets += 1
        protocol_counts[protocol] += 1

        # ------------------------------------------
        # Write packet to JSON Lines log
        # ------------------------------------------

        packet_logger.info(
            json.dumps(packet_info)
        )

        # ------------------------------------------
        # Analyze traffic
        # ------------------------------------------

        analyze_traffic(
            packet,
            source_ip,
            destination_ip,
            destination_port,
            protocol,
            packet_time
        )

        # ------------------------------------------
        # Periodic summaries
        # ------------------------------------------

        if last_summary_time is None:

            last_summary_time = packet_time

        elif (
            packet_time - last_summary_time
            >= WINDOW_SECONDS
        ):

            write_summary(
                "periodic_traffic_summary"
            )

            last_summary_time = packet_time

        # ------------------------------------------
        # Display progress
        # ------------------------------------------

        if total_packets % 100 == 0:

            print(
                f"Packets processed: {total_packets}"
            )

    except Exception as error:

        write_summary(
            "packet_processing_error",
            {
                "error": str(error)
            }
        )

        print(
            f"Packet processing error: {error}"
        )


# ==================================================
# 8. MAIN PROGRAM
# ==================================================

def main():

    print("======================================")
    print("     PYTHON NETWORK MONITOR LEVEL 2")
    print("======================================")

    print(
        f"Authorized network: {AUTHORIZED_NETWORK}"
    )

    print(
        f"Monitoring interface: {CAPTURE_INTERFACE}"
    )

    print(
        f"Capture filter: {BPF_FILTER}"
    )

    print("Packet logging: Enabled")
    print("Log rotation: Enabled")
    print("Rolling 60-second analysis: Enabled")
    print("Repeated connection detection: Enabled")

    print("\nPress CTRL+C to stop monitoring.\n")

    try:

        sniff(
            iface=CAPTURE_INTERFACE,
            filter=BPF_FILTER,
            prn=process_packet,
            store=False
        )

    except KeyboardInterrupt:

        print("\nMonitor stopped by user.")

    except Exception as error:

        write_summary(
            "capture_error",
            {
                "error": str(error)
            }
        )

        print(
            f"Capture interrupted: {error}"
        )

    finally:

        write_summary("monitor_stopped")

        print("\nFinal statistics:")
        print(f"Total packets: {total_packets}")
        print(f"Protocols: {dict(protocol_counts)}")

        print("\nLogs saved in:")
        print(LOG_DIRECTORY)

        for logger in (
            packet_logger,
            summary_logger
        ):

            for handler in logger.handlers:

                handler.flush()
                handler.close()

                logger.removeHandler(handler)


# ==================================================
# 9. PROGRAM ENTRY POINT
# ==================================================

if __name__ == "__main__":
    main()
