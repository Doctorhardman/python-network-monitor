#!/usr/bin/env python3
"""Level 3 defensive network monitor for an authorized network."""

from collections import Counter, defaultdict, deque
from datetime import datetime, timezone
from logging.handlers import RotatingFileHandler
from pathlib import Path
import argparse
import ipaddress
import json
import logging
import os
import signal
import sys
import time

from scapy.all import sniff, IP, TCP, UDP, ICMP, ARP, DNS


# ==========================================================
# 1. CONFIGURATION
# ==========================================================

BASE_DIR = Path(__file__).resolve().parent
CONFIG_FILE = BASE_DIR / "config.json"
LOG_DIR = BASE_DIR / "logs"

DEFAULT_CONFIG = {
    "authorized_network": "10.0.0.0/24",
    "interface": "wlan0",
    "capture_filter": "net 10.0.0.0/24 or arp",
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


def load_config():
    if not CONFIG_FILE.exists():
        CONFIG_FILE.write_text(
            json.dumps(DEFAULT_CONFIG, indent=4) + "\n",
            encoding="utf-8"
        )
        return DEFAULT_CONFIG.copy()

    supplied = json.loads(
        CONFIG_FILE.read_text(encoding="utf-8")
    )

    config = DEFAULT_CONFIG.copy()
    config.update(supplied)

    if "capture_filter" not in supplied:
        config["capture_filter"] = (
            f"net {config['authorized_network']} or arp"
        )

    return config


CONFIG = load_config()

NETWORK = ipaddress.ip_network(
    CONFIG["authorized_network"],
    strict=False
)

INTERFACE = CONFIG["interface"]
WINDOW = float(CONFIG["window_seconds"])
PORT_SCAN_WINDOW = float(CONFIG["port_scan_window_seconds"])

REVIEW_DESTINATION_PORTS = {23, 3389}


# ==========================================================
# 2. LOGGING
# ==========================================================

LOG_DIR.mkdir(parents=True, exist_ok=True)


def utc_now():
    return datetime.now(timezone.utc).isoformat()


def make_logger(name, filename):
    logger = logging.getLogger(name)
    logger.setLevel(logging.INFO)
    logger.propagate = False

    if not logger.handlers:
        handler = RotatingFileHandler(
            LOG_DIR / filename,
            maxBytes=int(CONFIG["log_max_bytes"]),
            backupCount=int(CONFIG["log_backup_count"]),
            encoding="utf-8"
        )

        handler.setFormatter(
            logging.Formatter("%(message)s")
        )

        logger.addHandler(handler)

    return logger


packet_logger = make_logger(
    "network_monitor_packets",
    "packet_logs.jsonl"
)

summary_logger = make_logger(
    "network_monitor_summaries",
    "network_summaries.jsonl"
)

alert_logger = make_logger(
    "network_monitor_security",
    "security_alerts.jsonl"
)


def write_json(logger, record):
    logger.info(
        json.dumps(record, sort_keys=True, default=str)
    )


# ==========================================================
# 3. NETWORK STATISTICS AND TRACKING
# ==========================================================

stats = Counter()
protocol_counts = Counter()
source_counts = Counter()
flow_counts = Counter()
dns_counts = Counter()
alert_counts = Counter()

recent_source_packets = defaultdict(deque)
recent_tcp_connections = defaultdict(deque)
recent_port_scans = defaultdict(deque)

tcp_connections = {}

arp_ip_to_mac = {}
arp_conflicts_seen = set()

last_summary_at = time.time()
stop_requested = False

ALLOW_IPS = {
    str(ipaddress.ip_address(address))
    for address in CONFIG.get("allowlisted_ips", [])
}

ALLOW_MACS = {
    address.lower()
    for address in CONFIG.get("allowlisted_macs", [])
}


# ==========================================================
# 4. NETWORK SCOPE AND HELPERS
# ==========================================================

def authorized_ip(address):
    try:
        return ipaddress.ip_address(address) in NETWORK
    except ValueError:
        return False


def packet_is_in_scope(source, destination):
    return (
        authorized_ip(source)
        or authorized_ip(destination)
    )


def prune_times(events, current_time, seconds):
    while (
        events
        and current_time - events[0] > seconds
    ):
        events.popleft()


# ==========================================================
# 5. ALERT MANAGEMENT
# ==========================================================

def alert(alert_type, severity, details):
    record = {
        "timestamp": utc_now(),
        "event": "security_alert",
        "alert_type": alert_type,
        "severity": severity,
        "details": details
    }

    alert_counts[severity] += 1
    write_json(alert_logger, record)

    print(
        f"[{severity}] {alert_type}: {details}"
    )


# ==========================================================
# 6. PORT SCAN DETECTION
# ==========================================================

def detect_port_scan(source, destination, destination_port, now):
    key = (source, destination)
    events = recent_port_scans[key]

    while (
        events
        and now - events[0][0] > PORT_SCAN_WINDOW
    ):
        events.popleft()

    events.append((now, destination_port))

    unique_ports = sorted({
        port for _, port in events
    })

    if (
        len(unique_ports)
        == int(CONFIG["port_scan_threshold"])
    ):
        alert(
            "POSSIBLE_PORT_SCAN",
            "HIGH",
            {
                "source_ip": source,
                "destination_ip": destination,
                "unique_destination_ports": len(unique_ports),
                "ports": unique_ports,
                "window_seconds": PORT_SCAN_WINDOW
            }
        )


# ==========================================================
# 7. TCP CONNECTION TRACKING
# ==========================================================

def track_tcp(packet, source, destination, source_port,
              destination_port, now):

    flags = int(packet[TCP].flags)

    key = (
        source,
        source_port,
        destination,
        destination_port
    )

    reverse_key = (
        destination,
        destination_port,
        source,
        source_port
    )

    # Initial SYN: connection request.
    if flags & 0x02 and not flags & 0x10:

        attempts = recent_tcp_connections[
            (source, destination, destination_port)
        ]

        prune_times(attempts, now, WINDOW)
        attempts.append(now)

        if (
            len(attempts)
            == int(CONFIG["repeated_connection_threshold"])
        ):
            alert(
                "REPEATED_CONNECTION_ATTEMPTS",
                "MEDIUM",
                {
                    "source_ip": source,
                    "destination_ip": destination,
                    "destination_port": destination_port,
                    "attempts_in_window": len(attempts)
                }
            )

        tcp_connections[key] = {
            "state": "SYN_SENT",
            "started": now,
            "last_seen": now
        }

        detect_port_scan(
            source,
            destination,
            destination_port,
            now
        )

        if destination_port in REVIEW_DESTINATION_PORTS:
            alert(
                "REVIEW_DESTINATION_PORT",
                "LOW",
                {
                    "source_ip": source,
                    "destination_ip": destination,
                    "destination_port": destination_port,
                    "note": "Review this connection attempt."
                }
            )

    # SYN-ACK: target appears to acknowledge the request.
    elif flags & 0x12 == 0x12:

        if reverse_key in tcp_connections:
            tcp_connections[reverse_key].update(
                state="SYN_ACK_RECEIVED",
                last_seen=now
            )
        else:
            tcp_connections[key] = {
                "state": "SYN_ACK_SEEN",
                "started": now,
                "last_seen": now
            }

    # ACK: observed connection may be established.
    elif flags & 0x10 and key in tcp_connections:
        tcp_connections[key].update(
            state="ESTABLISHED",
            last_seen=now
        )

    # FIN or RST: connection is closing or reset.
    if flags & 0x01 or flags & 0x04:

        state = (
            "RESET"
            if flags & 0x04
            else "CLOSING"
        )

        if key in tcp_connections:
            tcp_connections[key].update(
                state=state,
                last_seen=now
            )

        if reverse_key in tcp_connections:
            tcp_connections[reverse_key].update(
                state=state,
                last_seen=now
            )

    if key in tcp_connections:
        tcp_connections[key]["last_seen"] = now


def prune_connections(now):
    timeout = 300.0

    stale = [
        key
        for key, value in tcp_connections.items()
        if now - value["last_seen"] > timeout
    ]

    for key in stale:
        del tcp_connections[key]


# ==========================================================
# 8. DNS MONITORING
# ==========================================================

def monitor_dns(packet, source, destination):
    # Only count DNS queries, not DNS responses.
    if DNS not in packet or packet[DNS].qr != 0 or not packet[DNS].qd:
        return

    try:
        query = (
            packet[DNS].qd.qname
            .decode("utf-8", errors="replace")
            .rstrip(".")
            .lower()
        )
    except Exception:
        query = str(packet[DNS].qd.qname)

    if query:
        dns_counts[query] += 1

        write_json(
            summary_logger,
            {
                "timestamp": utc_now(),
                "event": "dns_query",
                "source_ip": source,
                "destination_ip": destination,
                "query_name": query,
                "query_type": int(packet[DNS].qd.qtype)
            }
        )


# ==========================================================
# 9. ARP SPOOFING INDICATOR
# ==========================================================

def monitor_arp(packet):
    if ARP not in packet:
        return

    arp = packet[ARP]

    # Only inspect ARP replies.
    if int(arp.op) != 2:
        return

    address = str(arp.psrc)
    mac = str(arp.hwsrc).lower()

    if not authorized_ip(address):
        return

    if mac in ALLOW_MACS or address in ALLOW_IPS:
        arp_ip_to_mac.setdefault(address, mac)
        return

    previous = arp_ip_to_mac.get(address)

    if previous is None:
        arp_ip_to_mac[address] = mac

    elif previous != mac:

        conflict = (
            address,
            previous,
            mac
        )

        if conflict not in arp_conflicts_seen:
            arp_conflicts_seen.add(conflict)

            alert(
                "POSSIBLE_ARP_SPOOFING",
                "HIGH",
                {
                    "claimed_ip": address,
                    "previous_mac": previous,
                    "new_mac": mac,
                    "note": "Verify against trusted network records."
                }
            )


# ==========================================================
# 10. TRAFFIC ANALYSIS AND PACKET PROCESSING
# ==========================================================

def packet_handler(packet):
    global last_summary_at

    try:
        # ARP monitoring is separate from IPv4 processing.
        if ARP in packet:
            monitor_arp(packet)

            if IP not in packet:
                return

        if IP not in packet:
            return

        ip = packet[IP]

        source = str(ip.src)
        destination = str(ip.dst)

        if not packet_is_in_scope(source, destination):
            return

        now = float(packet.time)

        protocol = "OTHER"
        source_port = None
        destination_port = None

        if TCP in packet:
            protocol = "TCP"
            source_port = int(packet[TCP].sport)
            destination_port = int(packet[TCP].dport)

        elif UDP in packet:
            protocol = "UDP"
            source_port = int(packet[UDP].sport)
            destination_port = int(packet[UDP].dport)

        elif ICMP in packet:
            protocol = "ICMP"

        # Update overall statistics.
        stats["total_packets"] += 1
        protocol_counts[protocol] += 1
        source_counts[source] += 1

        flow_key = (
            f"{source}:{source_port}"
            f"->{destination}:{destination_port}/{protocol}"
        )

        flow_counts[flow_key] += 1

        timestamp = datetime.fromtimestamp(
            now,
            timezone.utc
        ).isoformat()

        packet_record = {
            "timestamp": timestamp,
            "source_ip": source,
            "destination_ip": destination,
            "source_port": source_port,
            "destination_port": destination_port,
            "protocol": protocol,
            "packet_size": len(packet),
            "interface": (
                getattr(packet, "sniffed_on", None)
                or INTERFACE
            )
        }

        write_json(packet_logger, packet_record)

        # High traffic detection.
        events = recent_source_packets[source]

        prune_times(events, now, WINDOW)
        events.append(now)

        if (
            len(events)
            == int(CONFIG["high_traffic_threshold"])
        ):
            alert(
                "HIGH_TRAFFIC_VOLUME",
                "MEDIUM",
                {
                    "source_ip": source,
                    "packets_in_window": len(events),
                    "window_seconds": WINDOW
                }
            )

        # TCP analysis.
        if (
            protocol == "TCP"
            and TCP in packet
            and source_port is not None
            and destination_port is not None
        ):
            track_tcp(
                packet,
                source,
                destination,
                source_port,
                destination_port,
                now
            )

        # DNS observation.
        if protocol in {"UDP", "TCP"}:
            monitor_dns(
                packet,
                source,
                destination
            )

        prune_connections(now)

        # Periodic network summary.
        if (
            now - last_summary_at
            >= float(CONFIG["summary_interval_seconds"])
        ):
            write_summary("periodic_summary")
            last_summary_at = now

        if stats["total_packets"] % 100 == 0:
            print(
                f"Packets processed: {stats['total_packets']}"
            )

    except Exception as error:
        write_json(
            summary_logger,
            {
                "timestamp": utc_now(),
                "event": "packet_processing_error",
                "error": str(error)
            }
        )

        print(
            f"Packet processing error: {error}",
            file=sys.stderr
        )


# ==========================================================
# 11. REPORTING
# ==========================================================

def write_summary(event):
    write_json(
        summary_logger,
        {
            "timestamp": utc_now(),
            "event": event,
            "total_packets": stats["total_packets"],
            "packets_by_protocol": dict(protocol_counts),
            "packets_by_source": dict(source_counts),
            "active_tcp_connections": len(tcp_connections),
            "dns_unique_names": len(dns_counts),
            "alerts_by_severity": dict(alert_counts)
        }
    )


def write_final_report():
    report = {
        "generated_at": utc_now(),
        "authorized_network": str(NETWORK),
        "interface": INTERFACE,
        "total_packets": stats["total_packets"],
        "packets_by_protocol": dict(protocol_counts),
        "top_sources": source_counts.most_common(10),
        "top_flows": flow_counts.most_common(10),
        "top_dns_names": dns_counts.most_common(20),
        "active_tcp_connection_records": len(tcp_connections),
        "arp_ip_mac_mappings": dict(arp_ip_to_mac),
        "alerts_by_severity": dict(alert_counts)
    }

    (LOG_DIR / "network_report.json").write_text(
        json.dumps(
            report,
            indent=4,
            sort_keys=True,
            default=str
        ) + "\n",
        encoding="utf-8"
    )


# ==========================================================
# 12. LIVE DASHBOARD
# ==========================================================

def print_dashboard():
    os.system("clear")

    print("PYTHON NETWORK MONITOR — LEVEL 3 DASHBOARD")
    print("=" * 48)

    print(f"Interface: {INTERFACE}")
    print(f"Authorized network: {NETWORK}")
    print(f"Packets captured: {stats['total_packets']}")
    print(f"Protocols: {dict(protocol_counts)}")
    print(f"Active TCP records: {len(tcp_connections)}")
    print(f"Unique DNS names: {len(dns_counts)}")
    print(f"ARP mappings: {len(arp_ip_to_mac)}")
    print(f"Alerts: {dict(alert_counts)}")

    print("\nTop sources:")

    for address, count in source_counts.most_common(5):
        print(f"  {address:<18} {count}")

    print("\nTop DNS names:")

    for name, count in dns_counts.most_common(5):
        print(f"  {name:<36} {count}")

    print("\nPress Ctrl+C to stop.")


def run_dashboard():
    print_dashboard()

    while not stop_requested:
        time.sleep(
            float(CONFIG["dashboard_refresh_seconds"])
        )

        print_dashboard()


# ==========================================================
# 13. MAIN PROGRAM
# ==========================================================

def handle_signal(_signum, _frame):
    global stop_requested

    stop_requested = True
    raise KeyboardInterrupt


def main():
    parser = argparse.ArgumentParser(
        description="Defensive monitor for an authorized network"
    )

    parser.add_argument(
        "--dashboard",
        action="store_true",
        help="show the live terminal dashboard"
    )

    parser.add_argument(
        "--check-config",
        action="store_true",
        help="display the configuration"
    )

    args = parser.parse_args()

    if args.check_config:
        print(json.dumps(CONFIG, indent=4))
        print(f"Authorized network: {NETWORK}")
        return 0

    print("=" * 54)
    print("       PYTHON NETWORK MONITOR — LEVEL 3")
    print("=" * 54)

    print(f"Authorized network: {NETWORK}")
    print(f"Interface: {INTERFACE}")
    print(f"Capture filter: {CONFIG['capture_filter']}")

    print("Enabled:")
    print("- High traffic detection")
    print("- Repeated TCP connection detection")
    print("- Port scan detection")
    print("- TCP connection tracking")
    print("- DNS monitoring")
    print("- ARP mapping-change detection")
    print("- Severity-based security alerts")
    print("- Network reporting")

    print("\nLogs:", LOG_DIR)
    print("Dashboard: --dashboard")
    print("Stop monitoring: Ctrl+C\n")

    signal.signal(
        signal.SIGTERM,
        handle_signal
    )

    try:
        if args.dashboard:
            from threading import Thread

            capture = Thread(
                target=lambda: sniff(
                    iface=INTERFACE,
                    filter=CONFIG["capture_filter"],
                    prn=packet_handler,
                    store=False,
                    stop_filter=lambda _packet: stop_requested
                ),
                daemon=True
            )

            capture.start()
            run_dashboard()

        else:
            sniff(
                iface=INTERFACE,
                filter=CONFIG["capture_filter"],
                prn=packet_handler,
                store=False
            )

    except KeyboardInterrupt:
        print("\nMonitor stopped by user.")

    except Exception as error:
        write_json(
            summary_logger,
            {
                "timestamp": utc_now(),
                "event": "capture_error",
                "error": str(error)
            }
        )

        print(
            f"Capture error: {error}",
            file=sys.stderr
        )

        return 1

    finally:
        write_summary("monitor_stopped")
        write_final_report()

        print("\nFinal statistics:")
        print(f"Total packets: {stats['total_packets']}")
        print(f"Protocols: {dict(protocol_counts)}")
        print(f"Alerts: {dict(alert_counts)}")
        print(f"Logs saved in: {LOG_DIR}")

        for logger in (
            packet_logger,
            summary_logger,
            alert_logger
        ):
            for handler in logger.handlers:
                handler.flush()

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
