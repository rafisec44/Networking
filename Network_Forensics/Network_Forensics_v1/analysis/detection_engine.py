
"""
Automated Network Incident Detection Engine
Network Forensics and Automated Incident Investigation
"""

from collections import defaultdict
from datetime import datetime


class DetectionEngine:

    def __init__(
        self,
        port_scan_threshold=10,
        connection_threshold=20,
        dns_query_threshold=50,
        time_window=60
    ):

        self.port_scan_threshold = port_scan_threshold
        self.connection_threshold = connection_threshold
        self.dns_query_threshold = dns_query_threshold
        self.time_window = time_window

    @staticmethod
    def _timestamp(value):

        try:
            if isinstance(value, datetime):
                return value.timestamp()

            if isinstance(value, (int, float)):
                return float(value)

            if isinstance(value, str):
                return datetime.fromisoformat(
                    value.replace("Z", "+00:00")
                ).timestamp()

        except (ValueError, TypeError, OverflowError):
            return None

        return None

    @staticmethod
    def _is_tcp_syn(packet):

        protocol = str(packet.get("protocol", "")).upper()
        flags = str(packet.get("flags", "")).upper()

        if protocol != "TCP":
            return False

        # SYN set and ACK not set
        return "S" in flags and "A" not in flags

    def _create_alert(
        self,
        alert_type,
        severity,
        source_ip,
        destination_ip,
        description,
        evidence
    ):

        return {
            "alert_type": alert_type,
            "severity": severity,
            "source_ip": source_ip,
            "destination_ip": destination_ip,
            "description": description,
            "evidence": evidence
        }

    def detect_port_scanning(self, packets):

        grouped = defaultdict(list)

        for packet in packets:

            if not self._is_tcp_syn(packet):
                continue

            timestamp = self._timestamp(
                packet.get("timestamp")
            )

            source_ip = packet.get("src_ip")
            destination_ip = packet.get("dst_ip")
            destination_port = packet.get("dst_port")

            if (
                timestamp is None
                or not source_ip
                or not destination_ip
                or destination_port is None
            ):
                continue

            key = (source_ip, destination_ip)

            grouped[key].append({
                "timestamp": timestamp,
                "destination_port": destination_port
            })

        alerts = []

        for (source_ip, destination_ip), events in grouped.items():

            events.sort(key=lambda item: item["timestamp"])

            left = 0

            for right in range(len(events)):

                while (
                    events[right]["timestamp"]
                    - events[left]["timestamp"]
                    > self.time_window
                ):
                    left += 1

                window_events = events[left:right + 1]

                unique_ports = {
                    event["destination_port"]
                    for event in window_events
                }

                if len(unique_ports) >= self.port_scan_threshold:

                    alerts.append(
                        self._create_alert(
                            alert_type="Port Scanning",
                            severity="High",
                            source_ip=source_ip,
                            destination_ip=destination_ip,
                            description=(
                                f"Source IP {source_ip} attempted "
                                f"connections to {len(unique_ports)} "
                                f"different TCP destination ports "
                                f"within {self.time_window} seconds."
                            ),
                            evidence={
                                "unique_destination_ports": sorted(
                                    unique_ports,
                                    key=str
                                ),
                                "port_count": len(unique_ports),
                                "time_window_seconds": self.time_window
                            }
                        )
                    )

                    # One alert per source/destination pair
                    break

        return alerts

    def detect_repeated_connections(self, packets):

        grouped = defaultdict(list)

        for packet in packets:

            if not self._is_tcp_syn(packet):
                continue

            timestamp = self._timestamp(
                packet.get("timestamp")
            )

            source_ip = packet.get("src_ip")
            destination_ip = packet.get("dst_ip")
            destination_port = packet.get("dst_port")

            if (
                timestamp is None
                or not source_ip
                or not destination_ip
                or destination_port is None
            ):
                continue

            key = (
                source_ip,
                destination_ip,
                destination_port
            )

            grouped[key].append(timestamp)

        alerts = []

        for key, timestamps in grouped.items():

            timestamps.sort()

            left = 0

            for right in range(len(timestamps)):

                while (
                    timestamps[right] - timestamps[left]
                    > self.time_window
                ):
                    left += 1

                attempts = right - left + 1

                if attempts >= self.connection_threshold:

                    source_ip, destination_ip, destination_port = key

                    alerts.append(
                        self._create_alert(
                            alert_type="Repeated Connection Attempts",
                            severity="Medium",
                            source_ip=source_ip,
                            destination_ip=destination_ip,
                            description=(
                                f"Source IP {source_ip} made "
                                f"{attempts} TCP connection attempts "
                                f"to {destination_ip}:{destination_port} "
                                f"within {self.time_window} seconds."
                            ),
                            evidence={
                                "destination_port": destination_port,
                                "connection_attempts": attempts,
                                "time_window_seconds": self.time_window
                            }
                        )
                    )

                    break

        return alerts

    def detect_dns_anomalies(self, dns_records):

        grouped = defaultdict(list)

        for record in dns_records:

            timestamp = self._timestamp(
                record.get("timestamp")
            )

            source_ip = record.get("src_ip")
            query_name = record.get("query_name")

            if (
                timestamp is None
                or not source_ip
                or not query_name
            ):
                continue

            grouped[source_ip].append({
                "timestamp": timestamp,
                "query_name": str(query_name)
            })

        alerts = []

        for source_ip, events in grouped.items():

            events.sort(key=lambda item: item["timestamp"])

            left = 0

            for right in range(len(events)):

                while (
                    events[right]["timestamp"]
                    - events[left]["timestamp"]
                    > self.time_window
                ):
                    left += 1

                window_events = events[left:right + 1]

                query_count = len(window_events)

                if query_count >= self.dns_query_threshold:

                    unique_domains = {
                        event["query_name"]
                        for event in window_events
                    }

                    alerts.append(
                        self._create_alert(
                            alert_type="High DNS Query Activity",
                            severity="Medium",
                            source_ip=source_ip,
                            destination_ip=None,
                            description=(
                                f"Source IP {source_ip} generated "
                                f"{query_count} DNS queries within "
                                f"{self.time_window} seconds."
                            ),
                            evidence={
                                "query_count": query_count,
                                "unique_domains": sorted(unique_domains),
                                "unique_domain_count": len(unique_domains),
                                "time_window_seconds": self.time_window
                            }
                        )
                    )

                    break

        return alerts

    def analyze(self, packets, dns_records=None):

        if dns_records is None:
            dns_records = []

        alerts = []

        alerts.extend(
            self.detect_port_scanning(packets)
        )

        alerts.extend(
            self.detect_repeated_connections(packets)
        )

        alerts.extend(
            self.detect_dns_anomalies(dns_records)
        )

        return alerts
