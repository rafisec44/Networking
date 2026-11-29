
from scapy.utils import PcapReader
from scapy.layers.inet import IP, TCP, UDP, ICMP
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import ARP
from scapy.layers.dns import DNS, DNSQR
from scapy.packet import Raw


class PacketParser:

    # ==========================================
    # 1. Extract Source and Destination IP
    # ==========================================

    @staticmethod
    def get_ip_addresses(packet):

        src_ip = None
        dst_ip = None

        if IP in packet:
            src_ip = packet[IP].src
            dst_ip = packet[IP].dst

        elif IPv6 in packet:
            src_ip = packet[IPv6].src
            dst_ip = packet[IPv6].dst

        elif ARP in packet:
            src_ip = packet[ARP].psrc
            dst_ip = packet[ARP].pdst

        return src_ip, dst_ip

    # ==========================================
    # 2. Identify Network Protocol
    # ==========================================

    @staticmethod
    def get_protocol(packet):

        if TCP in packet:
            return "TCP"

        if UDP in packet:
            return "UDP"

        if ICMP in packet:
            return "ICMP"

        if ARP in packet:
            return "ARP"

        return "OTHER"

    # ==========================================
    # 3. Extract Application Protocol
    # ==========================================

    @staticmethod
    def get_application_protocol(packet):

        if DNS in packet:
            return "DNS"

        if TCP in packet:
            port = packet[TCP].sport

            if port in (80, 8080):
                return "HTTP"

            if port == 443:
                return "HTTPS"

            if port == 22:
                return "SSH"

            if port == 21:
                return "FTP"

        if UDP in packet:
            sport = packet[UDP].sport
            dport = packet[UDP].dport

            if sport == 53 or dport == 53:
                return "DNS"

            if sport == 67 or dport == 67:
                return "DHCP"

        return "OTHER"

    # ==========================================
    # 4. Extract TCP Flags
    # ==========================================

    @staticmethod
    def get_tcp_flags(packet):

        if TCP in packet:
            return str(packet[TCP].flags)

        return None

    # ==========================================
    # 5. Extract Packet Length
    # ==========================================

    @staticmethod
    def get_packet_length(packet):

        try:
            return len(packet)
        except Exception:
            return 0

    # ==========================================
    # 6. Extract Payload Preview
    # ==========================================

    @staticmethod
    def get_payload_preview(packet):

        if Raw in packet:

            try:
                payload = bytes(packet[Raw].load[:100])
                return payload.hex()

            except Exception:
                return None

        return None

    # ==========================================
    # 7. Parse Single Packet
    # ==========================================

    @staticmethod
    def parse_packet(packet, capture_id, packet_index, pcap_path=None):

        try:

            src_ip, dst_ip = PacketParser.get_ip_addresses(packet)

            src_port = None
            dst_port = None

            if TCP in packet:

                src_port = int(packet[TCP].sport)
                dst_port = int(packet[TCP].dport)

            elif UDP in packet:

                src_port = int(packet[UDP].sport)
                dst_port = int(packet[UDP].dport)

            protocol = PacketParser.get_protocol(packet)

            app_protocol = PacketParser.get_application_protocol(packet)

            ttl = None

            if IP in packet:
                ttl = int(packet[IP].ttl)

            elif IPv6 in packet:
                ttl = int(packet[IPv6].hlim)

            return {

                "capture_id": capture_id,

                "packet_index": packet_index,

                "timestamp": float(packet.time),

                "src_ip": src_ip,

                "dst_ip": dst_ip,

                "src_port": src_port,

                "dst_port": dst_port,

                "protocol": protocol,

                "app_protocol": app_protocol,

                "length": PacketParser.get_packet_length(packet),

                "flags": PacketParser.get_tcp_flags(packet),

                "ttl": ttl,

                "pcap_path": str(pcap_path) if pcap_path else None,

                "payload_preview": PacketParser.get_payload_preview(packet)

            }

        except Exception as error:

            print(
                f"Packet parsing error at packet {packet_index}: {error}"
            )

            return None

    # ==========================================
    # 8. Parse DNS Record
    # ==========================================

    @staticmethod
    def parse_dns_record(packet, capture_id, packet_index):

        if DNS not in packet:
            return None

        try:

            dns_layer = packet[DNS]

            query = dns_layer.qd

            if query is None:
                return None

            # Scapy can return DNS questions as a list.

            if isinstance(query, list):
                questions = query

            else:
                questions = [query]

            # Find the first valid DNS question.

            dns_question = next(
                (
                    item for item in questions
                    if isinstance(item, DNSQR)
                ),
                None
            )

            if dns_question is None:
                return None

            raw_name = dns_question.qname

            if isinstance(raw_name, bytes):

                query_name = raw_name.decode(
                    "utf-8",
                    errors="replace"
                ).rstrip(".")

            else:

                query_name = str(raw_name).rstrip(".")

            src_ip, dst_ip = PacketParser.get_ip_addresses(packet)

            return {

                "capture_id": capture_id,

                "packet_index": packet_index,

                "timestamp": float(packet.time),

                "src_ip": src_ip,

                "dst_ip": dst_ip,

                "query_name": query_name,

                "query_type": int(dns_question.qtype),

                "response": (
                    "response" if dns_layer.qr else "query"
                )

            }

        except Exception as error:

            print(
                f"DNS parsing error at packet {packet_index}: {error}"
            )

            return None

    # ==========================================
    # 9. Parse PCAP File in Batches
    # ==========================================

    @staticmethod
    def parse_pcap(pcap_path, capture_id, batch_size=500):

        batch = []

        packet_index = 0

        with PcapReader(str(pcap_path)) as reader:

            for packet in reader:

                packet_index += 1

                try:

                    record = PacketParser.parse_packet(
                        packet,
                        capture_id,
                        packet_index,
                        pcap_path
                    )

                    if record:
                        batch.append(record)

                    if len(batch) >= batch_size:

                        yield batch

                        batch = []

                except Exception as error:

                    print(
                        f"Packet {packet_index} skipped: {error}"
                    )

        if batch:
            yield batch

    # ==========================================
    # 10. Parse DNS from PCAP in Batches
    # ==========================================

    @staticmethod
    def parse_dns_pcap(pcap_path, capture_id, batch_size=500):

        batch = []

        packet_index = 0

        with PcapReader(str(pcap_path)) as reader:

            for packet in reader:

                packet_index += 1

                if DNS not in packet:
                    continue

                try:

                    dns_record = PacketParser.parse_dns_record(
                        packet,
                        capture_id,
                        packet_index
                    )

                    if dns_record:

                        batch.append(dns_record)

                    if len(batch) >= batch_size:

                        yield batch

                        batch = []

                except Exception as error:

                    print(
                        f"DNS packet {packet_index} skipped: {error}"
                    )

        if batch:
            yield batch
