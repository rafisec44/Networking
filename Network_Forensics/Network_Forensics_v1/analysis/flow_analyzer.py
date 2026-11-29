from collections import defaultdict


class FlowAnalyzer:

    @staticmethod
    def create_flow_key(packet):

        src = packet.get("src_ip")
        dst = packet.get("dst_ip")

        sport = packet.get("src_port")
        dport = packet.get("dst_port")

        protocol = packet.get("protocol")

        forward = (
            str(src),
            str(dst),
            sport,
            dport,
            protocol
        )

        reverse = (
            str(dst),
            str(src),
            dport,
            sport,
            protocol
        )

        return min(forward, reverse)

    @staticmethod
    def analyze_packets(packets):

        flows = defaultdict(lambda: {

            "first_seen": None,

            "last_seen": None,

            "packet_count": 0,

            "total_bytes": 0

        })

        for packet in packets:

            key = FlowAnalyzer.create_flow_key(packet)

            timestamp = packet.get("timestamp")

            packet_length = packet.get(
                "packet_length", 0
            )

            flow = flows[key]

            if flow["first_seen"] is None:

                flow["first_seen"] = timestamp

            else:

                flow["first_seen"] = min(
                    flow["first_seen"],
                    timestamp
                )

            flow["last_seen"] = (
                timestamp if flow["last_seen"] is None
                else max(flow["last_seen"], timestamp)
            )

            flow["packet_count"] += 1

            flow["total_bytes"] += packet_length

        results = []

        for key, values in flows.items():

            src, dst, sport, dport, protocol = key

            results.append({

                "src_ip": src,

                "dst_ip": dst,

                "src_port": sport,

                "dst_port": dport,

                "protocol": protocol,

                "first_seen": values["first_seen"],

                "last_seen": values["last_seen"],

                "packet_count": values["packet_count"],

                "total_bytes": values["total_bytes"]

            })

        return sorted(
            results,
            key=lambda x: x["packet_count"],
            reverse=True
        )