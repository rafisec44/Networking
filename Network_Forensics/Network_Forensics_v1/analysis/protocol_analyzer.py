from collections import defaultdict


class ProtocolAnalyzer:

    @staticmethod
    def analyze(packets):

        results = defaultdict(lambda: {

            "packet_count": 0,

            "total_bytes": 0,

            "flows": set()

        })

        for packet in packets:

            protocol = packet.get(
                "protocol", "OTHER"
            )

            item = results[protocol]

            item["packet_count"] += 1

            item["total_bytes"] += packet.get(
                "packet_length", 0
            )

            flow_key = (

                packet.get("src_ip"),

                packet.get("dst_ip"),

                packet.get("src_port"),

                packet.get("dst_port"),

                protocol

            )

            item["flows"].add(flow_key)

        output = []

        for protocol, values in results.items():

            output.append({

                "protocol": protocol,

                "packet_count": values["packet_count"],

                "flow_count": len(values["flows"]),

                "total_bytes": values["total_bytes"]

            })

        return sorted(
            output,
            key=lambda x: x["packet_count"],
            reverse=True
        )

    @staticmethod
    def get_related_packets(packets, protocol):

        return [
            packet
            for packet in packets
            if packet.get("protocol") == protocol
        ]