from collections import defaultdict


class IPAnalyzer:

    @staticmethod
    def analyze(packets, ip_type="destination"):

        if ip_type not in ("source", "destination"):

            raise ValueError(
                "ip_type must be source or destination"
            )

        field = (
            "src_ip"
            if ip_type == "source"
            else "dst_ip"
        )

        results = defaultdict(lambda: {

            "packet_count": 0,

            "flow_count": 0,

            "total_bytes": 0,

            "flows": set()

        })

        for packet in packets:

            ip = packet.get(field)

            if not ip:
                continue

            item = results[ip]

            item["packet_count"] += 1

            item["total_bytes"] += packet.get(
                "packet_length", 0
            )

            flow_key = (

                packet.get("src_ip"),

                packet.get("dst_ip"),

                packet.get("src_port"),

                packet.get("dst_port"),

                packet.get("protocol")

            )

            item["flows"].add(flow_key)

        output = []

        for ip, values in results.items():

            output.append({

                "ip": ip,

                "packet_count": values["packet_count"],

                "flow_count": len(values["flows"]),

                "total_bytes": values["total_bytes"]

            })

        return sorted(
            output,
            key=lambda x: x["flow_count"],
            reverse=True
        )

    @staticmethod
    def get_related_packets(packets, ip, ip_type="destination"):

        field = (
            "src_ip"
            if ip_type == "source"
            else "dst_ip"
        )

        return [
            packet
            for packet in packets
            if packet.get(field) == ip
        ]