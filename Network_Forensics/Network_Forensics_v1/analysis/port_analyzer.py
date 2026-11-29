from collections import defaultdict


class PortAnalyzer:

    @staticmethod
    def analyze(packets, port_type="destination"):

        if port_type not in ("source", "destination"):

            raise ValueError(
                "port_type must be source or destination"
            )

        field = (
            "src_port"
            if port_type == "source"
            else "dst_port"
        )

        results = defaultdict(lambda: {

            "packet_count": 0,

            "flows": set(),

            "protocols": set()

        })

        for packet in packets:

            port = packet.get(field)

            if port is None:
                continue

            item = results[port]

            item["packet_count"] += 1

            item["protocols"].add(
                packet.get("protocol")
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

        for port, values in results.items():

            output.append({

                "port": port,

                "packet_count": values["packet_count"],

                "flow_count": len(values["flows"]),

                "protocols": sorted(
                    p for p in values["protocols"] if p
                )

            })

        return sorted(
            output,
            key=lambda x: x["flow_count"],
            reverse=True
        )

    @staticmethod
    def get_related_packets(packets, port, port_type="destination"):

        field = (
            "src_port"
            if port_type == "source"
            else "dst_port"
        )

        return [
            packet
            for packet in packets
            if packet.get(field) == port
        ]