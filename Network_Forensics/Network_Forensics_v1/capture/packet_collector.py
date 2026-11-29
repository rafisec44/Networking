import time
import threading

from scapy.all import sniff, PcapWriter


class PacketCollector:
    """Capture live network packets and save them to a PCAP file."""

    def __init__(self):
        self.packet_count = 0
        self.start_time = None
        self.end_time = None
        self.error = None

        self._lock = threading.Lock()

    def capture(
        self,
        interface,
        output_path,
        stop_event,
        duration_seconds=None,
        packet_callback=None
    ):
        """
        Start live packet capture.

        Parameters:
            interface:
                Selected network interface.

            output_path:
                Destination PCAP file path.

            stop_event:
                Threading event used to stop capture.

            duration_seconds:
                Maximum capture duration.
                None means unlimited duration.

            packet_callback:
                Optional function called for every captured packet.
        """

        self.packet_count = 0
        self.error = None
        self.start_time = time.time()

        writer = None

        try:
            writer = PcapWriter(
                output_path,
                append=False,
                sync=True
            )

            def process_packet(packet):
                """Write each captured packet to the PCAP file."""

                if stop_event.is_set():
                    return

                try:
                    writer.write(packet)

                    with self._lock:
                        self.packet_count += 1

                    if packet_callback is not None:
                        packet_callback(packet)

                except Exception as packet_error:
                    self.error = str(packet_error)
                    stop_event.set()

            while not stop_event.is_set():

                # Stop automatically after the selected duration.
                if duration_seconds is not None:
                    elapsed = time.time() - self.start_time

                    if elapsed >= duration_seconds:
                        break

                # Capture packets for a short interval.
                # store=False prevents packets accumulating in RAM.
                sniff(
                    iface=interface,
                    prn=process_packet,
                    store=False,
                    timeout=1,
                    stop_filter=lambda packet: stop_event.is_set()
                )

        except Exception as error:
            self.error = str(error)

        finally:
            if writer is not None:
                try:
                    writer.close()
                except Exception:
                    pass

            self.end_time = time.time()

        return self.get_statistics()

    def get_statistics(self):
        """Return capture statistics."""

        elapsed = 0

        if self.start_time is not None:
            end = self.end_time or time.time()
            elapsed = end - self.start_time

        with self._lock:
            count = self.packet_count

        return {
            "packet_count": count,
            "start_time": self.start_time,
            "end_time": self.end_time,
            "duration_seconds": round(elapsed, 2),
            "error": self.error
        }