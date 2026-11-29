import re
import threading
from pathlib import Path
from datetime import datetime

from capture.packet_collector import PacketCollector


class CaptureManager:
    """Manage background packet capture sessions."""

    def __init__(self):
        self.project_root = Path(__file__).resolve().parent.parent
        self.capture_directory = self.project_root / "captures"

        self.capture_directory.mkdir(
            parents=True,
            exist_ok=True
        )

        self.collector = None
        self.capture_thread = None
        self.stop_event = threading.Event()

        self.interface = None
        self.output_path = None
        self.duration_seconds = None

        self.status = "idle"
        self.statistics = {}

        self._lock = threading.Lock()

    def start_capture(
        self,
        interface,
        duration_minutes=None,
        output_name=None
    ):
        """
        Start packet capture in a background thread.

        Parameters:
            interface:
                Selected network interface.

            duration_minutes:
                Capture duration in minutes.
                None means unlimited capture.

            output_name:
                Optional PCAP filename.
        """

        with self._lock:

            if (
                self.capture_thread is not None
                and self.capture_thread.is_alive()
            ):
                return {
                    "success": False,
                    "message": "A capture session is already running."
                }

            if not interface:
                return {
                    "success": False,
                    "message": "Please select a network interface."
                }

            if duration_minutes is not None:
                try:
                    duration_minutes = float(duration_minutes)

                    if duration_minutes <= 0:
                        return {
                            "success": False,
                            "message": "Duration must be greater than zero."
                        }

                except (TypeError, ValueError):
                    return {
                        "success": False,
                        "message": "Invalid capture duration."
                    }

            # Convert minutes into seconds.
            self.duration_seconds = (
                duration_minutes * 60
                if duration_minutes is not None
                else None
            )

            # Generate a unique filename.
            if output_name:
                safe_name = re.sub(
                    r"[^A-Za-z0-9_-]",
                    "_",
                    Path(output_name).stem
                )

                if not safe_name:
                    safe_name = "capture"
            else:
                safe_name = "capture"

            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")

            filename = f"{safe_name}_{timestamp}.pcap"

            self.output_path = self.capture_directory / filename

            self.interface = interface
            self.collector = PacketCollector()

            self.stop_event.clear()
            self.statistics = {}
            self.status = "starting"

            self.capture_thread = threading.Thread(
                target=self._capture_worker,
                daemon=True
            )

            self.capture_thread.start()

        return {
            "success": True,
            "message": "Capture started.",
            "interface": self.interface,
            "output_path": str(self.output_path)
        }

    def _capture_worker(self):
        """Run packet capture in the background."""

        self.status = "running"

        try:
            self.statistics = self.collector.capture(
                interface=self.interface,
                output_path=str(self.output_path),
                stop_event=self.stop_event,
                duration_seconds=self.duration_seconds
            )

            if self.statistics.get("error"):
                self.status = "error"

            else:
                self.status = "stopped"

        except Exception as error:
            self.status = "error"

            self.statistics = {
                "error": str(error)
            }

    def stop_capture(self):
        """Request the running capture to stop."""

        if (
            self.capture_thread is None
            or not self.capture_thread.is_alive()
        ):
            return {
                "success": False,
                "message": "No active capture session."
            }

        self.stop_event.set()

        return {
            "success": True,
            "message": "Capture stop requested."
        }

    def get_status(self):
        """Return current capture status and statistics."""

        packet_count = 0

        if self.collector is not None:
            packet_count = self.collector.packet_count

        return {
            "status": self.status,
            "interface": self.interface,
            "output_path": (
                str(self.output_path)
                if self.output_path
                else None
            ),
            "packet_count": packet_count,
            "statistics": self.statistics
        }

    def is_running(self):
        """Check whether capture is currently running."""

        return (
            self.capture_thread is not None
            and self.capture_thread.is_alive()
        )