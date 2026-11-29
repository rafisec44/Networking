"""Presentation helpers for user-friendly values in the Streamlit interface."""
from datetime import datetime, timezone
from zoneinfo import ZoneInfo

_DISPLAY_TIMEZONE = ZoneInfo("Asia/Dhaka")


def format_timestamp(value):
    """Format packet epoch timestamps for display without changing stored data."""
    if value is None or value == "":
        return "Not available"

    try:
        # Scapy stores packet.time as Unix epoch seconds (often a float).
        if isinstance(value, (int, float)):
            epoch = float(value)
        else:
            raw = str(value).strip()
            try:
                epoch = float(raw)
            except (TypeError, ValueError):
                parsed = datetime.fromisoformat(raw.replace("Z", "+00:00"))
                if parsed.tzinfo is None:
                    parsed = parsed.replace(tzinfo=timezone.utc)
                return parsed.astimezone(_DISPLAY_TIMEZONE).strftime(
                    "%d %b %Y, %I:%M:%S %p"
                )

        if not (-62135596800 <= epoch <= 253402300799):
            return str(value)

        return datetime.fromtimestamp(epoch, _DISPLAY_TIMEZONE).strftime(
            "%d %b %Y, %I:%M:%S %p"
        ) + " (BST)"
    except (OverflowError, OSError, TypeError, ValueError):
        return str(value)


def format_packet_timestamps(dataframe):
    """Return a display copy; the database and source records remain untouched."""
    if "timestamp" in dataframe.columns:
        dataframe = dataframe.copy()
        dataframe["timestamp"] = dataframe["timestamp"].map(format_timestamp)
    return dataframe
