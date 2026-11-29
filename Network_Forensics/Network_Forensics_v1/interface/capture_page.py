
import time
import streamlit as st

from pathlib import Path

from capture import CaptureManager, InterfaceManager
from database import DatabaseManager
from analysis.packet_parser import PacketParser


def initialize_capture_state():

    if "capture_manager" not in st.session_state:
        st.session_state.capture_manager = CaptureManager()

    if "database_manager" not in st.session_state:
        st.session_state.database_manager = DatabaseManager()

    if "capture_db_id" not in st.session_state:
        st.session_state.capture_db_id = None

    if "capture_finalized" not in st.session_state:
        st.session_state.capture_finalized = False


def save_capture_metadata():

    manager = st.session_state.capture_manager
    db = st.session_state.database_manager

    capture_id = st.session_state.capture_db_id

    if capture_id is None:
        return

    if manager.is_running():
        return

    if st.session_state.capture_finalized:
        return

    status = manager.get_status()

    statistics = status.get("statistics", {})

    packet_count = statistics.get("packet_count", 0)
    duration = statistics.get("duration_seconds", 0)
    error = statistics.get("error")

    pcap_path = manager.output_path

    final_status = "error" if error else "completed"

    try:

        if pcap_path and Path(pcap_path).is_file():

            # ------------------------------------------
            # 1. Extract Packet Records
            # ------------------------------------------

            for batch in PacketParser.parse_pcap(
                str(pcap_path),
                capture_id
            ):

                db.insert_packets(batch)

            # ------------------------------------------
            # 2. Extract DNS Records
            # ------------------------------------------

            dns_count = 0

            for dns_batch in PacketParser.parse_dns_pcap(
                str(pcap_path),
                capture_id
            ):

                db.insert_dns_records(dns_batch)

                dns_count += len(dns_batch)

            st.success(
                f"Packet metadata processed successfully. "
                f"DNS records: {dns_count}"
            )

        else:

            if not error:
                final_status = "error"
                st.error("Saved PCAP file was not found.")

        # ------------------------------------------
        # 3. Finalize Capture Database Record
        # ------------------------------------------

        db.finish_capture(
            capture_id=capture_id,
            packet_count=packet_count,
            duration=duration,
            status=final_status
        )

    except Exception as parse_error:

        final_status = "error"

        st.error(
            f"Capture metadata processing failed: {parse_error}"
        )

        try:

            db.finish_capture(
                capture_id=capture_id,
                packet_count=packet_count,
                duration=duration,
                status="error"
            )

        except Exception as database_error:

            st.error(
                f"Database finalization failed: {database_error}"
            )

    st.session_state.capture_finalized = True


def show_capture_page():

    initialize_capture_state()

    manager = st.session_state.capture_manager
    db = st.session_state.database_manager

    st.markdown(
        "<div class='page-hero'><div class='page-kicker'>REAL-TIME MONITORING</div>"
        "<h1>Live Network Capture</h1>"
        "<p>Choose a network adapter, configure a capture session, and collect traffic for later investigation.</p></div>",
        unsafe_allow_html=True
    )

    st.divider()

    # --------------------------------------------------
    # 1. Network Interface Selection
    # --------------------------------------------------

    st.subheader("🌐  1. Select Network Interface")

    interfaces = InterfaceManager.get_interfaces()

    usable_interfaces = [
        interface
        for interface in interfaces
        if interface.get("ip")
    ]

    if not usable_interfaces:

        st.error(
            "No usable network interfaces found. "
            "Check Npcap installation."
        )

        return

    interface_options = {}

    for interface in usable_interfaces:

        display_name = interface.get(
            "display_name",
            "Unknown Interface"
        )

        description = interface.get(
            "description",
            ""
        )

        ip = interface.get("ip") or "No IP"
        mac = interface.get("mac") or "No MAC"

        label = (
            f"{display_name} | "
            f"{ip} | "
            f"{mac}"
        )

        interface_options[label] = interface

    selected_label = st.selectbox(
        "Available Network Interfaces",
        list(interface_options.keys())
    )

    selected_interface_data = interface_options[selected_label]

    selected_interface = selected_interface_data["name"]

    selected_interface_name = (
        selected_interface_data["display_name"]
    )

    st.caption(
        f"Adapter: {selected_interface_name}"
    )

    st.caption(
        f"Description: {selected_interface_data['description']}"
    )

    st.divider()

    # --------------------------------------------------
    # 2. Capture Configuration
    # --------------------------------------------------

    st.subheader("⚙️  2. Capture Configuration")

    duration_mode = st.radio(
        "Capture Duration",
        [
            "Unlimited",
            "Set Duration"
        ],
        horizontal=True
    )

    duration_minutes = None

    if duration_mode == "Set Duration":

        duration_minutes = st.number_input(
            "Duration (minutes)",
            min_value=1,
            max_value=10080,
            value=10,
            step=1
        )

    session_name = st.text_input(
        "Capture Session Name",
        value="Network_Capture"
    )

    st.divider()

    # --------------------------------------------------
    # 3. Capture Controls
    # --------------------------------------------------

    st.subheader("🎛️  3. Capture Controls")

    col1, col2 = st.columns(2)

    with col1:

        start_clicked = st.button(
            "Start Capture",
            type="primary",
            width="stretch",
            disabled=manager.is_running()
        )

    with col2:

        stop_clicked = st.button(
            "Stop Capture",
            width="stretch",
            disabled=not manager.is_running()
        )

    # ------------------------------------------
    # Start Capture
    # ------------------------------------------

    if start_clicked:

        if not session_name.strip():

            st.error("Please enter a session name.")

        else:

            result = manager.start_capture(
                interface=selected_interface,
                duration_minutes=duration_minutes,
                output_name=session_name
            )

            if result["success"]:

                try:

                    capture_id = db.create_capture(
                        session_name=session_name,
                        interface=selected_interface_name,
                        pcap_path=result["output_path"]
                    )

                    st.session_state.capture_db_id = capture_id

                    st.session_state.capture_finalized = False

                    st.success(
                        "Capture started successfully."
                    )

                    st.rerun()

                except Exception as database_error:

                    manager.stop_capture()

                    st.error(
                        f"Could not create capture database record: "
                        f"{database_error}"
                    )

            else:

                st.error(result["message"])

    # ------------------------------------------
    # Stop Capture
    # ------------------------------------------

    if stop_clicked:

        result = manager.stop_capture()

        if result["success"]:

            st.warning("Stopping capture...")

        else:

            st.error(result["message"])

    # --------------------------------------------------
    # 4. Capture Status
    # --------------------------------------------------

    st.divider()

    st.subheader("📊  4. Capture Status")

    if manager.is_running():

        status = manager.get_status()

        col1, col2 = st.columns(2)

        with col1:

            st.metric(
                "Captured Packets",
                status["packet_count"]
            )

        with col2:

            st.metric(
                "Status",
                status["status"].upper()
            )

        st.info(
            "Capture is running. "
            "You can stop it at any time."
        )

        time.sleep(1)

        st.rerun()

    else:

        # ------------------------------------------
        # Save Metadata After Capture Stops
        # ------------------------------------------

        if (
            st.session_state.capture_db_id is not None
            and not st.session_state.capture_finalized
        ):

            save_capture_metadata()

        status = manager.get_status()

        if status["output_path"]:

            st.write(
                "**Capture Status:**",
                status["status"]
            )

            st.write(
                "**Interface:**",
                status["interface"]
            )

            st.write(
                "**PCAP File:**",
                status["output_path"]
            )

            st.write(
                "**Total Packets:**",
                status["statistics"].get("packet_count", 0)
            )

            error = status["statistics"].get("error")

            if error:

                st.error(f"Capture error: {error}")

            elif status["status"] in ("stopped", "completed"):

                st.success(
                    "Capture completed or stopped."
                )

        else:

            st.info(
                "No capture session has started yet."
            )
