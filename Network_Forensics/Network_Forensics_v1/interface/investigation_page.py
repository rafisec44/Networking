
import streamlit as st
import pandas as pd

from pathlib import Path
from datetime import datetime

from database import DatabaseManager
from analysis.packet_parser import PacketParser
from interface.packet_details import show_packet_details
from interface.display_utils import format_packet_timestamps


def load_uploaded_pcap(uploaded_file, db):

    capture_directory = (
        Path(__file__).resolve().parent.parent / "captures"
    )

    capture_directory.mkdir(parents=True, exist_ok=True)

    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")

    safe_name = Path(uploaded_file.name).stem
    extension = Path(uploaded_file.name).suffix.lower()

    if extension not in [".pcap", ".pcapng"]:
        st.error("Only PCAP and PCAPNG files are supported.")
        return None

    destination = capture_directory / (
        f"{safe_name}_{timestamp}{extension}"
    )

    capture_id = None
    packet_count = 0

    try:

        with open(destination, "wb") as file:
            file.write(uploaded_file.getvalue())

        capture_id = db.create_capture(
            session_name=safe_name,
            interface="Offline PCAP",
            pcap_path=str(destination)
        )

        progress = st.progress(0)
        message = st.empty()

        # Import packet records
        for batch in PacketParser.parse_pcap(
            str(destination),
            capture_id
        ):

            db.insert_packets(batch)
            packet_count += len(batch)

            message.write(
                f"Imported packets: {packet_count}"
            )

        # Import DNS records
        dns_count = 0

        for dns_batch in PacketParser.parse_dns_pcap(
            str(destination),
            capture_id
        ):

            db.insert_dns_records(dns_batch)
            dns_count += len(dns_batch)

        # Finish capture
        db.finish_capture(
            capture_id=capture_id,
            packet_count=packet_count,
            duration=0,
            status="completed"
        )

        progress.progress(100)

        message.success(
            f"Import completed. "
            f"Packets: {packet_count} | DNS Records: {dns_count}"
        )

        return capture_id

    except Exception as error:

        if capture_id is not None:

            try:
                db.finish_capture(
                    capture_id=capture_id,
                    packet_count=packet_count,
                    duration=0,
                    status="error"
                )
            except Exception:
                pass

        st.error(f"PCAP processing failed: {error}")

        return None


def get_packet_rows(db, capture_id, query, parameters=()):

    with db.connect() as connection:

        rows = connection.execute(
            query,
            (capture_id, *parameters)
        ).fetchall()

        return [dict(row) for row in rows]


def show_related_packets(db, capture_id, condition, parameters):

    query = f"""
        SELECT *
        FROM packets
        WHERE capture_id = ?
        AND {condition}
        ORDER BY packet_index
        LIMIT 1000
    """

    rows = get_packet_rows(
        db,
        capture_id,
        query,
        parameters
    )

    if rows:

        st.dataframe(
            format_packet_timestamps(pd.DataFrame(rows)),
            width="stretch",
            hide_index=True
        )

        st.caption("Showing up to 1000 related packets.")

    else:
        st.info("No related packets found.")


def show_selected_packet(db, capture_id, packet_index):

    packet = db.get_packet(capture_id, packet_index)

    if packet:
        show_packet_details(packet)
    else:
        st.warning("Packet not found.")


def show_investigation_page():

    st.markdown(
        "<div class='page-hero'><div class='page-kicker'>EVIDENCE WORKSPACE</div>"
        "<h1>Network Investigation</h1>"
        "<p>Review captured traffic, explore network entities, and inspect packet-level evidence.</p></div>",
        unsafe_allow_html=True
    )

    st.divider()

    db = DatabaseManager()

    # ==========================================
    # OFFLINE PCAP UPLOAD
    # ==========================================

    st.subheader("📂  Import PCAP Evidence")

    uploaded_file = st.file_uploader(
        "Upload PCAP or PCAPNG file",
        type=["pcap", "pcapng"]
    )

    if uploaded_file is not None:

        if st.button("Import PCAP File"):

            with st.spinner("Processing capture file..."):

                capture_id = load_uploaded_pcap(
                    uploaded_file,
                    db
                )

            if capture_id is not None:

                st.session_state.selected_capture_id = capture_id
                st.rerun()

    st.divider()

    # ==========================================
    # CAPTURE SESSION SELECTION
    # ==========================================

    captures = db.get_captures()

    if not captures:

        st.info(
            "No capture records available. "
            "Import a PCAP file or start live capture."
        )

        return

    capture_options = {
        f'{item["id"]} - {item["session_name"]} ({item["status"]})':
        item["id"]
        for item in captures
    }

    saved_capture_id = st.session_state.get(
        "selected_capture_id"
    )

    option_labels = list(capture_options.keys())

    default_index = 0

    for index, label in enumerate(option_labels):

        if capture_options[label] == saved_capture_id:
            default_index = index
            break

    selected_label = st.selectbox(
        "Select Capture Session",
        option_labels,
        index=default_index
    )

    capture_id = capture_options[selected_label]

    st.session_state.selected_capture_id = capture_id

    capture = db.get_capture(capture_id)

    # ==========================================
    # CAPTURE INFORMATION
    # ==========================================

    col1, col2, col3 = st.columns(3)

    with col1:
        st.metric("Capture ID", capture_id)

    with col2:
        st.metric(
            "Packets",
            db.get_packet_count(capture_id)
        )

    with col3:
        st.metric(
            "Status",
            capture["status"]
        )

    st.divider()

    # ==========================================
    # INVESTIGATION MENUS
    # ==========================================

    menu = st.selectbox(
        "Investigation Menu",
        [
            "All Packets",
            "All Destination IPs",
            "All Source IPs",
            "All Source Ports",
            "All Destination Ports",
            "All Protocols"
        ]
    )

    st.divider()

    # ==========================================
    # 1. ALL PACKETS
    # ==========================================

    if menu == "All Packets":

        st.subheader("📦  All Packets")

        packets = db.get_packets(
            capture_id,
            limit=500
        )

        if packets:

            dataframe = format_packet_timestamps(pd.DataFrame(packets))

            columns = [
                "packet_index",
                "timestamp",
                "src_ip",
                "dst_ip",
                "protocol",
                "src_port",
                "dst_port",
                "length"
            ]

            available = [
                column for column in columns
                if column in dataframe.columns
            ]

            st.dataframe(
                dataframe[available],
                width="stretch",
                hide_index=True
            )

            packet_indices = [
                item["packet_index"]
                for item in packets
            ]

            selected_packet = st.selectbox(
                "Select Packet Index",
                packet_indices
            )

            if st.button("View Packet Details"):

                show_selected_packet(
                    db,
                    capture_id,
                    selected_packet
                )

            st.caption(
                "Showing up to 500 packets."
            )

        else:
            st.info("No packet records found.")

    # ==========================================
    # 2. ALL DESTINATION IPs
    # ==========================================

    elif menu == "All Destination IPs":

        st.subheader("All Destination IPs")

        query = """
            SELECT
                dst_ip,
                COUNT(*) AS packet_count,
                COUNT(DISTINCT
                    src_ip || '|' ||
                    dst_ip || '|' ||
                    COALESCE(src_port, -1) || '|' ||
                    COALESCE(dst_port, -1) || '|' ||
                    protocol
                ) AS flow_count,
                SUM(length) AS total_bytes
            FROM packets
            WHERE capture_id = ?
            AND dst_ip IS NOT NULL
            GROUP BY dst_ip
            ORDER BY flow_count DESC
        """

        rows = get_packet_rows(
            db,
            capture_id,
            query
        )

        if rows:

            st.dataframe(
                pd.DataFrame(rows),
                width="stretch",
                hide_index=True
            )

            selected_ip = st.selectbox(
                "Select Destination IP",
                [row["dst_ip"] for row in rows]
            )

            if st.button("View Related Packets"):

                show_related_packets(
                    db,
                    capture_id,
                    "dst_ip = ?",
                    (selected_ip,)
                )

        else:
            st.info("No destination IP records found.")

    # ==========================================
    # 3. ALL SOURCE IPs
    # ==========================================

    elif menu == "All Source IPs":

        st.subheader("All Source IPs")

        query = """
            SELECT
                src_ip,
                COUNT(*) AS packet_count,
                COUNT(DISTINCT
                    src_ip || '|' ||
                    dst_ip || '|' ||
                    COALESCE(src_port, -1) || '|' ||
                    COALESCE(dst_port, -1) || '|' ||
                    protocol
                ) AS flow_count,
                SUM(length) AS total_bytes
            FROM packets
            WHERE capture_id = ?
            AND src_ip IS NOT NULL
            GROUP BY src_ip
            ORDER BY flow_count DESC
        """

        rows = get_packet_rows(
            db,
            capture_id,
            query
        )

        if rows:

            st.dataframe(
                pd.DataFrame(rows),
                width="stretch",
                hide_index=True
            )

            selected_ip = st.selectbox(
                "Select Source IP",
                [row["src_ip"] for row in rows]
            )

            if st.button("View Related Packets"):

                show_related_packets(
                    db,
                    capture_id,
                    "src_ip = ?",
                    (selected_ip,)
                )

        else:
            st.info("No source IP records found.")

    # ==========================================
    # 4. ALL SOURCE PORTS
    # ==========================================

    elif menu == "All Source Ports":

        st.subheader("All Source Ports")

        query = """
            SELECT
                src_port,
                protocol,
                COUNT(*) AS packet_count,
                COUNT(DISTINCT
                    src_ip || '|' ||
                    dst_ip || '|' ||
                    COALESCE(src_port, -1) || '|' ||
                    COALESCE(dst_port, -1) || '|' ||
                    protocol
                ) AS flow_count
            FROM packets
            WHERE capture_id = ?
            AND src_port IS NOT NULL
            GROUP BY src_port, protocol
            ORDER BY flow_count DESC
        """

        rows = get_packet_rows(
            db,
            capture_id,
            query
        )

        if rows:

            st.dataframe(
                pd.DataFrame(rows),
                width="stretch",
                hide_index=True
            )

            options = [
                f'{row["src_port"]} / {row["protocol"]}'
                for row in rows
            ]

            selected = st.selectbox(
                "Select Source Port",
                options
            )

            selected_row = rows[options.index(selected)]

            if st.button("View Related Packets"):

                show_related_packets(
                    db,
                    capture_id,
                    "src_port = ? AND protocol = ?",
                    (
                        selected_row["src_port"],
                        selected_row["protocol"]
                    )
                )

        else:
            st.info("No source port records found.")

    # ==========================================
    # 5. ALL DESTINATION PORTS
    # ==========================================

    elif menu == "All Destination Ports":

        st.subheader("All Destination Ports")

        query = """
            SELECT
                dst_port,
                protocol,
                COUNT(*) AS packet_count,
                COUNT(DISTINCT
                    src_ip || '|' ||
                    dst_ip || '|' ||
                    COALESCE(src_port, -1) || '|' ||
                    COALESCE(dst_port, -1) || '|' ||
                    protocol
                ) AS flow_count
            FROM packets
            WHERE capture_id = ?
            AND dst_port IS NOT NULL
            GROUP BY dst_port, protocol
            ORDER BY flow_count DESC
        """

        rows = get_packet_rows(
            db,
            capture_id,
            query
        )

        if rows:

            st.dataframe(
                pd.DataFrame(rows),
                width="stretch",
                hide_index=True
            )

            options = [
                f'{row["dst_port"]} / {row["protocol"]}'
                for row in rows
            ]

            selected = st.selectbox(
                "Select Destination Port",
                options
            )

            selected_row = rows[options.index(selected)]

            if st.button("View Related Packets"):

                show_related_packets(
                    db,
                    capture_id,
                    "dst_port = ? AND protocol = ?",
                    (
                        selected_row["dst_port"],
                        selected_row["protocol"]
                    )
                )

        else:
            st.info("No destination port records found.")

    # ==========================================
    # 6. ALL PROTOCOLS
    # ==========================================

    elif menu == "All Protocols":

        st.subheader("All Protocols")

        query = """
            SELECT
                protocol,
                COUNT(*) AS packet_count,
                SUM(length) AS total_bytes
            FROM packets
            WHERE capture_id = ?
            GROUP BY protocol
            ORDER BY packet_count DESC
        """

        rows = get_packet_rows(
            db,
            capture_id,
            query
        )

        if rows:

            st.dataframe(
                pd.DataFrame(rows),
                width="stretch",
                hide_index=True
            )

            selected_protocol = st.selectbox(
                "Select Protocol",
                [row["protocol"] for row in rows]
            )

            if st.button("View Related Packets"):

                show_related_packets(
                    db,
                    capture_id,
                    "protocol = ?",
                    (selected_protocol,)
                )

        else:
            st.info("No protocol records found.")
