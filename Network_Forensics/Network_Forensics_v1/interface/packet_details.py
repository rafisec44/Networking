
import streamlit as st

from interface.display_utils import format_timestamp


def show_packet_details(packet):

    st.divider()

    st.subheader("🔬  Packet Details")

    if not packet:
        st.warning("No packet information available.")
        return

    # Basic information
    st.markdown("### Basic Information")

    col1, col2 = st.columns(2)

    with col1:

        st.write("**Packet Index:**", packet.get("packet_index"))
        st.write("**Date & Time:**", format_timestamp(packet.get("timestamp")))
        st.write("**Protocol:**", packet.get("protocol"))
        st.write("**Packet Length:**", packet.get("length"))

    with col2:

        st.write("**Source IP:**", packet.get("src_ip"))
        st.write("**Destination IP:**", packet.get("dst_ip"))
        st.write("**Source Port:**", packet.get("src_port"))
        st.write("**Destination Port:**", packet.get("dst_port"))

    st.divider()

    # Network information
    st.markdown("### Network Information")

    col1, col2 = st.columns(2)

    with col1:
        st.write("**TTL:**", packet.get("ttl"))

    with col2:
        st.write("**TCP Flags:**", packet.get("flags"))

    st.divider()

    # Application protocol
    st.markdown("### Application Information")

    st.write(
        "**Application Protocol:**",
        packet.get("app_protocol") or "Not identified"
    )

    st.divider()

    # PCAP evidence
    st.markdown("### Evidence Information")

    st.write(
        "**PCAP File:**",
        packet.get("pcap_path") or "Not available"
    )

    st.write(
        "**Capture ID:**",
        packet.get("capture_id")
    )

    # Payload preview
    st.markdown("### Payload Preview")

    payload = packet.get("payload_preview")

    if payload:

        st.code(
            str(payload),
            language="text"
        )

    else:

        st.info("No payload preview available.")

    st.caption(
        "Packet details are based on the metadata extracted "
        "from the original PCAP evidence."
    )
