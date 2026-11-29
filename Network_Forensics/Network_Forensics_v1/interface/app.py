import streamlit as st

from interface.capture_page import show_capture_page
from interface.investigation_page import show_investigation_page

st.set_page_config(
    page_title="Network Forensics | Incident Investigation",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)


def apply_app_theme():
    st.markdown(
        """
        <style>
        @import url('https://fonts.googleapis.com/css2?family=DM+Sans:wght@400;500;600;700;800&display=swap');
        html, body, [class*="css"] { font-family: 'DM Sans', sans-serif; }
        .stApp { background: #f5f7fb; color: #172033; }
        [data-testid="stHeader"] { background: rgba(245,247,251,.92); }
        [data-testid="stSidebar"] { background: #101b31; border-right: 1px solid #24334d; }
        [data-testid="stSidebar"] * { color: #e8eef9 !important; }
        [data-testid="stSidebar"] [data-testid="stRadio"] label {
            background: #192842; border: 1px solid #2a3b59; border-radius: 10px;
            padding: 10px 12px; margin: 5px 0; transition: .15s ease;
        }
        [data-testid="stSidebar"] [data-testid="stRadio"] label:hover { background: #243958; }
        [data-testid="stSidebar"] [data-testid="stRadio"] label:has(input:checked) {
            background: #254a76; border-color: #5b9be5;
        }
        [data-testid="stSidebar"] [data-testid="stRadio"] > div { gap: 5px; }
        .brand-panel { padding: 18px 14px; border-radius: 15px;
            background: linear-gradient(135deg,#1d3658,#15243d);
            border: 1px solid #344d70; margin-bottom: 22px; }
        .brand-mark { font-size: 28px; }
        .brand-name { font-size: 17px; font-weight: 800; letter-spacing: .2px; }
        .brand-sub { color: #b9c9df !important; font-size: 11px; margin-top: 4px; }
        .page-kicker { color: #3977bb; font-size: 12px; font-weight: 800;
            letter-spacing: 1.4px; text-transform: uppercase; margin-bottom: 4px; }
        .page-hero { background: linear-gradient(120deg,#ffffff,#edf4fc);
            border: 1px solid #e0e8f2; border-radius: 16px; padding: 20px 24px;
            margin: 4px 0 22px 0; box-shadow: 0 4px 18px rgba(31,55,88,.04); }
        .page-hero h1 { margin: 0; color: #14243d; font-size: 27px; font-weight: 800; }
        .page-hero p { color: #63738a; margin: 7px 0 0 0; font-size: 14px; }
        h2, h3 { color: #1a2b45 !important; }
        [data-testid="stMetric"] { background: #fff; border: 1px solid #e3eaf3;
            border-radius: 13px; padding: 14px 16px; box-shadow: 0 3px 12px rgba(31,55,88,.035); }
        [data-testid="stVerticalBlockBorderWrapper"] { border-radius: 13px; }
        div.stButton > button { border-radius: 9px; font-weight: 700; min-height: 42px; }
        div[data-testid="stFileUploader"] { background: #fff; border: 1px dashed #a9bdd5;
            border-radius: 12px; padding: 10px; }
        [data-testid="stDataFrame"] { border: 1px solid #e2e9f2; border-radius: 10px; overflow: hidden; }
        hr { border-color: #e1e8f1; }
        </style>
        """,
        unsafe_allow_html=True
    )


def main():
    apply_app_theme()

    with st.sidebar:
        st.markdown(
            """<div class="brand-panel">
                <div class="brand-mark">🛡️</div>
                <div class="brand-name">NETWORK FORENSICS</div>
                <div class="brand-sub">AUTOMATED INCIDENT INVESTIGATION</div>
            </div>""",
            unsafe_allow_html=True
        )
        st.caption("WORKSPACE")
        page = st.radio(
            "Navigate",
            ["Live Capture", "Investigation"],
            format_func=lambda item: "📡  Live Capture" if item == "Live Capture" else "🔎  Investigation",
            label_visibility="collapsed"
        )
        st.divider()
        st.caption("Collect network evidence, review packet activity, and investigate captured sessions.")
        st.markdown("<div style='height:20px'></div>", unsafe_allow_html=True)
        st.caption("NETWORK FORENSICS TOOLKIT · LOCAL WORKSPACE")

    if page == "Live Capture":
        show_capture_page()
    else:
        show_investigation_page()


if __name__ == "__main__":
    main()
