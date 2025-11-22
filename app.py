# app.py

import io
from datetime import datetime

import pandas as pd
import streamlit as st

from config import (
    ONIONOO_DETAILS_URL,
    MAX_RELAYS_DISPLAY,
)
from tor_data import fetch_tor_relays
from pcap_parser import parse_network_file, filter_tor_like_flows
from correlator import correlate_flows_with_relays
from reporter import generate_html_report

st.set_page_config(
    page_title="TOR-UNVEIL",
    layout="wide"
)

st.sidebar.title("TOR-UNVEIL")
page = st.sidebar.radio(
    "Navigation",
    ["Overview", "TOR Network", "PCAP Analysis", "Correlation Results", "Forensic Report"]
)

# Session state
if "relays" not in st.session_state:
    st.session_state.relays = []
if "flows" not in st.session_state:
    st.session_state.flows = []
if "tor_flows" not in st.session_state:
    st.session_state.tor_flows = []
if "corr_results" not in st.session_state:
    st.session_state.corr_results = []

# --- Pages ---

if page == "Overview":
    st.title("TOR-UNVEIL – Correlation-Based Analytical System")

    st.markdown("""
    **TOR-UNVEIL** is a prototype system that correlates lawfully obtained
    network logs (PCAP/CSV) with **public TOR relay metadata** to identify
    **probable TOR entry nodes** and generate **probabilistic origin leads**.

    > ⚠️ **Legal & Ethical Use**  
    > This tool is intended for use by authorised investigators on
    > lawfully captured traffic only. Outputs are **probabilistic** and must
    > be treated as **investigative leads**, not conclusive attribution.
    """)

    col1, col2, col3 = st.columns(3)
    col1.metric("Relays in memory", len(st.session_state.relays))
    col2.metric("Parsed flows", len(st.session_state.flows))
    col3.metric("TOR-like flows", len(st.session_state.tor_flows))

    st.subheader("Workflow")
    st.markdown("""
    1. **Fetch TOR relays** from Onionoo (TOR directory API).  
    2. **Upload PCAP/CSV logs** and extract flows.  
    3. **Filter TOR-like traffic** and run correlation.  
    4. **Rank probable entry nodes** with confidence scores.  
    5. **Export forensic-style report** (HTML → PDF).
    """)

elif page == "TOR Network":
    st.title("TOR Network View")

    if st.button("Fetch Latest TOR Relays from Onionoo"):
        with st.spinner("Contacting Onionoo and fetching active relays..."):
            try:
                relays = fetch_tor_relays(ONIONOO_DETAILS_URL)
                st.session_state.relays = relays
                st.success(f"Fetched {len(relays)} active relays.")
            except Exception as e:
                st.error(f"Failed to fetch relays: {e}")

    relays = st.session_state.relays
    if not relays:
        st.info("No relays in memory. Click the button above to fetch from Onionoo.")
    else:
        st.write(f"Showing up to {MAX_RELAYS_DISPLAY} relays:")
        df = pd.DataFrame([
            {
                "Nickname": r.nickname,
                "IP": r.ip,
                "ORPort": r.or_port,
                "Role": r.role,
                "Bandwidth (B/s)": r.bandwidth,
                "Country": r.country,
                "Last Seen": r.last_seen,
            }
            for r in relays[:MAX_RELAYS_DISPLAY]
        ])
        st.dataframe(df, use_container_width=True)

elif page == "PCAP Analysis":
    st.title("PCAP / Log Ingestion")

    uploaded = st.file_uploader(
        "Upload network capture (PCAP/PCAPNG/CSV)",
        type=["pcap", "pcapng", "csv"]
    )

    if uploaded is not None:
        st.write("File name:", uploaded.name)
        if st.button("Parse File"):
            with st.spinner("Parsing network file and extracting flows..."):
                try:
                    flows = parse_network_file(uploaded)
                    st.session_state.flows = flows
                    st.success(f"Parsed {len(flows)} total flows/packets.")
                except Exception as e:
                    st.error(f"Error parsing file: {e}")

    flows = st.session_state.flows
    if flows:
        st.subheader("Basic Statistics")

        tor_like = filter_tor_like_flows(flows)
        st.session_state.tor_flows = tor_like

        col1, col2 = st.columns(2)
        col1.metric("Total flows", len(flows))
        col2.metric("TOR-like flows (ports)", len(tor_like))

        if tor_like:
            st.subheader("Sample of TOR-like flows")
            df_flows = pd.DataFrame([
                {
                    "Timestamp": f.timestamp,
                    "Src IP": f.src_ip,
                    "Src Port": f.src_port,
                    "Dst IP": f.dst_ip,
                    "Dst Port": f.dst_port,
                    "Protocol": f.protocol,
                    "Length": f.length,
                }
                for f in tor_like[:200]
            ])
            st.dataframe(df_flows, use_container_width=True)

        if st.button("Run Correlation (Flows ↔ Relays)"):
            if not st.session_state.relays:
                st.warning("No relay data. Please fetch TOR relays first (TOR Network page).")
            else:
                with st.spinner("Running correlation algorithm..."):
                    results = correlate_flows_with_relays(
                        st.session_state.tor_flows,
                        st.session_state.relays
                    )
                    st.session_state.corr_results = results
                    st.success(f"Correlation complete. Found {len(results)} correlated relays.")

elif page == "Correlation Results":
    st.title("Correlation Results – Probable Entry Nodes")

    results = st.session_state.corr_results
    if not results:
        st.info("No correlation results yet. Upload a PCAP/CSV, parse, and run correlation first.")
    else:
        top = results[0]
        st.subheader("Top Probable Entry Node (Prototype)")

        col1, col2, col3 = st.columns(3)
        col1.metric("Relay Nickname", top.relay.nickname)
        col2.metric("IP:Port", f"{top.relay.ip}:{top.relay.or_port}")
        col3.metric("Confidence", f"{top.confidence:.1f}%")

        st.markdown("### Ranked Correlated Relays")
        df_res = pd.DataFrame([
            {
                "Nickname": r.relay.nickname,
                "IP": r.relay.ip,
                "Port": r.relay.or_port,
                "Role": r.relay.role,
                "Country": r.relay.country,
                "Flow Count": r.flow_count,
                "Total Bytes": r.total_bytes,
                "Avg Packet Size": round(r.avg_packet_size, 1),
                "Score": r.score,
                "Confidence %": r.confidence,
            }
            for r in results
        ])
        st.dataframe(df_res, use_container_width=True)

        st.caption(
            "Scores and confidence values are heuristic and represent relative "
            "likelihood within this dataset only."
        )

elif page == "Forensic Report":
    st.title("Exportable Forensic Report")

    results = st.session_state.corr_results
    if not results:
        st.info("No correlation results to report. Please run analysis first.")
    else:
        case_id = st.text_input("Case ID (optional)", value="DEMO-CASE-001")
        if st.button("Generate HTML Report"):
            with st.spinner("Generating report..."):
                html = generate_html_report(results, case_id=case_id)
                b = html.encode("utf-8")
                file_name = f"tor_unveil_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.html"
                st.download_button(
                    "Download HTML Report",
                    data=b,
                    file_name=file_name,
                    mime="text/html"
                )

        st.markdown("""
        👉 You can open the HTML report in a browser and print it to PDF
        for sharing in a forensic case file.
        """)
