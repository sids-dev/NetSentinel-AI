
import streamlit as st
import pandas as pd
import plotly.express as px
from pathlib import Path
import subprocess
import tempfile
import os
import hashlib

from security_alerts import display_security_alerts
from ui_styles import apply_custom_styles
from session_manager import manage_ai_analysis


st.set_page_config(
    page_title="NetSentinel AI",
    page_icon="🛡️",
    layout="wide"
)

apply_custom_styles()


def analyze_pcap(uploaded_pcap):

    project_dir = Path(__file__).resolve().parent

    executable = project_dir / "build" / (
        "packet_analyzer.exe" if os.name == "nt"
        else "packet_analyzer"
    )

    file_data = uploaded_pcap.getvalue()

    if len(file_data) > 50 * 1024 * 1024:
        raise ValueError("PCAP file exceeds the 50 MB limit.")

    if not executable.exists():
        with st.spinner("Initializing C++ packet engine..."):
            subprocess.run(
                ["cmake", "-S", str(project_dir),
                 "-B", str(project_dir / "build"),
                 "-G", "Ninja"],
                check=True,
                capture_output=True,
                text=True,
                timeout=120
            )

            subprocess.run(
                ["cmake", "--build", str(project_dir / "build")],
                check=True,
                capture_output=True,
                text=True,
                timeout=120
            )

        if not executable.exists():
            raise FileNotFoundError("C++ engine compilation failed.")

    signature = hashlib.sha256(file_data).hexdigest()

    if st.session_state.get("pcap_signature") == signature:
        cached = st.session_state.get("pcap_results")

        if cached is not None:
            return cached.copy()

    with tempfile.TemporaryDirectory() as temp_dir:

        pcap_path = Path(temp_dir) / "capture.pcap"
        csv_path = Path(temp_dir) / "network_traffic.csv"

        pcap_path.write_bytes(file_data)

        result = subprocess.run(
            [str(executable), str(pcap_path)],
            cwd=temp_dir,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=60
        )

        if result.returncode != 0:
            raise RuntimeError("Packet analysis failed.")

        if not csv_path.exists():
            raise RuntimeError("CSV report was not generated.")

        results = pd.read_csv(csv_path)

        st.session_state.pcap_signature = signature
        st.session_state.pcap_results = results.copy()

        return results



st.title("🛡️ NetSentinel AI")

st.caption(
    "Network Intelligence and Threat Detection System"
)

st.sidebar.title("Control Panel")

st.sidebar.info("NetSentinel AI v3.0")

st.sidebar.header("Data Source")

uploaded_pcap = st.sidebar.file_uploader(
    "Upload PCAP File",
    type=["pcap"],
    key="pcap_uploader"
)

uploaded_file = st.sidebar.file_uploader(
    "Upload Network Traffic CSV",
    type=["csv"],
    key="csv_uploader"
)

csv_path = (
    Path(__file__).resolve().parent
    / "network_traffic.csv"
)

try:

    if uploaded_pcap is not None:

        with st.spinner("Analyzing network packets..."):
            df = analyze_pcap(uploaded_pcap)

        st.sidebar.success("PCAP analysis successful!")

    elif uploaded_file is not None:

        df = pd.read_csv(uploaded_file)

    elif (Path(__file__).resolve().parent / "samples" / "demo_traffic.csv").exists():

        demo_path = Path(__file__).resolve().parent / "samples" / "demo_traffic.csv"

        df = pd.read_csv(demo_path)

        st.info("Demo Mode: Analyzing synthetic network traffic. Upload your own PCAP or CSV to explore custom traffic.")

        st.sidebar.success("Demo traffic loaded")

    elif csv_path.exists():

        df = pd.read_csv(csv_path)

    else:

        st.warning("No network traffic data found.")
        st.stop()

except Exception as e:

    st.error(f"Analysis failed: {e}")
    st.stop()


required_columns = {
    "packet_id",
    "source_ip",
    "destination_ip",
    "protocol",
    "source_port",
    "destination_port",
    "payload_length",
    "timestamp_sec",
    "ttl"
}

missing_columns = required_columns - set(df.columns)

if missing_columns:

    st.error(
        "Missing CSV columns: "
        + ", ".join(sorted(missing_columns))
    )

    st.stop()

if df.empty:

    st.warning("No packets available for analysis.")
    st.stop()


df["payload_length"] = pd.to_numeric(
    df["payload_length"],
    errors="coerce"
).fillna(0)

df["protocol"] = df["protocol"].fillna(
    "Unknown"
).astype(str)


st.sidebar.header("Filters")

protocols = sorted(df["protocol"].unique())

selected_protocols = st.sidebar.multiselect(
    "Select Protocols",
    protocols,
    default=protocols
)

df = df[
    df["protocol"].isin(selected_protocols)
].copy()

if df.empty:

    st.warning("No packets match the selected filters.")
    st.stop()


total_packets = len(df)

unique_ips = pd.concat([
    df["source_ip"],
    df["destination_ip"]
]).dropna().nunique()

tcp_packets = (df["protocol"] == "TCP").sum()

total_payload = df["payload_length"].sum()


st.subheader("📊 Network Overview")

col1, col2, col3, col4 = st.columns(4)

col1.metric("Total Packets", total_packets)

col2.metric("Unique IP Addresses", unique_ips)

col3.metric("TCP Packets", int(tcp_packets))

col4.metric(
    "Payload Volume",
    f"{total_payload / 1024:.2f} KB"
)

st.divider()


col1, col2 = st.columns(2)

with col1:

    protocol_counts = (
        df["protocol"]
        .value_counts()
        .reset_index()
    )

    protocol_counts.columns = [
        "Protocol",
        "Packets"
    ]

    fig = px.pie(
        protocol_counts,
        names="Protocol",
        values="Packets",
        title="Protocol Distribution",
        hole=0.45,
        template="plotly_dark"
    )

    st.plotly_chart(
        fig,
        use_container_width=True
    )


with col2:

    top_ips = (
        df["source_ip"]
        .value_counts()
        .head(10)
        .reset_index()
    )

    top_ips.columns = [
        "IP Address",
        "Packets"
    ]

    fig = px.bar(
        top_ips,
        x="IP Address",
        y="Packets",
        title="Top Source IP Addresses",
        color="Packets",
        template="plotly_dark"
    )

    st.plotly_chart(
        fig,
        use_container_width=True
    )


col3, col4 = st.columns(2)

with col3:

    fig = px.histogram(
        df,
        x="payload_length",
        nbins=20,
        title="Payload Size Distribution",
        template="plotly_dark"
    )

    st.plotly_chart(
        fig,
        use_container_width=True
    )


with col4:

    ports = (
        df["destination_port"]
        .value_counts()
        .head(10)
        .reset_index()
    )

    ports.columns = ["Port", "Packets"]

    ports["Port"] = ports["Port"].astype(str)

    fig = px.bar(
        ports,
        x="Port",
        y="Packets",
        title="Top Destination Ports",
        color="Packets",
        template="plotly_dark"
    )

    st.plotly_chart(
        fig,
        use_container_width=True
    )


st.divider()

st.subheader("📈 Network Traffic Timeline")

df["timestamp"] = pd.to_datetime(
    pd.to_numeric(
        df["timestamp_sec"],
        errors="coerce"
    ),
    unit="s",
    errors="coerce",
    utc=True
)

timeline = (
    df.dropna(subset=["timestamp"])
    .groupby("timestamp")
    .size()
    .reset_index(name="Packets")
)

fig = px.line(
    timeline,
    x="timestamp",
    y="Packets",
    markers=True,
    title="Packet Activity Over Time",
    template="plotly_dark"
)

fig.update_traces(
    line_color="#00E5A0"
)

st.plotly_chart(
    fig,
    use_container_width=True
)


st.divider()

st.subheader("🔍 Packet Inspection")

st.dataframe(
    df,
    use_container_width=True
)

st.download_button(
    label="Download Traffic Report",
    data=df.to_csv(index=False),
    file_name="netsentinel_report.csv",
    mime="text/csv",
    key="traffic_report"
)


st.divider()

st.header("🤖 AI Threat Detection")

st.write(
    "Powered by Isolation Forest Machine Learning"
)

st.caption(
    "Anomalies indicate unusual traffic, "
    "not confirmed cyberattacks."
)

contamination = st.slider(
    "Anomaly Detection Sensitivity",
    min_value=0.01,
    max_value=0.20,
    value=0.05,
    step=0.01
)

ai_df = manage_ai_analysis(
    df,
    contamination
)


if ai_df is not None:

    suspicious = ai_df[
        ai_df["traffic_status"] == "Anomalous"
    ]

    normal = ai_df[
        ai_df["traffic_status"] == "Normal"
    ]

    anomaly_rate = (
        len(suspicious) / len(ai_df) * 100
    )

    col1, col2, col3, col4 = st.columns(4)

    col1.metric(
        "Analyzed Packets",
        len(ai_df)
    )

    col2.metric(
        "Normal Packets",
        len(normal)
    )

    col3.metric(
        "Anomalous Packets",
        len(suspicious)
    )

    col4.metric(
        "Anomaly Rate",
        f"{anomaly_rate:.2f}%"
    )

    st.divider()

    st.subheader("AI Anomaly Visualization")

    chart1, chart2 = st.columns(2)

    distribution = (
        ai_df["traffic_status"]
        .value_counts()
        .reset_index()
    )

    distribution.columns = [
        "Status",
        "Packets"
    ]

    fig1 = px.pie(
        distribution,
        names="Status",
        values="Packets",
        hole=0.6,
        title="Network Traffic Classification",
        template="plotly_dark",
        color="Status",
        color_discrete_map={
            "Normal": "#00CC96",
            "Anomalous": "#EF553B"
        }
    )

    chart1.plotly_chart(
        fig1,
        use_container_width=True
    )

    fig2 = px.scatter(
        ai_df,
        x="packet_id",
        y="anomaly_score",
        color="traffic_status",
        title="Packet Anomaly Scores",
        template="plotly_dark",
        color_discrete_map={
            "Normal": "#00CC96",
            "Anomalous": "#EF553B"
        }
    )

    fig2.add_hline(
        y=0,
        line_dash="dash"
    )

    chart2.plotly_chart(
        fig2,
        use_container_width=True
    )

    st.divider()

    if not suspicious.empty:

        st.warning(
            f"{len(suspicious)} unusual packets detected!"
        )

        st.subheader(
            "Suspicious Network Packets"
        )

        st.dataframe(
            suspicious.sort_values(
                "anomaly_score",
                ascending=False
            ),
            use_container_width=True
        )

    else:

        st.success(
            "No anomalous packets detected."
        )

    display_security_alerts(ai_df)

else:

    st.info(
        "Click Run AI Analysis to inspect network traffic."
    )


st.divider()

st.caption(
    "NetSentinel AI v3.0 | "
    "C++ Packet Analysis | "
    "Python Machine Learning | "
    "Network Security Intelligence"
)


