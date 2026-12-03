
import streamlit as st
import pandas as pd
import joblib
import html
import os
from datetime import datetime

st.set_page_config(
    page_title="NIDS | SOC Dashboard",
    page_icon="🛡️",
    layout="wide"
)

# ---------------- DATA PATHS ----------------
APP_DIR = os.path.dirname(os.path.abspath(__file__))
PROJECT_DIR = os.path.dirname(APP_DIR)

RESULTS_FILE = os.path.join(APP_DIR, "live_detection_results.csv")
PCAP_RESULTS_FILE = os.path.join(APP_DIR, "nids_scan_results.csv")
DEMO_FILE = os.path.join(PROJECT_DIR, "data", "demo_predictions.csv")
MODEL_FILE = os.path.join(APP_DIR, "nids_model_bundle.pkl")

try:
    bundle = joblib.load(MODEL_FILE)
except Exception as e:
    st.error(f"Could not load model: {e}")
    st.stop()


def normalize_results(df):
    """Make live and PCAP results compatible with the dashboard."""

    df = df.copy()

    column_mapping = {
        "ML Confidence (%)": "Confidence (%)",
        "L4_SRC_PORT": "Source Port",
        "L4_DST_PORT": "Destination Port",
        "PROTOCOL": "Protocol"
    }

    for old_name, new_name in column_mapping.items():
        if old_name in df.columns and new_name not in df.columns:
            df.rename(columns={old_name: new_name}, inplace=True)

    defaults = {
        "Predicted Traffic": "Normal",
        "Detection Method": "ML Model",
        "Confidence (%)": None,
        "SOURCE_IP": "N/A",
        "DESTINATION_IP": "N/A",
        "Source Port": "N/A",
        "Destination Port": "N/A",
        "Protocol": "N/A"
    }

    for col, default in defaults.items():
        if col not in df.columns:
            df[col] = default

    return df


def load_results(file_path):
    if os.path.exists(file_path):
        try:
            return normalize_results(pd.read_csv(file_path))
        except Exception as e:
            st.error(f"Could not read {file_path}: {e}")

    return normalize_results(pd.DataFrame())


if "live_results" not in st.session_state:
    st.session_state.live_results = load_results(RESULTS_FILE)

if "pcap_results" not in st.session_state:
    st.session_state.pcap_results = load_results(PCAP_RESULTS_FILE)


traffic = [
    "Normal",
    "Port Scanning",
    "Denial of Service",
    "Malware"
]

colors = {
    "Normal": "#20D6A0",
    "Port Scanning": "#F6B94A",
    "Denial of Service": "#FF536B",
    "Malware": "#B78AFF"
}


# ---------------- STYLE ----------------
st.markdown("""
<style>
@import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800&family=Orbitron:wght@500;600;700&display=swap');

.stApp {
    background: radial-gradient(ellipse at 75% 0%, #142c49 0%, transparent 38%), #080F1C;
    color: #E7F0FF;
}
.block-container {
    max-width: 1600px;
    padding: 1.5rem 2.2rem 2rem;
}
[data-testid="stSidebar"] {
    background: #0C1728;
    border-right: 1px solid #1B3450;
}
[data-testid="stSidebar"] * {
    color: #D9E7F8;
}
h1,h2,h3,p,label {
    color: #E7F0FF;
}
.hero {
    background: linear-gradient(115deg,#10243C,#102D49 55%,#102039);
    border: 1px solid #285276;
    border-radius: 16px;
    padding: 26px 30px;
    margin-bottom: 25px;
    box-shadow: 0 10px 35px #02081780;
}
.hero-title {
    font-family: 'Orbitron',sans-serif;
    font-size: 25px;
    font-weight: 700;
    letter-spacing: 1.5px;
}
.hero-sub {
    color: #8BAECC;
    font-size: 10px;
    letter-spacing: 2.4px;
    margin-top: 8px;
}
.hero-status {
    display: inline-block;
    color: #39E5A5;
    background: #123C3A;
    border: 1px solid #247B68;
    padding: 8px 13px;
    border-radius: 20px;
    font-size: 10px;
    font-weight: 800;
}
.hero-time {
    color: #87A5C2;
    font-size: 11px;
    margin-top: 10px;
}
.eyebrow {
    color: #43C9F5;
    font-size: 10px;
    font-weight: 800;
    letter-spacing: 2.5px;
    margin-bottom: 8px;
}
.metric {
    background: linear-gradient(145deg,#13243A,#0E1A2C);
    border: 1px solid #233E5C;
    border-radius: 13px;
    padding: 18px;
    min-height: 125px;
    box-shadow: 0 7px 22px #02081755;
    border-left: 3px solid var(--accent);
}
.metric-label {
    color: #8FAAC5;
    font-size: 10px;
    font-weight: 700;
    letter-spacing: 1.1px;
}
.metric-number {
    font-size: 32px;
    font-weight: 800;
    color: var(--accent);
    margin-top: 13px;
}
.metric-foot {
    color: #6F8BA8;
    font-size: 10px;
    margin-top: 8px;
}
.panel {
    background: linear-gradient(145deg,#111F32,#0D192A);
    border: 1px solid #203A56;
    border-radius: 14px;
    padding: 21px;
    box-shadow: 0 8px 25px #02081744;
}
.panel-title {
    color: #E9F4FF;
    font-size: 13px;
    font-weight: 800;
}
.panel-sub {
    color: #718CA8;
    font-size: 10px;
    margin: 5px 0 22px;
}
.bar-row {
    margin: 17px 0;
}
.bar-top {
    display: flex;
    justify-content: space-between;
    color: #C5D5E7;
    font-size: 11px;
    margin-bottom: 8px;
}
.bar-track {
    width: 100%;
    height: 7px;
    background: #22334A;
    border-radius: 10px;
    overflow: hidden;
}
.bar-fill {
    height: 100%;
    border-radius: 10px;
}
.status-box {
    border: 1px solid #254A61;
    background: #102A3B;
    border-radius: 11px;
    padding: 17px;
    text-align: center;
    margin-top: 10px;
}
.status-number {
    color: #40D9AE;
    font-size: 34px;
    font-weight: 800;
}
.status-caption {
    color: #91AFC7;
    font-size: 10px;
    letter-spacing: 1px;
}
.alert {
    background: #142238;
    border: 1px solid #2B405A;
    border-left: 3px solid var(--alert-color);
    padding: 13px;
    border-radius: 8px;
    margin: 10px 0;
}
.alert-name {
    color: #F1F7FF;
    font-weight: 700;
    font-size: 12px;
}
.alert-detail {
    color: #8DA5BE;
    font-size: 10px;
    margin-top: 6px;
}
.empty {
    text-align: center;
    background: #10283A;
    border: 1px solid #24566A;
    border-radius: 12px;
    padding: 28px 12px;
}
.empty-icon {
    color: #32D6A0;
    font-size: 32px;
}
.empty-title {
    color: #4BE0AE;
    font-weight: 800;
    font-size: 14px;
    margin-top: 9px;
}
.empty-sub {
    color: #829DB5;
    font-size: 10px;
    margin-top: 7px;
}
div[data-testid="stDataFrame"] {
    border: 1px solid #203B59;
    border-radius: 12px;
    overflow: hidden;
}
div[data-testid="stTextInput"] input,
div[data-testid="stSelectbox"] > div > div {
    background: #101E31;
    color: #E7F0FF;
    border: 1px solid #28415F;
    border-radius: 8px;
}
.stButton button {
    background: #123B58;
    color: white;
    border: 1px solid #26749A;
    border-radius: 8px;
    font-weight: 600;
}
.stButton button:hover {
    background: #175477;
    border-color: #22D3EE;
    color: white;
}
hr {
    border-color: #203650;
}
.footer {
    text-align: center;
    color: #58718D;
    font-size: 10px;
    letter-spacing: 1px;
    padding: 18px 0 5px;
}
</style>
""", unsafe_allow_html=True)


# ---------------- SIDEBAR NAVIGATION ----------------
with st.sidebar:

    st.markdown("""
    <div style="font-family:Orbitron;font-size:23px;font-weight:700;color:#45CFFA;">
        ◈ NIDS
    </div>
    <div style="font-size:9px;letter-spacing:2px;color:#7798B7;">
        SECURITY OPERATIONS CENTER
    </div>
    """, unsafe_allow_html=True)

    st.divider()

    page = st.radio(
        "NAVIGATION",
        [
            "Security Dashboard",
            "Network Flow Analysis",
            "Live Traffic Detection",
            "Dataset-Based Detection Demo",
            "Model Information"
        ],
        label_visibility="visible"
    )

    st.divider()

    st.markdown("### RESULTS SOURCE")

    results_source = st.radio(
        "Choose results to display",
        ["Live Capture Results", "PCAP Replay Results"],
        key="results_source"
    )

    if results_source == "PCAP Replay Results":
        results = st.session_state.pcap_results.copy()
        st.caption("Using saved Nmap PCAP replay results.")
    else:
        results = st.session_state.live_results.copy()
        st.caption("Using live capture and model-test results.")

    st.divider()

    st.markdown("### SYSTEM STATUS")
    st.success("Model loaded")
    st.caption("Extra Trees Classifier")
    st.caption(f"{len(bundle['features'])} input features")

    if st.button("↻ Refresh Dashboard", use_container_width=True):
        st.session_state.live_results = load_results(RESULTS_FILE)
        st.session_state.pcap_results = load_results(PCAP_RESULTS_FILE)
        st.rerun()


# ---------------- HEADER ----------------
st.markdown(f"""
<div class="hero">
  <div style="display:flex;justify-content:space-between;align-items:center;gap:20px;flex-wrap:wrap;">
    <div>
      <div class="hero-title">◈ SECURITY OPERATIONS CENTER</div>
      <div class="hero-sub">AI-POWERED NETWORK INTRUSION DETECTION SYSTEM</div>
    </div>
    <div style="text-align:right;">
      <div class="hero-status">● RESULTS LOADED</div>
      <div class="hero-time">{datetime.now().strftime("%d %b %Y | %H:%M:%S")}</div>
    </div>
  </div>
</div>
""", unsafe_allow_html=True)


# ---------------- PAGE 1: DASHBOARD ----------------
if page == "Security Dashboard":

    counts = results["Predicted Traffic"].value_counts()
    total = len(results)

    normal = int(counts.get("Normal", 0))
    scanning = int(counts.get("Port Scanning", 0))
    dos = int(counts.get("Denial of Service", 0))
    malware = int(counts.get("Malware", 0))

    threats = total - normal
    threat_pct = threats / total * 100 if total else 0

    st.markdown('<div class="eyebrow">01 — SECURITY OVERVIEW</div>', unsafe_allow_html=True)
    st.markdown("### Network Activity at a Glance")

    st.caption(f"Currently displaying: {results_source}")

    metric_data = [
        ("TOTAL FLOWS", total, "Network flow records", "#42C9F5"),
        ("NORMAL TRAFFIC", normal, "Benign classifications", "#20D6A0"),
        ("PORT SCANNING", scanning, "Scan classifications", "#F6B94A"),
        ("DoS DETECTIONS", dos, "Denial of service", "#FF536B"),
        ("MALWARE", malware, "Malware classifications", "#B78AFF")
    ]

    cols = st.columns(5)

    for col, (label, number, foot, accent) in zip(cols, metric_data):
        with col:
            st.markdown(f"""
            <div class="metric" style="--accent:{accent};">
                <div class="metric-label">{label}</div>
                <div class="metric-number">{number:,}</div>
                <div class="metric-foot">{foot}</div>
            </div>
            """, unsafe_allow_html=True)

    st.write("")
    st.markdown('<div class="eyebrow">02 — TRAFFIC INTELLIGENCE</div>', unsafe_allow_html=True)
    st.markdown("### Network Traffic Analytics")

    left, right = st.columns([1.45, 1])

    with left:
        st.markdown('<div class="panel">', unsafe_allow_html=True)
        st.markdown('<div class="panel-title">TRAFFIC DISTRIBUTION</div>', unsafe_allow_html=True)
        st.markdown('<div class="panel-sub">Classification breakdown across observed flows</div>', unsafe_allow_html=True)

        max_value = max([normal, scanning, dos, malware, 1])

        for name in traffic:
            value = int(counts.get(name, 0))
            width = value / max_value * 100
            color = colors[name]

            st.markdown(f"""
            <div class="bar-row">
                <div class="bar-top">
                    <span>{name}</span>
                    <span style="color:{color};font-weight:800;">{value:,}</span>
                </div>
                <div class="bar-track">
                    <div class="bar-fill" style="width:{width}%;background:{color};"></div>
                </div>
            </div>
            """, unsafe_allow_html=True)

        st.markdown('</div>', unsafe_allow_html=True)

    with right:
        st.markdown('<div class="panel">', unsafe_allow_html=True)
        st.markdown('<div class="panel-title">THREAT EXPOSURE</div>', unsafe_allow_html=True)
        st.markdown('<div class="panel-sub">Current classification status</div>', unsafe_allow_html=True)

        st.markdown(f"""
        <div class="status-box">
            <div class="status-number">{threat_pct:.1f}%</div>
            <div class="status-caption">FLAGGED TRAFFIC</div>
        </div>
        <div style="display:flex;justify-content:space-between;margin-top:22px;">
            <span style="color:#8FAAC5;font-size:11px;">Total flagged flows</span>
            <b style="color:#FF7183;">{threats:,}</b>
        </div>
        <div style="display:flex;justify-content:space-between;margin-top:14px;">
            <span style="color:#8FAAC5;font-size:11px;">Normal flows</span>
            <b style="color:#20D6A0;">{normal:,}</b>
        </div>
        <div style="display:flex;justify-content:space-between;margin-top:14px;">
            <span style="color:#8FAAC5;font-size:11px;">Total analysed</span>
            <b style="color:#E7F0FF;">{total:,}</b>
        </div>
        """, unsafe_allow_html=True)

        st.markdown('</div>', unsafe_allow_html=True)

    st.write("")
    st.markdown('<div class="eyebrow">03 — SECURITY INTELLIGENCE</div>', unsafe_allow_html=True)
    st.markdown("### Threat Detection Center")

    alerts = results[results["Predicted Traffic"] != "Normal"]

    if alerts.empty:
        st.markdown("""
        <div class="empty">
            <div class="empty-icon">✓</div>
            <div class="empty-title">NO SUSPICIOUS CLASSIFICATIONS</div>
            <div class="empty-sub">
                No threat classifications were found in the loaded detection records.
            </div>
        </div>
        """, unsafe_allow_html=True)

    else:
        severity = {
            "Malware": ("HIGH", "#FF536B"),
            "Denial of Service": ("CRITICAL", "#FF536B"),
            "Port Scanning": ("MEDIUM", "#F6B94A")
        }

        for _, row in alerts.tail(8).iloc[::-1].iterrows():
            name = str(row["Predicted Traffic"])
            level, color = severity.get(name, ("REVIEW", "#F6B94A"))

            src = html.escape(str(row["SOURCE_IP"]))
            dst = html.escape(str(row["DESTINATION_IP"]))
            method = html.escape(str(row["Detection Method"]))

            st.markdown(f"""
            <div class="alert" style="--alert-color:{color};">
                <div style="display:flex;justify-content:space-between;gap:10px;">
                    <span class="alert-name">{html.escape(name)}</span>
                    <span style="color:{color};font-size:10px;font-weight:800;">{level}</span>
                </div>
                <div class="alert-detail">SOURCE: {src} → DESTINATION: {dst}</div>
                <div class="alert-detail">DETECTION: {method}</div>
            </div>
            """, unsafe_allow_html=True)


# ---------------- PAGE 2: FLOW ANALYSIS ----------------
elif page == "Network Flow Analysis":

    st.markdown('<div class="eyebrow">NETWORK INTELLIGENCE</div>', unsafe_allow_html=True)
    st.markdown("### Network Flow Analysis")
    st.caption(f"Currently displaying: {results_source}")

    selected = st.selectbox("Filter by traffic type", ["All"] + traffic)

    filtered = results.copy()

    if selected != "All":
        filtered = filtered[filtered["Predicted Traffic"] == selected]

    search = st.text_input("Search source IP, destination IP or detection method")

    if search.strip():
        mask = filtered.astype(str).apply(
            lambda col: col.str.contains(search, case=False, na=False)
        ).any(axis=1)

        filtered = filtered[mask]

    a, b, c = st.columns(3)

    a.metric("Displayed Flows", len(filtered))
    b.metric("Normal Flows", int((filtered["Predicted Traffic"] == "Normal").sum()))
    c.metric("Flagged Flows", int((filtered["Predicted Traffic"] != "Normal").sum()))

    st.divider()

    st.dataframe(
        filtered,
        use_container_width=True,
        hide_index=True,
        height=450
    )

    st.markdown("### Detection Confidence")

    confidence = pd.to_numeric(
        filtered["Confidence (%)"],
        errors="coerce"
    ).dropna()

    if not confidence.empty:
        st.bar_chart(
            confidence.reset_index(drop=True),
            color="#22D3EE"
        )
    else:
        st.info("Confidence values are not available in these records.")


# ---------------- PAGE 3: LIVE DETECTION ----------------
elif page == "Live Traffic Detection":

    st.markdown('<div class="eyebrow">LIVE NETWORK MONITORING</div>', unsafe_allow_html=True)
    st.markdown("### Live Traffic Detection")

    st.caption(
        "Capture network traffic and classify the observed flows using your trained model."
    )

    st.warning(
        "Starting capture uses the network interface configured in live_detector.py. "
        "Make sure the correct interface is active."
    )

    if st.button("▶ START LIVE CAPTURE & ANALYSIS", use_container_width=True):

        try:
            with st.spinner("Capturing and analysing network traffic..."):

                from live_detector import capture_and_predict

                live_capture = capture_and_predict()

                if live_capture is not None and not live_capture.empty:

                    live_capture.to_csv(RESULTS_FILE, index=False)

                    st.session_state.live_results = normalize_results(live_capture)

                    st.success(
                        f"Live capture completed. {len(live_capture)} flows analysed."
                    )

                    st.rerun()

                else:
                    st.warning("No flows were returned from the capture.")

        except Exception as e:

            st.error("Live capture could not be completed.")

            error_message = str(e)

            if "No packets were captured" in error_message:
                st.warning(
                    "No packets were received on the selected network interface. "
                    "Check the active interface in live_detector.py and try again."
                )
            else:
                st.warning(f"Capture error: {error_message}")

            st.info(
                "Your previously saved live and PCAP results are preserved."
            )

    # ---------------- MALWARE MODEL TEST ----------------
    st.divider()

    st.markdown("### Malware Detection — Model Test")

    st.caption(
        "Runs a known Malware-labelled dataset flow through the trained model. "
        "This is a dataset replay, not a live packet capture."
    )

    if st.button("▶ RUN MALWARE MODEL TEST", use_container_width=True):

        try:
            malware_sample = pd.DataFrame([{
                "L4_SRC_PORT": 53596,
                "L4_DST_PORT": 23,
                "FLOW_DURATION_MILLISECONDS": 2116,
                "PROTOCOL": 6,
                "TCP_FLAGS": 30,
                "TCP_WIN_MAX_IN": 64240,
                "TCP_WIN_MAX_OUT": 65160,
                "TCP_WIN_MIN_IN": 64240,
                "TCP_WIN_MIN_OUT": 65160,
                "TCP_WIN_MSS_IN": 1460,
                "TCP_WIN_SCALE_IN": 6,
                "TCP_WIN_SCALE_OUT": 6,
                "SRC_TOS": 0,
                "DST_TOS": 16,
                "IN_BYTES": 2484,
                "IN_PKTS": 43,
                "OUT_BYTES": 4676,
                "OUT_PKTS": 38,
                "PROTOCOL_MAP_gre": 0,
                "PROTOCOL_MAP_icmp": 0,
                "PROTOCOL_MAP_ipv6": 0,
                "PROTOCOL_MAP_ipv6-icmp": 0,
                "PROTOCOL_MAP_skip": 0,
                "PROTOCOL_MAP_tcp": 1,
                "PROTOCOL_MAP_udp": 0
            }])

            malware_sample = malware_sample.reindex(
                columns=bundle["features"],
                fill_value=0
            )

            model = bundle["model"]
            prediction = model.predict(malware_sample)[0]
            confidence = model.predict_proba(malware_sample).max() * 100

            st.markdown("#### Malware Model Test Result")

            col1, col2 = st.columns(2)

            col1.metric("Model Prediction", str(prediction))
            col2.metric("Model Confidence", f"{confidence:.2f}%")

            st.dataframe(
                malware_sample,
                use_container_width=True,
                hide_index=True
            )

            if str(prediction).lower() == "malware":

                st.success("The model classified this test flow as Malware.")

                malware_record = pd.DataFrame([{
                    "Timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                    "SOURCE_IP": "Dataset Replay",
                    "DESTINATION_IP": "N/A",
                    "Source Port": 53596,
                    "Destination Port": 23,
                    "Protocol": 6,
                    "Predicted Traffic": "Malware",
                    "Confidence (%)": confidence,
                    "Detection Method": "Malware Model Test (Dataset Replay)"
                }])

                current_results = st.session_state.live_results.copy()

                current_results = current_results[
                    current_results["Detection Method"]
                    != "Malware Model Test (Dataset Replay)"
                ]

                updated_results = pd.concat(
                    [current_results, malware_record],
                    ignore_index=True
                )

                st.session_state.live_results = normalize_results(
                    updated_results
                )

                st.session_state.live_results.to_csv(
                    RESULTS_FILE,
                    index=False
                )

                st.info(
                    "The Malware model-test result has been added to the "
                    "dashboard results. It is labelled as dataset replay, "
                    "not live network detection."
                )

            else:
                st.warning(
                    f"The model classified this test flow as {prediction}, "
                    "not Malware."
                )

        except Exception as e:
            st.error(f"Malware model test failed: {e}")

    st.divider()

    st.markdown("### PCAP Replay / Test Results")

    st.caption(
        "These are results from the saved Nmap test capture. "
        "They are separate from live network capture."
    )

    if os.path.exists(PCAP_RESULTS_FILE):

        pcap_results = st.session_state.pcap_results

        if not pcap_results.empty:

            pcap_counts = pcap_results["Predicted Traffic"].value_counts()

            a, b, c = st.columns(3)

            a.metric("PCAP Flows", len(pcap_results))
            b.metric(
                "Port Scanning",
                int(pcap_counts.get("Port Scanning", 0))
            )
            c.metric(
                "Other Classifications",
                len(pcap_results) - int(pcap_counts.get("Port Scanning", 0))
            )

            st.dataframe(
                pcap_results.tail(30),
                use_container_width=True,
                hide_index=True
            )

        else:
            st.info("The PCAP results file exists but contains no records.")

    else:
        st.info("PCAP replay results file was not found.")

    st.divider()

    st.markdown("### Most Recent Live Detection Results")

    st.dataframe(
        st.session_state.live_results.tail(30),
        use_container_width=True,
        hide_index=True
    )


# ---------------- PAGE 4: DATASET-BASED DEMO ----------------
elif page == "Dataset-Based Detection Demo":

    st.markdown(
        '<div class="eyebrow">FOUR-CLASS MODEL DEMONSTRATION</div>',
        unsafe_allow_html=True
    )
    st.markdown("### Dataset-Based Intrusion Detection")

    st.caption(
        "Predictions generated by the trained Extra Trees model "
        "using the prepared demonstration dataset."
    )

    if os.path.exists(DEMO_FILE):

        try:
            demo = pd.read_csv(DEMO_FILE)

            required_columns = ["ALERT", "PREDICTED_CLASS"]

            if not all(col in demo.columns for col in required_columns):
                st.error("The demo file is missing required columns.")
                st.stop()

            class_order = [
                "Normal",
                "Port Scanning",
                "Denial of Service",
                "Malware"
            ]

            demo["ALERT"] = demo["ALERT"].fillna("Normal").astype(str)
            demo["PREDICTED_CLASS"] = demo["PREDICTED_CLASS"].astype(str)

            correct = int(
                (demo["ALERT"] == demo["PREDICTED_CLASS"]).sum()
            )

            total = len(demo)
            incorrect = total - correct
            accuracy = correct / total * 100 if total else 0

            st.markdown("#### Detection Summary")

            counts = demo["PREDICTED_CLASS"].value_counts()

            cols = st.columns(5)

            cols[0].metric("Total Flows", f"{total:,}")
            cols[1].metric(
                "Normal",
                f"{counts.get('Normal', 0):,}"
            )
            cols[2].metric(
                "Port Scanning",
                f"{counts.get('Port Scanning', 0):,}"
            )
            cols[3].metric(
                "Denial of Service",
                f"{counts.get('Denial of Service', 0):,}"
            )
            cols[4].metric(
                "Malware",
                f"{counts.get('Malware', 0):,}"
            )

            st.divider()

            st.markdown("#### Prediction Performance")

            a, b, c = st.columns(3)

            a.metric("Correct Predictions", f"{correct:,}")
            b.metric("Incorrect Predictions", f"{incorrect:,}")
            c.metric("Demo Accuracy", f"{accuracy:.2f}%")

            st.caption(
                "This demonstration uses records sampled from the training "
                "dataset. The accuracy shown is an in-sample result, "
                "not independent test accuracy."
            )

            st.divider()

            st.markdown("#### Actual vs Predicted Class")

            confusion = pd.crosstab(
                demo["ALERT"],
                demo["PREDICTED_CLASS"]
            )

            confusion = confusion.reindex(
                index=class_order,
                columns=class_order,
                fill_value=0
            )

            st.dataframe(
                confusion,
                use_container_width=True
            )

            st.divider()

            st.markdown("#### Prediction Distribution")

            distribution = (
                demo["PREDICTED_CLASS"]
                .value_counts()
                .reindex(class_order, fill_value=0)
            )

            st.bar_chart(distribution)

            st.divider()

            st.markdown("#### Detection Records")

            selected_class = st.selectbox(
                "Filter predictions",
                ["All"] + class_order,
                key="demo_class_filter"
            )

            filtered_demo = demo.copy()

            if selected_class != "All":
                filtered_demo = filtered_demo[
                    filtered_demo["PREDICTED_CLASS"] == selected_class
                ]

            display_columns = [
                "FLOW_ID",
                "IPV4_SRC_ADDR",
                "IPV4_DST_ADDR",
                "L4_SRC_PORT",
                "L4_DST_PORT",
                "PROTOCOL",
                "ALERT",
                "PREDICTED_CLASS"
            ]

            available_columns = [
                col for col in display_columns
                if col in filtered_demo.columns
            ]

            st.dataframe(
                filtered_demo[available_columns],
                use_container_width=True,
                hide_index=True,
                height=450
            )

            st.download_button(
                "Download Demo Predictions",
                data=demo.to_csv(index=False),
                file_name="nids_demo_predictions.csv",
                mime="text/csv"
            )

        except Exception as e:
            st.error(f"Could not load demo predictions: {e}")

    else:
        st.error(
            f"Demo predictions file not found: {DEMO_FILE}"
        )


# ---------------- PAGE 5: MODEL INFORMATION ----------------
elif page == "Model Information":

    st.markdown('<div class="eyebrow">MODEL INTELLIGENCE</div>', unsafe_allow_html=True)
    st.markdown("### Machine Learning Model Information")

    model = bundle["model"]
    features = bundle["features"]

    a, b, c = st.columns(3)

    a.metric("Algorithm", "Extra Trees")
    b.metric("Input Features", len(features))
    c.metric("Number of Classes", len(model.classes_))

    st.divider()

    st.markdown("### Classification Categories")

    for label in model.classes_:
        st.markdown(f"**{label}**")

    st.divider()

    st.markdown("### Input Features")

    st.dataframe(
        pd.DataFrame({"Feature Name": features}),
        use_container_width=True,
        hide_index=True
    )

    if hasattr(model, "feature_importances_"):

        importance = pd.DataFrame({
            "Feature": features,
            "Importance": model.feature_importances_
        }).sort_values("Importance", ascending=False)

        st.markdown("### Feature Importance")

        st.bar_chart(
            importance.head(15).set_index("Feature"),
            color="#22D3EE"
        )


# ---------------- FOOTER ----------------
st.divider()

st.markdown("""
<div class="footer">
    NIDS • AI-DRIVEN NETWORK INTRUSION DETECTION • EXTRA TREES CLASSIFIER
</div>
""", unsafe_allow_html=True)

st.caption(
    "Live capture and PCAP replay results are stored separately. "
    "Verify suspicious classifications before treating traffic as malicious."
)
