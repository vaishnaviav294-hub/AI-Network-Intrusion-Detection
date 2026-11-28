
import streamlit as st
import pandas as pd
import joblib
from pathlib import Path
from live_detector import capture_and_predict

st.set_page_config(
    page_title="AI Network Intrusion Detection",
    layout="wide"
)

st.title("AI Network Intrusion Detection System")
st.write(
    "Network traffic classification using an Extra Trees "
    "machine learning model."
)

# Load model information
BASE_DIR = Path(__file__).resolve().parent
model_bundle = joblib.load(BASE_DIR / "nids_model_bundle.pkl")

# Load previous results, if available
if "results" not in st.session_state:
    results_file = BASE_DIR / "live_detection_results.csv"

    if results_file.exists():
        st.session_state.results = pd.read_csv(results_file)
    else:
        st.session_state.results = pd.DataFrame(
            columns=[
                "Predicted Traffic",
                "Behavior Alert",
                "Confidence (%)"
            ]
        )

# Capture and analyse network traffic
if st.button("Capture and Analyse Network Traffic"):
    with st.spinner(
        "Capturing network traffic for 30 seconds and analysing..."
    ):
        try:
            st.session_state.results = capture_and_predict()
            st.session_state.results.to_csv(
                BASE_DIR / "live_detection_results.csv",
                index=False
            )
            st.success("Network capture and analysis completed.")

        except Exception as error:
            st.error(f"Capture failed: {error}")

results = st.session_state.results
if "Behavior Alert" not in results.columns:
    results["Behavior Alert"] = "None"

# Dashboard
if not results.empty:

    total = len(results)

    normal = (
        results["Predicted Traffic"] == "Normal"
    ).sum()

    ml_flagged = total - normal

    behavior_alerts = results["Behavior Alert"].fillna("None")

    port_scans = (behavior_alerts == "Port Scanning").sum()
    dos_alerts = (behavior_alerts == "DoS").sum()

    total_behavior_alerts = port_scans + dos_alerts

    col1, col2, col3, col4 = st.columns(4)

    col1.metric("Total Network Flows", total)
    col2.metric("Normal Traffic", normal)
    col3.metric("ML Flagged Traffic", ml_flagged)
    col4.metric("Behavior Alerts", total_behavior_alerts)

    st.divider()

    st.subheader("Traffic Classification")

    counts = results["Predicted Traffic"].value_counts()
    st.bar_chart(counts)

    st.subheader("Behavior Alert Summary")

    alert_col1, alert_col2 = st.columns(2)

    alert_col1.metric("Port Scanning Alerts", port_scans)
    alert_col2.metric("DoS Alerts", dos_alerts)

    st.subheader("Network Flow Predictions")

    st.dataframe(
        results,
        use_container_width=True,
        hide_index=True
    )

else:
    st.info(
        "No network results available. "
        "Click the capture button to analyse network traffic."
    )

# Model information
st.divider()

st.subheader("Model Information")
st.write("Model: Extra Trees Classifier")
st.write("Input Features:", len(model_bundle["features"]))
st.write("Classes:", ", ".join(model_bundle["model"].classes_))

st.caption(
    "Predicted Traffic shows machine learning classifications. "
    "Behavior Alerts are generated using separate detection rules. "
    "Verify alerts before treating traffic as malicious."
)
