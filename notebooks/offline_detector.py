
import subprocess
import io
import joblib
import pandas as pd
import numpy as np
from functools import reduce
from pathlib import Path

# ==================================================
# 1. FILE PATHS
# ==================================================

BASE_DIR = Path(__file__).resolve().parent

TSHARK_PATH = r"C:\Users\Testing\Downloads\Wireshark\tshark.exe"

PCAP_FILE = BASE_DIR.parent / "nids_lab_capture.pcap"
MODEL_FILE = BASE_DIR / "nids_model_bundle.pkl"
OUTPUT_FILE = BASE_DIR / "offline_detection_results.csv"

# ==================================================
# 2. LOAD MODEL
# ==================================================

print("Loading trained model...")

if not Path(TSHARK_PATH).exists():
    raise FileNotFoundError("TShark executable not found.")

if not PCAP_FILE.exists():
    raise FileNotFoundError(f"PCAP file not found: {PCAP_FILE}")

if not MODEL_FILE.exists():
    raise FileNotFoundError(f"Model file not found: {MODEL_FILE}")

bundle = joblib.load(MODEL_FILE)

model = bundle["model"]
features = bundle["features"]

print("Model:", type(model).__name__)
print("Expected features:", len(features))

# ==================================================
# 3. EXTRACT PACKETS FROM PCAP
# ==================================================

packet_fields = [
    "frame.time_epoch",
    "frame.len",
    "ip.src",
    "ip.dst",
    "ip.len",
    "ip.proto",
    "ip.dsfield",
    "ipv6.src",
    "ipv6.dst",
    "ipv6.plen",
    "ipv6.nxt",
    "ipv6.tclass",
    "tcp.srcport",
    "tcp.dstport",
    "tcp.flags",
    "tcp.window_size_value",
    "tcp.options.mss_val",
    "tcp.options.wscale.shift",
    "udp.srcport",
    "udp.dstport"
]

command = [
    TSHARK_PATH,
    "-r", str(PCAP_FILE),
    "-T", "fields"
]

for field in packet_fields:
    command.extend(["-e", field])

command.extend([
    "-E", "header=y",
    "-E", "separator=,",
    "-E", "quote=d",
    "-E", "occurrence=f"
])

print("\nReading PCAP...")

process = subprocess.run(
    command,
    capture_output=True,
    text=True,
    check=True
)

packets = pd.read_csv(
    io.StringIO(process.stdout),
    dtype=str
)

if packets.empty:
    raise RuntimeError("No packets extracted from PCAP.")

print("Packets extracted:", len(packets))

# ==================================================
# 4. SAFE FIELD FUNCTIONS
# ==================================================

def numeric_field(data, column):
    """Return a numeric series even if the column is missing."""

    if column not in data.columns:
        return pd.Series(
            np.nan,
            index=data.index,
            dtype="float64"
        )

    return pd.to_numeric(
        data[column],
        errors="coerce"
    )


def safe_numeric(data, column):
    """Safely retrieve an optional numeric field."""

    if column not in data.columns:
        return pd.Series(
            np.nan,
            index=data.index,
            dtype="float64"
        )

    return pd.to_numeric(
        data[column],
        errors="coerce"
    )


def parse_flags(value):
    if pd.isna(value):
        return 0

    try:
        return int(str(value), 16)
    except (ValueError, TypeError):
        return 0


# ==================================================
# 5. PREPARE PACKET INFORMATION
# ==================================================

for column in packet_fields:
    if column not in packets.columns:
        packets[column] = pd.NA

packets["TIME"] = numeric_field(
    packets, "frame.time_epoch"
)

packets["SOURCE_IP"] = packets["ip.src"].fillna(
    packets["ipv6.src"]
)

packets["DESTINATION_IP"] = packets["ip.dst"].fillna(
    packets["ipv6.dst"]
)

packets["PROTOCOL_ID"] = numeric_field(
    packets, "ip.proto"
).fillna(
    numeric_field(packets, "ipv6.nxt")
)

packets["SRC_PORT"] = numeric_field(
    packets, "tcp.srcport"
).fillna(
    numeric_field(packets, "udp.srcport")
).fillna(0).astype(int)

packets["DST_PORT"] = numeric_field(
    packets, "tcp.dstport"
).fillna(
    numeric_field(packets, "udp.dstport")
).fillna(0).astype(int)

packets = packets.dropna(
    subset=[
        "TIME",
        "SOURCE_IP",
        "DESTINATION_IP",
        "PROTOCOL_ID"
    ]
).copy()

if packets.empty:
    raise RuntimeError("No valid IP packets found.")

packets["PROTOCOL_ID"] = packets["PROTOCOL_ID"].astype(int)

# ==================================================
# 6. CREATE NUMERIC PACKET FEATURES
# ==================================================

packets["TCP_FLAGS_NUM"] = packets["tcp.flags"].apply(
    parse_flags
)

packets["WINDOW_NUM"] = numeric_field(
    packets, "tcp.window_size_value"
)

packets["MSS_NUM"] = numeric_field(
    packets, "tcp.options.mss_val"
)

packets["WSCALE_NUM"] = numeric_field(
    packets, "tcp.options.wscale.shift"
)

packets["IP_LENGTH"] = numeric_field(
    packets, "ip.len"
).fillna(
    numeric_field(packets, "ipv6.plen") + 40
)

packets["IP_LENGTH"] = packets["IP_LENGTH"].fillna(
    numeric_field(packets, "frame.len")
)

packets["TOS_NUM"] = numeric_field(
    packets, "ip.dsfield"
).fillna(
    numeric_field(packets, "ipv6.tclass")
)

# ==================================================
# 7. CREATE FLOW KEY
# ==================================================

packets["SOURCE_ENDPOINT"] = (
    packets["SOURCE_IP"].astype(str)
    + ":"
    + packets["SRC_PORT"].astype(str)
)

packets["DESTINATION_ENDPOINT"] = (
    packets["DESTINATION_IP"].astype(str)
    + ":"
    + packets["DST_PORT"].astype(str)
)

packets["FLOW_KEY"] = packets.apply(
    lambda row: (
        row["PROTOCOL_ID"],
        *sorted([
            row["SOURCE_ENDPOINT"],
            row["DESTINATION_ENDPOINT"]
        ])
    ),
    axis=1
)

print("Grouping network flows...")

# ==================================================
# 8. IDENTIFY FLOW DIRECTIONS
# ==================================================

directions = {}

for flow_key, group in packets.groupby("FLOW_KEY"):

    syn_packets = group[
        group["TCP_FLAGS_NUM"].apply(
            lambda value: (int(value) & 0x12) == 0x02
        )
    ]

    first_packet = (
        syn_packets.iloc[0]
        if not syn_packets.empty
        else group.iloc[0]
    )

    directions[flow_key] = (
        first_packet["SOURCE_ENDPOINT"],
        first_packet["DESTINATION_ENDPOINT"]
    )

packets["INIT_SOURCE"] = packets["FLOW_KEY"].map(
    lambda key: directions[key][0]
)

# Preserve the original live detector direction convention
packets["IS_IN_DIRECTION"] = (
    packets["SOURCE_ENDPOINT"] == packets["INIT_SOURCE"]
)

# ==================================================
# 9. PROTOCOL MAPPING
# ==================================================

protocol_map = {
    "PROTOCOL_MAP_gre": 47,
    "PROTOCOL_MAP_icmp": 1,
    "PROTOCOL_MAP_ipv6": 41,
    "PROTOCOL_MAP_ipv6-icmp": 58,
    "PROTOCOL_MAP_skip": 57,
    "PROTOCOL_MAP_tcp": 6,
    "PROTOCOL_MAP_udp": 17
}

# ==================================================
# 10. EXTRACT FLOW FEATURES
# ==================================================

print("Extracting flow features...")

rows = []

for flow_key, group in packets.groupby("FLOW_KEY"):

    incoming = group[group["IS_IN_DIRECTION"]].copy()
    outgoing = group[~group["IS_IN_DIRECTION"]].copy()

    if incoming.empty:
        continue

    # Retrieve optional fields safely
    in_windows = safe_numeric(
        incoming, "WINDOW_NUM"
    ).dropna()

    out_windows = safe_numeric(
        outgoing, "WINDOW_NUM"
    ).dropna()

    all_flags = safe_numeric(
        group, "TCP_FLAGS_NUM"
    ).fillna(0).astype(int).tolist()

    # Identify SYN and SYN-ACK packets
    incoming_flags = safe_numeric(
        incoming, "TCP_FLAGS_NUM"
    ).fillna(0).astype(int)

    outgoing_flags = safe_numeric(
        outgoing, "TCP_FLAGS_NUM"
    ).fillna(0).astype(int)

    incoming_syn = incoming[
        incoming_flags.apply(
            lambda value: (value & 0x12) == 0x02
        )
    ].copy()

    outgoing_syn = outgoing[
        outgoing_flags.apply(
            lambda value: (value & 0x12) == 0x12
        )
    ].copy()

    # Safe MSS and window-scale retrieval
    mss = safe_numeric(
        incoming_syn, "MSS_NUM"
    ).dropna()

    scale_in = safe_numeric(
        incoming_syn, "WSCALE_NUM"
    ).dropna()

    scale_out = safe_numeric(
        outgoing_syn, "WSCALE_NUM"
    ).dropna()

    protocol = int(group["PROTOCOL_ID"].iloc[0])

    incoming_tos = safe_numeric(
        incoming, "TOS_NUM"
    ).dropna()

    outgoing_tos = safe_numeric(
        outgoing, "TOS_NUM"
    ).dropna()

    incoming_bytes = safe_numeric(
        incoming, "IP_LENGTH"
    ).fillna(0)

    outgoing_bytes = safe_numeric(
        outgoing, "IP_LENGTH"
    ).fillna(0)

    row = {
        "L4_SRC_PORT": int(incoming.iloc[0]["SRC_PORT"]),

        "L4_DST_PORT": int(incoming.iloc[0]["DST_PORT"]),

        "FLOW_DURATION_MILLISECONDS": (
            group["TIME"].max() - group["TIME"].min()
        ) * 1000,

        "PROTOCOL": protocol,

        "TCP_FLAGS": reduce(
            lambda a, b: a | b,
            all_flags,
            0
        ),

        "TCP_WIN_MAX_IN": (
            in_windows.max() if not in_windows.empty else 0
        ),

        "TCP_WIN_MAX_OUT": (
            out_windows.max() if not out_windows.empty else 0
        ),

        "TCP_WIN_MIN_IN": (
            in_windows.min() if not in_windows.empty else 0
        ),

        "TCP_WIN_MIN_OUT": (
            out_windows.min() if not out_windows.empty else 0
        ),

        "TCP_WIN_MSS_IN": (
            mss.iloc[0] if not mss.empty else 0
        ),

        "TCP_WIN_SCALE_IN": (
            scale_in.iloc[0] if not scale_in.empty else 0
        ),

        "TCP_WIN_SCALE_OUT": (
            scale_out.iloc[0] if not scale_out.empty else 0
        ),

        "SRC_TOS": (
            incoming_tos.iloc[0] if not incoming_tos.empty else 0
        ),

        "DST_TOS": (
            outgoing_tos.iloc[0] if not outgoing_tos.empty else 0
        ),

        "IN_BYTES": incoming_bytes.sum(),

        "IN_PKTS": len(incoming),

        "OUT_BYTES": outgoing_bytes.sum(),

        "OUT_PKTS": len(outgoing)
    }

    for column, protocol_id in protocol_map.items():
        row[column] = int(protocol == protocol_id)

    row["SOURCE_IP"] = incoming.iloc[0]["SOURCE_IP"]
    row["DESTINATION_IP"] = incoming.iloc[0]["DESTINATION_IP"]

    rows.append(row)

# ==================================================
# 11. CREATE FEATURE DATAFRAME
# ==================================================

flow_features = pd.DataFrame(rows)

if flow_features.empty:
    raise RuntimeError("No flow features could be generated.")

# ==================================================
# 12. MATCH MODEL INPUT FEATURES
# ==================================================

X = flow_features.reindex(
    columns=features,
    fill_value=0
)

X = X.replace(
    [np.inf, -np.inf],
    0
).fillna(0)

print("\nFlows processed:", len(X))
print("Features extracted:", len(X.columns))

# ==================================================
# 13. RUN MODEL PREDICTIONS
# ==================================================

print("\nRunning model predictions...")

predictions = model.predict(X)
probabilities = model.predict_proba(X)

results = flow_features[
    [
        "SOURCE_IP",
        "DESTINATION_IP",
        "L4_SRC_PORT",
        "L4_DST_PORT",
        "PROTOCOL"
    ]
].copy()

results["Predicted Traffic"] = predictions

results["Confidence (%)"] = (
    probabilities.max(axis=1) * 100
).round(2)

# ==================================================
# 14. SAVE RESULTS
# ==================================================

results.to_csv(
    OUTPUT_FILE,
    index=False
)

# ==================================================
# 15. DISPLAY RESULTS
# ==================================================

print("\n========== DETECTION RESULTS ==========")

print("Total packets:", len(packets))
print("Total flows:", len(results))

print("\nPrediction summary:")

print(
    results["Predicted Traffic"].value_counts()
)

print("\nFirst 20 predictions:")

print(
    results.head(20).to_string(index=False)
)

print("\nResults saved to:")
print(OUTPUT_FILE)
