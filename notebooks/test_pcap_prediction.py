
import os
import subprocess
import pandas as pd
import joblib
from functools import reduce
import io

TSHARK_PATH = r"C:\Users\Testing\Downloads\Wireshark\tshark.exe"
INTERFACE = r"\Device\NPF_{ED89D0B2-FB25-43BB-A8CB-291FC716A53A}"
CAPTURE_PATH = r"C:\Users\Testing\Downloads\AI-Network-Intrusion-Detection\notebooks\nids_test.pcap"


def is_syn_packet(value):
    if pd.isna(value):
        return False

    try:
        flags = int(str(value), 16)
        return (flags & 0x12) == 0x02
    except (ValueError, TypeError):
        return False


def capture_and_predict():
    model_bundle = joblib.load("nids_model_bundle.pkl")
    model = model_bundle["model"]
    features = model_bundle["features"]

    packet_fields = [
        "frame.time_epoch", "frame.len",
        "ip.src", "ip.dst", "ip.len", "ip.proto", "ip.dsfield",
        "ipv6.src", "ipv6.dst", "ipv6.plen", "ipv6.nxt", "ipv6.tclass",
        "tcp.srcport", "tcp.dstport", "tcp.flags",
        "tcp.window_size_value", "tcp.options.mss_val",
        "tcp.options.wscale.shift",
        "udp.srcport", "udp.dstport"
    ]

    command = [TSHARK_PATH, "-r", CAPTURE_PATH, "-T", "fields"]

    for field in packet_fields:
        command.extend(["-e", field])

    command.extend(["-E", "header=y", "-E", "separator=,", "-E", "quote=d"])

    extracted = subprocess.run(
        command,
        capture_output=True,
        text=True
    )

    if extracted.returncode != 0:
        raise RuntimeError(extracted.stderr or "Packet extraction failed.")

    packets = pd.read_csv(io.StringIO(extracted.stdout))

    if packets.empty:
        raise RuntimeError("No packets were captured.")

    packets["SOURCE_IP"] = packets["ip.src"].fillna(packets["ipv6.src"])
    packets["DESTINATION_IP"] = packets["ip.dst"].fillna(packets["ipv6.dst"])
    packets["PROTOCOL_ID"] = packets["ip.proto"].fillna(packets["ipv6.nxt"])

    packets["SRC_PORT"] = (
        packets["tcp.srcport"]
        .fillna(packets["udp.srcport"])
        .fillna(0).astype(int)
    )

    packets["DST_PORT"] = (
        packets["tcp.dstport"]
        .fillna(packets["udp.dstport"])
        .fillna(0).astype(int)
    )

    packets = packets.dropna(
        subset=["SOURCE_IP", "DESTINATION_IP", "PROTOCOL_ID"]
    ).copy()

    if packets.empty:
        raise RuntimeError("No valid IP packets were found.")

    packets["SOURCE_ENDPOINT"] = (
        packets["SOURCE_IP"] + ":" + packets["SRC_PORT"].astype(str)
    )

    packets["DESTINATION_ENDPOINT"] = (
        packets["DESTINATION_IP"] + ":" + packets["DST_PORT"].astype(str)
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

    # Determine the initiator direction for each flow.
    directions = {}

    for flow_key, group in packets.groupby("FLOW_KEY"):
        syn = group[group["tcp.flags"].apply(is_syn_packet)]
        first = syn.iloc[0] if len(syn) else group.iloc[0]

        directions[flow_key] = (
            first["SOURCE_ENDPOINT"],
            first["DESTINATION_ENDPOINT"]
        )

    packets["INIT_SOURCE"] = packets["FLOW_KEY"].map(
        lambda x: directions[x][0]
    )

    packets["IS_IN_DIRECTION"] = (
        packets["SOURCE_ENDPOINT"] == packets["INIT_SOURCE"]
    )

    numeric_columns = [
        "ip.len", "ipv6.plen", "ip.dsfield", "ipv6.tclass",
        "tcp.options.mss_val", "tcp.options.wscale.shift"
    ]

    for column in numeric_columns:
        if column not in packets.columns:
            packets[column] = 0

        packets[column] = pd.to_numeric(
            packets[column], errors="coerce"
        )

    packets["IP_BYTES"] = packets["ip.len"].fillna(
        packets["ipv6.plen"] + 40
    )

    packets["TOS_VALUE"] = packets["ip.dsfield"].fillna(
        packets["ipv6.tclass"]
    )

    protocol_map = {
        "PROTOCOL_MAP_gre": 47,
        "PROTOCOL_MAP_icmp": 1,
        "PROTOCOL_MAP_ipv6": 41,
        "PROTOCOL_MAP_ipv6-icmp": 58,
        "PROTOCOL_MAP_skip": 57,
        "PROTOCOL_MAP_tcp": 6,
        "PROTOCOL_MAP_udp": 17
    }

    # Detect a possible port scan from repeated SYN requests
    # to 10 or more distinct destination ports on one target.
    syn_packets = packets[
        packets["tcp.flags"].apply(is_syn_packet)
    ]

    scan_counts = syn_packets.groupby(
        ["SOURCE_IP", "DESTINATION_IP"]
    )["DST_PORT"].nunique()

    scan_pairs = set(
        scan_counts[scan_counts >= 10].index
    )

    rows = []
    flow_pairs = []

    # Build exactly one feature row and one source-target pair per flow.
    for flow_key, group in packets.groupby("FLOW_KEY"):
        incoming = group[group["IS_IN_DIRECTION"]]
        outgoing = group[~group["IS_IN_DIRECTION"]]

        if incoming.empty:
            continue

        flags = group["tcp.flags"].dropna().apply(
            lambda x: int(str(x), 16)
        ).tolist()

        in_windows = pd.to_numeric(
            incoming["tcp.window_size_value"], errors="coerce"
        ).dropna()

        out_windows = pd.to_numeric(
            outgoing["tcp.window_size_value"], errors="coerce"
        ).dropna()

        incoming_syn = incoming[
            incoming["tcp.flags"].apply(is_syn_packet)
        ]

        outgoing_syn = outgoing[
            outgoing["tcp.flags"].apply(
                lambda x: pd.notna(x) and
                (int(str(x), 16) & 0x12) == 0x12
            )
        ]

        mss = incoming_syn["tcp.options.mss_val"].dropna()

        scale_in = pd.to_numeric(
            incoming_syn.get(
                "tcp.options.wscale.shift",
                pd.Series(dtype=float)
            ),
            errors="coerce"
        ).dropna()

        scale_out = pd.to_numeric(
            outgoing_syn.get(
                "tcp.options.wscale.shift",
                pd.Series(dtype=float)
            ),
            errors="coerce"
        ).dropna()

        protocol = int(group["PROTOCOL_ID"].iloc[0])

        row = {
            "L4_SRC_PORT": int(incoming.iloc[0]["SRC_PORT"]),
            "L4_DST_PORT": int(incoming.iloc[0]["DST_PORT"]),
            "FLOW_DURATION_MILLISECONDS": (
                group["frame.time_epoch"].max() -
                group["frame.time_epoch"].min()
            ) * 1000,
            "PROTOCOL": protocol,
            "TCP_FLAGS": reduce(lambda a, b: a | b, flags, 0),
            "TCP_WIN_MAX_IN": in_windows.max() if len(in_windows) else 0,
            "TCP_WIN_MAX_OUT": out_windows.max() if len(out_windows) else 0,
            "TCP_WIN_MIN_IN": in_windows.min() if len(in_windows) else 0,
            "TCP_WIN_MIN_OUT": out_windows.min() if len(out_windows) else 0,
            "TCP_WIN_MSS_IN": mss.iloc[0] if len(mss) else 0,
            "TCP_WIN_SCALE_IN": scale_in.iloc[0] if len(scale_in) else 0,
            "TCP_WIN_SCALE_OUT": scale_out.iloc[0] if len(scale_out) else 0,
            "SRC_TOS": (
                incoming["TOS_VALUE"].dropna().iloc[0]
                if incoming["TOS_VALUE"].notna().any() else 0
            ),
            "DST_TOS": (
                outgoing["TOS_VALUE"].dropna().iloc[0]
                if outgoing["TOS_VALUE"].notna().any() else 0
            ),
            "IN_BYTES": incoming["IP_BYTES"].sum(),
            "IN_PKTS": len(incoming),
            "OUT_BYTES": outgoing["IP_BYTES"].sum(),
            "OUT_PKTS": len(outgoing)
        }

        for column, protocol_id in protocol_map.items():
            row[column] = int(protocol == protocol_id)

        # Append once per flow, not once per protocol feature.
        flow_pairs.append((
            incoming.iloc[0]["SOURCE_IP"],
            incoming.iloc[0]["DESTINATION_IP"]
        ))

        rows.append(row)

    if not rows:
        raise RuntimeError("No flow features could be generated.")

    flow_features = pd.DataFrame(rows)[features]

    if len(flow_features) != len(flow_pairs):
        raise RuntimeError(
            f"Flow alignment error: {len(flow_features)} feature rows "
            f"but {len(flow_pairs)} flow pairs."
        )

    print("\nGenerated flow features:")
    print(flow_features.to_string(index=False))

    test_row = flow_features.iloc[[0]].copy()
    print("\nOriginal prediction:", model.predict(test_row)[0])

    test_row["L4_SRC_PORT"] = 3791
    test_row["L4_DST_PORT"] = 38303
    print(
        "Prediction after changing only ports:",
        model.predict(test_row)[0]
    )

    # Keep the model predictions, then apply the separate scan rule.
    predictions = model.predict(flow_features)

    detection_methods = ["ML Model"] * len(predictions)

    for i, pair in enumerate(flow_pairs):
        if pair in scan_pairs:
            predictions[i] = "Port Scanning"
            detection_methods[i] = "SYN Scan Rule"

    print("\nDetected scan source-target pairs:", scan_pairs)

    probabilities = model.predict_proba(flow_features)

    results = flow_features[
        ["L4_SRC_PORT", "L4_DST_PORT", "PROTOCOL"]
    ].copy()

    results["Predicted Traffic"] = predictions
    results["Detection Method"] = detection_methods
    results["ML Confidence (%)"] = (
        probabilities.max(axis=1) * 100
    ).round(2)

    return results


if __name__ == "__main__":
    results = capture_and_predict()
    print("\nPredictions:")
    print(results.to_string(index=False))
