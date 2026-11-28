import os
import subprocess
import pandas as pd
import joblib
from functools import reduce

TSHARK_PATH = r"C:\Users\Testing\Downloads\Wireshark\tshark.exe"
INTERFACE = "8"

def capture_and_predict():
    print("LIVE DETECTOR STARTED")
    from pathlib import Path
    model_bundle = joblib.load(Path(__file__).resolve().parent / "nids_model_bundle.pkl")
    model = model_bundle["model"]
    features = model_bundle["features"]

    capture_path = os.path.join(os.getcwd(), "dashboard_live_capture.pcapng")

    capture = subprocess.run(
        [
            TSHARK_PATH, "-i", INTERFACE,
            "-a", "duration:30",
            "-w", capture_path
        ],
        capture_output=True,
        text=True,
        timeout=90
    )

    if capture.returncode != 0:
        raise RuntimeError(capture.stderr or "Packet capture failed.")

    packet_fields = [
        "frame.time_epoch", "frame.len",
        "ip.src", "ip.dst", "ip.len", "ip.proto", "ip.dsfield",
        "ipv6.src", "ipv6.dst", "ipv6.plen", "ipv6.nxt", "ipv6.tclass",
        "tcp.srcport", "tcp.dstport", "tcp.flags",
        "tcp.window_size_value", "tcp.options.mss_val",
        "tcp.options.wscale.shift",
        "udp.srcport", "udp.dstport"
    ]

    command = [TSHARK_PATH, "-r", capture_path, "-T", "fields"]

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

    import io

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

    directions = {}

    for flow_key, group in packets.groupby("FLOW_KEY"):
        syn = group[
            group["tcp.flags"].apply(
                lambda x: pd.notna(x) and
                (int(str(x), 16) & 0x12) == 0x02
            )
        ]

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
    packets["TCP_FLAGS_NUM"] = packets["tcp.flags"].apply(
        lambda x: int(str(x), 16) if pd.notna(x) else 0
    )
    dos_syn_counts = packets[
        (packets["PROTOCOL_ID"].astype(int) == 6) &
        ((packets["TCP_FLAGS_NUM"] & 0x02) != 0) &
        ((packets["TCP_FLAGS_NUM"] & 0x10) == 0)
    ].groupby(
        ["SOURCE_IP", "DESTINATION_IP", "DST_PORT"]
    ).size()
    
    dos_pairs = set(
        dos_syn_counts[dos_syn_counts >= 20].index
    )

    scan_syn_packets = packets[
        (packets["PROTOCOL_ID"].astype(int) == 6) &
        ((packets["TCP_FLAGS_NUM"] & 0x02) != 0) &
        ((packets["TCP_FLAGS_NUM"] & 0x10) == 0) 
    ]

    scan_port_counts = scan_syn_packets.groupby(
        ["SOURCE_IP", "DESTINATION_IP"]
    )["DST_PORT"].nunique()

    scanning_pairs = set(
        scan_port_counts[scan_port_counts >= 10].index
    )

    print("\nPORT SCAN CHECK:")
    print(packets[
        (packets["SOURCE_IP"] == "192.168.56.103") &
        (packets["DESTINATION_IP"] == "192.168.56.1")
    ][["tcp.flags", "DST_PORT"]].head(20))
    print("Unique destination ports:",
      packets[
          packets["SOURCE_IP"] == "192.168.56.103"
      ]["DST_PORT"].nunique())
    print(scan_port_counts)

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

    rows = []
    behavior_alerts=[]

    for flow_key, group in packets.groupby("FLOW_KEY"):
        initiator_packets = group[group["IS_IN_DIRECTION"]]

        source_ip = initiator_packets.iloc[0]["SOURCE_IP"]
        destination_ip = initiator_packets.iloc[0]["DESTINATION_IP"]

        behavior_alerts.append(
            "Port Scanning"
            if (source_ip, destination_ip) in scanning_pairs
            else "DoS"
            if any(
                (source_ip, destination_ip, port) in dos_pairs
                for port in group["DST_PORT"].unique()
            )
            else "None"
        )
        incoming = group[group["IS_IN_DIRECTION"]]
        outgoing = group[~group["IS_IN_DIRECTION"]]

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
            incoming["tcp.flags"].apply(
                lambda x: pd.notna(x) and
                (int(str(x), 16) & 0x12) == 0x02
            )
        ]

        outgoing_syn = outgoing[
            outgoing["tcp.flags"].apply(
                lambda x: pd.notna(x) and
                (int(str(x), 16) & 0x12) == 0x12
            )
        ]

        mss = incoming_syn["tcp.options.mss_val"].dropna()

        scale_in = pd.to_numeric(
            incoming_syn.get("tcp.options.wscale.shift", pd.Series(dtype=float)),
            errors="coerce"
        ).dropna()

        scale_out = pd.to_numeric(
            outgoing_syn.get("tcp.options.wscale.shift", pd.Series(dtype=float)),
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
            "SRC_TOS": incoming["TOS_VALUE"].dropna().iloc[0] if incoming["TOS_VALUE"].notna().any() else 0,
            "DST_TOS": outgoing["TOS_VALUE"].dropna().iloc[0] if outgoing["TOS_VALUE"].notna().any() else 0,
            "IN_BYTES": incoming["IP_BYTES"].sum(),
            "IN_PKTS": len(incoming),
            "OUT_BYTES": outgoing["IP_BYTES"].sum(),
            "OUT_PKTS": len(outgoing)
        }

        for column, protocol_id in protocol_map.items():
            row[column] = int(protocol == protocol_id)

        rows.append(row)

    flow_features = pd.DataFrame(rows)[features]
    print("\nLIVE FEATURE CHECK:")
    print(flow_features.head())
    print("\nFeature data types:")
    print(flow_features.dtypes)
    print("\nMissing values:")
    print(flow_features.isnull().sum())

    predictions = model.predict(flow_features)
    probabilities = model.predict_proba(flow_features)

    results = flow_features[
        ["L4_SRC_PORT", "L4_DST_PORT", "PROTOCOL"]
    ].copy()

    results["Predicted Traffic"] = predictions
    results["Behavior Alert"] = behavior_alerts
    results["Confidence (%)"] = (
        probabilities.max(axis=1) * 100
    ).round(2)

    print("\nBEHAVIOR ALERT CHECK:")
    print(results["Behavior Alert"].value_counts())

    return results

if __name__ == "__main__":
    results = capture_and_predict()
    print("\nLIVE DETECTION RESULTS:")
    print(results.to_string(index=False))
