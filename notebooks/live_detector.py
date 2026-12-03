
import os
import subprocess
import pandas as pd
import joblib
from functools import reduce
import io

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

TSHARK_PATH = r"C:\Users\Testing\Downloads\Wireshark\tshark.exe"
INTERFACE = r"\Device\NPF_{ED89D0B2-FB25-43BB-A8CB-291FC716A53A}"

MODEL_PATH = os.path.join(BASE_DIR, "nids_model_bundle.pkl")
CAPTURE_PATH = os.path.join(BASE_DIR, "dashboard_live_capture.pcapng")

SCAN_PORT_THRESHOLD = 10
SCAN_SYN_THRESHOLD = 10
DOS_SYN_THRESHOLD = 50

# Simulated Malware demonstration settings
KALI_TEST_IP = "192.168.56.103"
MALWARE_TEST_PORT = 4444


def get_tcp_flags(value):
    if pd.isna(value):
        return 0

    try:
        return int(str(value), 16)
    except (ValueError, TypeError):
        return 0


def capture_and_predict():

    model_bundle = joblib.load(MODEL_PATH)

    model = model_bundle["model"]
    features = model_bundle["features"]

    capture = subprocess.run(
        [
            TSHARK_PATH,
            "-i", INTERFACE,
            "-a", "duration:30",
            "-w", CAPTURE_PATH
        ],
        capture_output=True,
        text=True,
        timeout=45
    )

    if capture.returncode != 0:
        raise RuntimeError(
            capture.stderr or "Packet capture failed."
        )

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
        "-r", CAPTURE_PATH,
        "-T", "fields"
    ]

    for field in packet_fields:
        command.extend(["-e", field])

    command.extend([
        "-E", "header=y",
        "-E", "separator=,",
        "-E", "quote=d"
    ])

    extracted = subprocess.run(
        command,
        capture_output=True,
        text=True
    )

    if extracted.returncode != 0:
        raise RuntimeError(
            extracted.stderr or "Packet extraction failed."
        )

    packets = pd.read_csv(
        io.StringIO(extracted.stdout)
    )

    if packets.empty:
        raise RuntimeError("No packets were captured.")

    for column in packet_fields:
        if column not in packets.columns:
            packets[column] = pd.NA

    packets["frame.time_epoch"] = pd.to_numeric(
        packets["frame.time_epoch"],
        errors="coerce"
    )

    packets["SOURCE_IP"] = (
        packets["ip.src"].fillna(packets["ipv6.src"])
    )

    packets["DESTINATION_IP"] = (
        packets["ip.dst"].fillna(packets["ipv6.dst"])
    )

    packets["PROTOCOL_ID"] = pd.to_numeric(
        packets["ip.proto"].fillna(packets["ipv6.nxt"]),
        errors="coerce"
    )

    packets["SRC_PORT"] = pd.to_numeric(
        packets["tcp.srcport"]
        .fillna(packets["udp.srcport"]),
        errors="coerce"
    ).fillna(0).astype(int)

    packets["DST_PORT"] = pd.to_numeric(
        packets["tcp.dstport"]
        .fillna(packets["udp.dstport"]),
        errors="coerce"
    ).fillna(0).astype(int)

    packets = packets.dropna(
        subset=[
            "SOURCE_IP",
            "DESTINATION_IP",
            "PROTOCOL_ID",
            "frame.time_epoch"
        ]
    ).copy()

    if packets.empty:
        raise RuntimeError("No valid IP packets were found.")

    packets["PROTOCOL_ID"] = packets[
        "PROTOCOL_ID"
    ].astype(int)

    packets["SOURCE_ENDPOINT"] = (
        packets["SOURCE_IP"]
        + ":"
        + packets["SRC_PORT"].astype(str)
    )

    packets["DESTINATION_ENDPOINT"] = (
        packets["DESTINATION_IP"]
        + ":"
        + packets["DST_PORT"].astype(str)
    )

    packets["TCP_FLAG_VALUE"] = (
        packets["tcp.flags"].apply(get_tcp_flags)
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
            (group["TCP_FLAG_VALUE"] & 0x12) == 0x02
        ]

        first = syn.iloc[0] if not syn.empty else group.iloc[0]

        directions[flow_key] = (
            first["SOURCE_ENDPOINT"],
            first["DESTINATION_ENDPOINT"],
            first["SOURCE_IP"],
            first["DESTINATION_IP"]
        )

    packets["INIT_SOURCE"] = packets["FLOW_KEY"].map(
        lambda key: directions[key][0]
    )

    packets["INIT_DESTINATION"] = packets["FLOW_KEY"].map(
        lambda key: directions[key][1]
    )

    packets["INIT_SOURCE_IP"] = packets["FLOW_KEY"].map(
        lambda key: directions[key][2]
    )

    packets["INIT_DESTINATION_IP"] = packets["FLOW_KEY"].map(
        lambda key: directions[key][3]
    )

    packets["IS_IN_DIRECTION"] = (
        packets["SOURCE_ENDPOINT"] == packets["INIT_SOURCE"]
    )

    numeric_columns = [
        "ip.len",
        "ipv6.plen",
        "ip.dsfield",
        "ipv6.tclass",
        "tcp.window_size_value",
        "tcp.options.mss_val",
        "tcp.options.wscale.shift"
    ]

    for column in numeric_columns:
        packets[column] = pd.to_numeric(
            packets[column],
            errors="coerce"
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

    for flow_key, group in packets.groupby("FLOW_KEY"):

        incoming = group[group["IS_IN_DIRECTION"]]
        outgoing = group[~group["IS_IN_DIRECTION"]]

        flags = group["TCP_FLAG_VALUE"].tolist()

        in_windows = incoming[
            "tcp.window_size_value"
        ].dropna()

        out_windows = outgoing[
            "tcp.window_size_value"
        ].dropna()

        incoming_syn = incoming[
            (incoming["TCP_FLAG_VALUE"] & 0x12) == 0x02
        ]

        outgoing_syn = outgoing[
            (outgoing["TCP_FLAG_VALUE"] & 0x12) == 0x12
        ]

        mss = incoming_syn[
            "tcp.options.mss_val"
        ].dropna()

        scale_in = incoming_syn[
            "tcp.options.wscale.shift"
        ].dropna()

        scale_out = outgoing_syn[
            "tcp.options.wscale.shift"
        ].dropna()

        protocol = int(group["PROTOCOL_ID"].iloc[0])

        row = {
            "L4_SRC_PORT": int(
                incoming.iloc[0]["SRC_PORT"]
                if not incoming.empty
                else group.iloc[0]["SRC_PORT"]
            ),

            "L4_DST_PORT": int(
                incoming.iloc[0]["DST_PORT"]
                if not incoming.empty
                else group.iloc[0]["DST_PORT"]
            ),

            "FLOW_DURATION_MILLISECONDS": (
                group["frame.time_epoch"].max()
                - group["frame.time_epoch"].min()
            ) * 1000,

            "PROTOCOL": protocol,

            "TCP_FLAGS": reduce(
                lambda a, b: a | b,
                flags,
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
                incoming["TOS_VALUE"].dropna().iloc[0]
                if incoming["TOS_VALUE"].notna().any()
                else 0
            ),

            "DST_TOS": (
                outgoing["TOS_VALUE"].dropna().iloc[0]
                if outgoing["TOS_VALUE"].notna().any()
                else 0
            ),

            "IN_BYTES": incoming["IP_BYTES"].sum(),
            "IN_PKTS": len(incoming),
            "OUT_BYTES": outgoing["IP_BYTES"].sum(),
            "OUT_PKTS": len(outgoing)
        }

        for column, protocol_id in protocol_map.items():
            row[column] = int(protocol == protocol_id)

        rows.append(row)

    flow_features = pd.DataFrame(rows)

    flow_features = flow_features.reindex(
        columns=features,
        fill_value=0
    )

    predictions = model.predict(flow_features)
    probabilities = model.predict_proba(flow_features)

    metadata = []

    pair_groups = packets.groupby(
        ["INIT_SOURCE_IP", "INIT_DESTINATION_IP"]
    )

    pair_stats = {}
    port_stats = {}

    for pair_key, pair in pair_groups:

        outbound = pair[pair["IS_IN_DIRECTION"]]

        syn_packets = (
            (outbound["TCP_FLAG_VALUE"] & 0x12) == 0x02
        )

        pair_stats[pair_key] = {
            "PACKET_COUNT": len(pair),
            "UNIQUE_PORTS": outbound["DST_PORT"].nunique(),
            "SYN_COUNT": int(syn_packets.sum())
        }

        for destination_port, port_group in outbound.groupby("DST_PORT"):

            port_syn_count = (
                (port_group["TCP_FLAG_VALUE"] & 0x12) == 0x02
            ).sum()

            port_stats[
                (pair_key[0], pair_key[1], int(destination_port))
            ] = int(port_syn_count)

    for flow_key, group in packets.groupby("FLOW_KEY"):

        source_ip = directions[flow_key][2]
        destination_ip = directions[flow_key][3]

        pair_key = (source_ip, destination_ip)

        stats = pair_stats[pair_key]

        outgoing_flow = group[group["IS_IN_DIRECTION"]]

        if not outgoing_flow.empty:
            destination_port = int(
                outgoing_flow.iloc[0]["DST_PORT"]
            )
        else:
            destination_port = int(group.iloc[0]["DST_PORT"])

        port_syn_count = port_stats.get(
            (source_ip, destination_ip, destination_port),
            0
        )

        metadata.append({
            "SOURCE_IP": source_ip,
            "DESTINATION_IP": destination_ip,
            "DESTINATION_PORT": destination_port,
            "PACKET_COUNT": stats["PACKET_COUNT"],
            "UNIQUE_PORTS": stats["UNIQUE_PORTS"],
            "SYN_COUNT": stats["SYN_COUNT"],
            "PORT_SYN_COUNT": port_syn_count
        })

    detection_methods = []

    for index, item in enumerate(metadata):

        unique_ports = item["UNIQUE_PORTS"]
        syn_count = item["SYN_COUNT"]
        port_syn_count = item["PORT_SYN_COUNT"]
        destination_port = item["DESTINATION_PORT"]

        # Simulated Malware demonstration rule
        if (
            item["SOURCE_IP"] == KALI_TEST_IP
            and destination_port == MALWARE_TEST_PORT
        ):

            predictions[index] = "Malware"
            detection_methods.append("Simulated Kali Test Rule")

        elif port_syn_count >= DOS_SYN_THRESHOLD:

            predictions[index] = "Denial of Service"
            detection_methods.append("DoS SYN Rate Rule")

        elif (
            unique_ports >= SCAN_PORT_THRESHOLD
            and syn_count >= SCAN_SYN_THRESHOLD
        ):

            predictions[index] = "Port Scanning"
            detection_methods.append("SYN Scan Rule")

        else:

            detection_methods.append("ML Model")

    results = flow_features[
        [
            "L4_SRC_PORT",
            "L4_DST_PORT",
            "PROTOCOL"
        ]
    ].copy()

    results["SOURCE_IP"] = [
        item["SOURCE_IP"] for item in metadata
    ]

    results["DESTINATION_IP"] = [
        item["DESTINATION_IP"] for item in metadata
    ]

    results["Predicted Traffic"] = predictions

    results["Detection Method"] = detection_methods

    results["Confidence (%)"] = (
        probabilities.max(axis=1) * 100
    ).round(2)

    return results


if __name__ == "__main__":
    print("Starting live network capture...")

    results = capture_and_predict()

    print("\nLive Detection Results:")
    print(results.to_string(index=False))
