import pandas as pd
import joblib

df = pd.read_csv("data/train_net.csv")
bundle = joblib.load("notebooks/nids_model_bundle.pkl")

features = bundle["features"]
labels = df["ALERT"].fillna("Normal")

X = df.drop(columns=["ALERT", "ID"], errors="ignore")
X = pd.get_dummies(X, columns=["PROTOCOL_MAP"])
X = X.reindex(columns=features, fill_value=0)

for label in ["Normal", "Denial of Service"]:
    sample = X.loc[labels == label].sample(
        n=min(5000, (labels == label).sum()),
        random_state=42
    )

    print("\n", label)
    print(sample.median().sort_values(ascending=False).head(12))

columns = [
    "L4_SRC_PORT",
    "L4_DST_PORT",
    "PROTOCOL",
    "FLOW_DURATION_MILLISECONDS",
    "IN_BYTES",
    "OUT_BYTES",
    "IN_PKTS",
    "OUT_PKTS",
    "TCP_FLAGS",
    "TCP_WIN_MIN_IN",
    "TCP_WIN_MAX_IN",
    "TCP_WIN_MIN_OUT",
    "TCP_WIN_MAX_OUT",
    "TCP_WIN_MSS_IN",
    "TCP_WIN_SCALE_OUT"
]

for label in ["Normal", "Denial of Service"]:
    print(f"\n--- {label}: 5 actual records ---")
    print(
        df.loc[labels == label, columns]
        .sample(5, random_state=42)
        .to_string(index=False)
    )