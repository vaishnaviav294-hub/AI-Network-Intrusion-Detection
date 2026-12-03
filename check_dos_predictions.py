import pandas as pd
import joblib
from sklearn.metrics import classification_report, confusion_matrix

df = pd.read_csv("data/train_net.csv")
bundle = joblib.load("notebooks/nids_model_bundle.pkl")

features = bundle["features"]
model = bundle["model"]

labels = df["ALERT"].fillna("Normal")

dos = df[labels == "Denial of Service"].sample(
    1000, random_state=21
)

normal = df[labels == "Normal"].sample(
    1000, random_state=21
)

test = pd.concat([dos, normal])

y_true = test["ALERT"].fillna("Normal")

X = test.drop(columns=["ALERT", "ID"], errors="ignore")
X = pd.get_dummies(X, columns=["PROTOCOL_MAP"])
X = X.reindex(columns=features, fill_value=0)

predictions = model.predict(X)

print("\nCONFUSION MATRIX")
print(confusion_matrix(
    y_true,
    predictions,
    labels=["Normal", "Denial of Service"]
))

print("\nCLASSIFICATION REPORT")
print(classification_report(
    y_true,
    predictions,
    labels=["Normal", "Denial of Service"],
    zero_division=0
))

print("\nPREDICTED CLASSES")
print(pd.Series(predictions).value_counts())