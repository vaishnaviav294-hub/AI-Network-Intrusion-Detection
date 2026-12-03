
import pandas as pd
import joblib

from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    classification_report
)

# Load trained model bundle
bundle = joblib.load("notebooks/nids_model_bundle.pkl")

model = bundle["model"]
features = bundle["features"]

# Load demonstration dataset
df = pd.read_csv("data/demo_sample.csv")

print("Dataset loaded:", df.shape)

# Prepare model input
X = pd.get_dummies(df, columns=["PROTOCOL_MAP"])
X = X.reindex(columns=features, fill_value=0)

print("\nExpected features:", len(features))
print("Prepared features:", X.shape[1])
print("Missing values:", X.isnull().sum().sum())

# Generate actual model predictions
predictions = model.predict(X)

df["PREDICTED_CLASS"] = predictions

# Prediction distribution
print("\nACTUAL MODEL PREDICTION DISTRIBUTION:")
print(df["PREDICTED_CLASS"].value_counts().to_string())

# Confusion matrix
print("\nCOMPLETE CONFUSION MATRIX:")
print(pd.crosstab(
    df["ALERT"],
    df["PREDICTED_CLASS"]
).to_string())

# Accuracy
accuracy = accuracy_score(
    df["ALERT"],
    df["PREDICTED_CLASS"]
)

print("\nOVERALL ACCURACY:")
print(f"{accuracy * 100:.2f}%")

# Classification report
print("\nCLASSIFICATION REPORT:")
print(classification_report(
    df["ALERT"],
    df["PREDICTED_CLASS"],
    labels=[
        "Normal",
        "Port Scanning",
        "Denial of Service",
        "Malware"
    ],
    zero_division=0
))

# Save predictions
output_path = "data/demo_predictions.csv"

df.to_csv(output_path, index=False)

print("\nPredictions saved successfully to:", output_path)
