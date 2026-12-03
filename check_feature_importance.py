import joblib
import pandas as pd

bundle = joblib.load("notebooks/nids_model_bundle.pkl")
model = bundle["model"]
features = bundle["features"]

importance = pd.DataFrame({
    "Feature": features,
    "Importance": model.feature_importances_
})

importance = importance.sort_values(
    by="Importance",
    ascending=False
)

print(importance.to_string(index=False))