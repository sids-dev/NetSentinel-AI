
import pandas as pd
import joblib

from pathlib import Path
from functools import lru_cache


MODEL_DIR = (
    Path(__file__).resolve().parent / "models"
)


@lru_cache(maxsize=1)
def load_flow_model():

    model_path = MODEL_DIR / "random_forest_model.pkl"
    preprocessor_path = MODEL_DIR / "preprocessor.pkl"

    if not model_path.exists():
        raise FileNotFoundError(
            "Random Forest model not found. "
            "Run train_model.py first."
        )

    if not preprocessor_path.exists():
        raise FileNotFoundError(
            "Preprocessor not found. "
            "Run train_model.py first."
        )

    model = joblib.load(model_path)
    preprocessor = joblib.load(preprocessor_path)

    return model, preprocessor


def predict_flows(df):

    if df.empty:
        raise ValueError("Network flow dataset is empty.")

    model, preprocessor = load_flow_model()

    df = df.copy()

    required_features = list(
        preprocessor.feature_names_in_
    )

    missing_features = [
        feature
        for feature in required_features
        if feature not in df.columns
    ]

    if missing_features:

        raise ValueError(
            "Missing required features: "
            + ", ".join(missing_features)
        )

    X = df[required_features]

    X_processed = preprocessor.transform(X)

    predictions = model.predict(X_processed)

    probabilities = model.predict_proba(X_processed)

    attack_index = list(model.classes_).index(1)

    df["prediction"] = predictions

    df["traffic_status"] = df["prediction"].map({
        0: "Normal",
        1: "Attack"
    })

    df["attack_probability"] = (
        probabilities[:, attack_index]
    )

    return df


if __name__ == "__main__":

    dataset_path = (
        Path(__file__).resolve().parent
        / "datasets"
        / "UNSW_NB15_testing-set.csv"
    )

    df = pd.read_csv(dataset_path)

    results = predict_flows(df)

    print("\nPrediction Summary:\n")

    print(results["traffic_status"].value_counts())

    print("\nSample Predictions:\n")

    print(results.head())
