
import shap
import pandas as pd
import numpy as np

from pathlib import Path
from scipy.sparse import issparse
from flow_detector import load_flow_model


def explain_prediction(df, row_index=0):

    model, preprocessor = load_flow_model()

    required_features = list(
        preprocessor.feature_names_in_
    )

    if not 0 <= row_index < len(df):
        raise IndexError("Invalid row index.")

    sample = df.iloc[[row_index]][required_features]

    X = preprocessor.transform(sample)

    if issparse(X):
        X = X.toarray()

    prediction = model.predict(X)[0]

    attack_index = list(model.classes_).index(1)

    probability = float(
        model.predict_proba(X)[0][attack_index]
    )

    explainer = shap.TreeExplainer(model)

    explanation = explainer(X)

    values = np.asarray(explanation.values)

    if values.ndim != 3:
        raise ValueError("Unexpected SHAP output shape.")

    shap_values = values[0, :, attack_index]

    base_value = float(
        explanation.base_values[0, attack_index]
    )

    feature_names = preprocessor.get_feature_names_out()

    results = pd.DataFrame({
        "feature": feature_names,
        "feature_value": X[0],
        "shap_value": shap_values
    })

    results["feature"] = (
        results["feature"]
        .str.replace("numerical__", "", regex=False)
        .str.replace("categorical__", "", regex=False)
    )

    results["absolute_importance"] = (
        results["shap_value"].abs()
    )

    results["contribution"] = np.where(
        results["shap_value"] > 0,
        "Towards Attack",
        np.where(
            results["shap_value"] < 0,
            "Towards Normal",
            "Neutral"
        )
    )

    results = results.sort_values(
        "absolute_importance",
        ascending=False
    ).reset_index(drop=True)

    reconstructed = float(
        base_value + shap_values.sum()
    )

    return {
        "prediction": (
            "Attack" if prediction == 1 else "Normal"
        ),
        "attack_probability": probability,
        "base_value": base_value,
        "reconstructed_probability": reconstructed,
        "additivity_verified": bool(
            np.isclose(
                reconstructed,
                probability,
                atol=0.00001
            )
        ),
        "features": results
    }


if __name__ == "__main__":

    print("=" * 50)
    print("NETSENTINEL AI - SHAP EXPLAINABILITY")
    print("=" * 50)

    dataset_path = (
        Path(__file__).resolve().parent
        / "datasets"
        / "UNSW_NB15_testing-set.csv"
    )

    df = pd.read_csv(dataset_path)

    print("\nExplaining network flow...", flush=True)

    result = explain_prediction(df, row_index=0)

    print("\nPrediction:", result["prediction"])

    print(
        "Attack Probability:",
        f"{result['attack_probability']:.2%}"
    )

    print(
        "Baseline Probability:",
        f"{result['base_value']:.2%}"
    )

    print(
        "Reconstructed Probability:",
        f"{result['reconstructed_probability']:.2%}"
    )

    print(
        "Additivity Verified:",
        result["additivity_verified"]
    )

    print("\nTop 10 Contributing Features:\n")

    print(
        result["features"]
        .head(10)
        .to_string(index=False)
    )

    print("\nSHAP explanation completed successfully!")
