
import pandas as pd

from flow_detector import load_flow_model


def get_feature_importance():

    model, preprocessor = load_flow_model()

    feature_names = (
        preprocessor.get_feature_names_out()
    )

    importance = model.feature_importances_

    df = pd.DataFrame({
        "feature": feature_names,
        "importance": importance
    })

    df["feature"] = (
        df["feature"]
        .str.replace("numerical__", "", regex=False)
        .str.replace("categorical__", "", regex=False)
    )

    df = df.sort_values(
        "importance",
        ascending=False
    ).reset_index(drop=True)

    df["importance_percentage"] = (
        df["importance"] * 100
    )

    return df


if __name__ == "__main__":

    print("=" * 50)
    print("NETSENTINEL AI - MODEL EXPLAINABILITY")
    print("=" * 50)

    importance = get_feature_importance()

    print("\nTop 15 Important Features:\n")

    print(
        importance.head(15).to_string(index=False)
    )

    print("\nTotal transformed features:", len(importance))

    print("\nFeature importance calculated successfully!")
