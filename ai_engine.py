
import pandas as pd
from sklearn.ensemble import IsolationForest


def detect_anomalies(df, contamination=0.05):

    df = df.copy()

    features = [
        "source_port",
        "destination_port",
        "payload_length",
        "ttl"
    ]

    if len(df) < 20:
        raise ValueError("At least 20 packets are required.")

    X = df[features].apply(
        pd.to_numeric, errors="coerce"
    ).fillna(0)

    model = IsolationForest(
        n_estimators=100,
        contamination=contamination,
        random_state=42
    )

    predictions = model.fit_predict(X)

    df["anomaly_score"] = -model.decision_function(X)

    df["traffic_status"] = [
        "Anomalous" if p == -1 else "Normal"
        for p in predictions
    ]

    return df
