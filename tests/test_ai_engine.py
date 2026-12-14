
import pytest
import pandas as pd
import numpy as np

from ai_engine import detect_anomalies


@pytest.fixture
def sample_traffic():

    rng = np.random.default_rng(42)

    return pd.DataFrame({
        "source_port": rng.integers(1024, 65535, 100),
        "destination_port": rng.choice(
            [80, 443, 53], 100
        ),
        "payload_length": rng.integers(20, 1500, 100),
        "ttl": rng.choice([64, 128], 100)
    })


def test_anomaly_detection(sample_traffic):

    result = detect_anomalies(sample_traffic)

    assert result is not None
    assert len(result) == len(sample_traffic)


def test_output_columns(sample_traffic):

    result = detect_anomalies(sample_traffic)

    assert "anomaly_score" in result.columns
    assert "traffic_status" in result.columns


def test_valid_predictions(sample_traffic):

    result = detect_anomalies(sample_traffic)

    assert result["traffic_status"].isin(
        ["Normal", "Anomalous"]
    ).all()


def test_anomaly_scores(sample_traffic):

    result = detect_anomalies(sample_traffic)

    assert np.isfinite(result["anomaly_score"]).all()


def test_original_data_unchanged(sample_traffic):

    original = sample_traffic.copy(deep=True)

    detect_anomalies(sample_traffic)

    pd.testing.assert_frame_equal(
        sample_traffic,
        original
    )


def test_reproducibility(sample_traffic):

    result1 = detect_anomalies(sample_traffic)
    result2 = detect_anomalies(sample_traffic)

    pd.testing.assert_frame_equal(
        result1,
        result2
    )


def test_contamination_parameter(sample_traffic):

    result = detect_anomalies(
        sample_traffic,
        contamination=0.10
    )

    anomalies = (
        result["traffic_status"] == "Anomalous"
    ).sum()

    assert anomalies == 10
