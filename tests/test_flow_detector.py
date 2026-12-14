
import pytest
import pandas as pd
import numpy as np

from pathlib import Path
from flow_detector import load_flow_model, predict_flows
from model_evaluation import evaluate_model
from model_explainability import get_feature_importance
from shap_explainer import explain_prediction


@pytest.fixture(scope="module")
def sample_flows():

    dataset_path = (
        Path(__file__).resolve().parents[1]
        / "datasets"
        / "UNSW_NB15_testing-set.csv"
    )

    return pd.read_csv(dataset_path, nrows=100)


def test_model_loading():

    model, preprocessor = load_flow_model()

    assert model is not None
    assert preprocessor is not None


def test_preprocessing(sample_flows):

    model, preprocessor = load_flow_model()

    required_features = list(
        preprocessor.feature_names_in_
    )

    transformed = preprocessor.transform(
        sample_flows[required_features]
    )

    assert transformed.shape[0] == len(sample_flows)
    assert transformed.shape[1] == model.n_features_in_


def test_flow_prediction(sample_flows):

    result = predict_flows(sample_flows)

    assert len(result) == len(sample_flows)


def test_prediction_columns(sample_flows):

    result = predict_flows(sample_flows)

    assert "prediction" in result.columns
    assert "traffic_status" in result.columns
    assert "attack_probability" in result.columns


def test_valid_predictions(sample_flows):

    result = predict_flows(sample_flows)

    assert result["prediction"].isin([0, 1]).all()

    assert result["traffic_status"].isin(
        ["Normal", "Attack"]
    ).all()


def test_probability_range(sample_flows):

    result = predict_flows(sample_flows)

    assert result["attack_probability"].between(
        0, 1
    ).all()


def test_original_data_unchanged(sample_flows):

    original = sample_flows.copy(deep=True)

    predict_flows(sample_flows)

    pd.testing.assert_frame_equal(
        sample_flows,
        original
    )


def test_missing_features(sample_flows):

    invalid_data = sample_flows.drop(
        columns=["sttl"]
    )

    with pytest.raises(ValueError):
        predict_flows(invalid_data)


def test_model_evaluation():

    y_true = [0, 0, 1, 1]
    y_pred = [0, 1, 1, 1]

    metrics = evaluate_model(y_true, y_pred)

    assert metrics["accuracy"] == pytest.approx(0.75)
    assert metrics["precision"] == pytest.approx(2 / 3)
    assert metrics["recall"] == pytest.approx(1.0)
    assert metrics["f1_score"] == pytest.approx(0.8)

    np.testing.assert_array_equal(
        metrics["confusion_matrix"],
        [[1, 1], [0, 2]]
    )


def test_feature_importance():

    importance = get_feature_importance()

    assert not importance.empty

    assert importance["importance"].ge(0).all()

    assert importance["importance"].sum() == (
        pytest.approx(1.0)
    )


def test_shap_explanation(sample_flows):

    result = explain_prediction(
        sample_flows,
        row_index=0
    )

    assert result["prediction"] in [
        "Normal", "Attack"
    ]

    assert not result["features"].empty

    assert result["additivity_verified"] is True

    assert result["reconstructed_probability"] == (
        pytest.approx(
            result["attack_probability"],
            abs=0.00001
        )
    )


def test_invalid_shap_row(sample_flows):

    with pytest.raises(IndexError):

        explain_prediction(
            sample_flows,
            row_index=len(sample_flows)
        )
