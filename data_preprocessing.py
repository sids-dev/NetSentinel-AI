
import pandas as pd
from pathlib import Path

from sklearn.compose import ColumnTransformer
from sklearn.preprocessing import OneHotEncoder
from sklearn.impute import SimpleImputer
from sklearn.pipeline import Pipeline


def load_datasets():

    dataset_dir = Path(__file__).resolve().parent / "datasets"

    print("Loading datasets...", flush=True)

    train = pd.read_csv(
        dataset_dir / "UNSW_NB15_training-set.csv"
    )

    test = pd.read_csv(
        dataset_dir / "UNSW_NB15_testing-set.csv"
    )

    return train, test


def preprocess_data():

    train, test = load_datasets()

    print("Datasets loaded successfully!")

    X_train = train.drop(
        columns=["id", "attack_cat", "label"]
    )

    y_train = train["label"]

    X_test = test.drop(
        columns=["id", "attack_cat", "label"]
    )

    y_test = test["label"]

    categorical_features = [
        "proto", "service", "state"
    ]

    numerical_features = [
        col for col in X_train.columns
        if col not in categorical_features
    ]

    numerical_pipeline = Pipeline([
        ("imputer", SimpleImputer(strategy="median"))
    ])

    categorical_pipeline = Pipeline([
        ("imputer", SimpleImputer(strategy="most_frequent")),
        ("encoder", OneHotEncoder(handle_unknown="ignore"))
    ])

    preprocessor = ColumnTransformer([
        ("numerical", numerical_pipeline, numerical_features),
        ("categorical", categorical_pipeline, categorical_features)
    ])

    print("Preprocessing training data...", flush=True)

    X_train_processed = preprocessor.fit_transform(X_train)

    print("Preprocessing testing data...", flush=True)

    X_test_processed = preprocessor.transform(X_test)

    return (
        X_train_processed,
        X_test_processed,
        y_train,
        y_test,
        preprocessor
    )


if __name__ == "__main__":

    print("=" * 50)
    print("NETSENTINEL AI - DATA PREPROCESSING")
    print("=" * 50)

    X_train, X_test, y_train, y_test, preprocessor = (
        preprocess_data()
    )

    print("Processed training data:", X_train.shape)
    print("Processed testing data:", X_test.shape)

    print("Training labels:", y_train.shape)
    print("Testing labels:", y_test.shape)

    print("\nData preprocessing completed successfully!")
