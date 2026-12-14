
import pandas as pd
from pathlib import Path

dataset_dir = Path(__file__).resolve().parent / "datasets"

train = pd.read_csv(
    dataset_dir / "UNSW_NB15_training-set.csv"
)

test = pd.read_csv(
    dataset_dir / "UNSW_NB15_testing-set.csv"
)

print("=" * 50)
print("NETSENTINEL AI - DATASET INSPECTION")
print("=" * 50)

print("\nTraining Dataset:", train.shape)
print("Testing Dataset:", test.shape)

print("\nAvailable Features:")
print(train.columns.tolist())

print("\nTraining Label Distribution:")
print(train["label"].value_counts())

print("\nTesting Label Distribution:")
print(test["label"].value_counts())

print("\nAttack Categories:")
print(train["attack_cat"].value_counts())

print("\nMissing Values:")
print(train.isnull().sum().sum())

print("\nDataset inspection completed!")
