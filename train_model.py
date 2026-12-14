
import time
import joblib
from pathlib import Path

from sklearn.ensemble import RandomForestClassifier

from data_preprocessing import preprocess_data
from model_evaluation import evaluate_model


print("=" * 50)
print("NETSENTINEL AI - MODEL TRAINING")
print("=" * 50)

X_train, X_test, y_train, y_test, preprocessor = (
    preprocess_data()
)

print("\nInitializing Random Forest model...")

model = RandomForestClassifier(
    n_estimators=100,
    max_depth=20,
    random_state=42,
    n_jobs=-1,
    class_weight="balanced",
    verbose=1
)

print("\nTraining model...", flush=True)

start_time = time.time()

model.fit(X_train, y_train)

training_time = time.time() - start_time

print("\nModel training completed!")
print(f"Training time: {training_time:.2f} seconds")

print("\nEvaluating model on testing dataset...")

y_pred = model.predict(X_test)

results = evaluate_model(y_test, y_pred)

print("\n" + "=" * 50)
print("MODEL PERFORMANCE RESULTS")
print("=" * 50)

print(f"Accuracy:  {results['accuracy'] * 100:.2f}%")
print(f"Precision: {results['precision'] * 100:.2f}%")
print(f"Recall:    {results['recall'] * 100:.2f}%")
print(f"F1-Score:  {results['f1_score'] * 100:.2f}%")

print("\nConfusion Matrix:")
print(results["confusion_matrix"])

print("\nClassification Report:")
print(results["classification_report"])

model_dir = Path(__file__).resolve().parent / "models"

model_dir.mkdir(exist_ok=True)

joblib.dump(
    model,
    model_dir / "random_forest_model.pkl"
)

joblib.dump(
    preprocessor,
    model_dir / "preprocessor.pkl"
)

print("\nModel and preprocessor saved successfully!")

print("\nNETSENTINEL AI TRAINING COMPLETED!")
