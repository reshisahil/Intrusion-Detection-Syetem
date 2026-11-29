
import argparse
from pathlib import Path

import joblib
import pandas as pd


ML_DIR = Path(__file__).resolve().parent
MODEL_PATH = ML_DIR / "model.pkl"


def predict_attacks(input_file, output_file=None, model_path=MODEL_PATH,
                    required_feature_columns=None):

    model_path = Path(model_path)

    if not model_path.exists():
        raise FileNotFoundError(
            f"Trained model not found: {model_path}. "
            "Run ml/train_model.py first; run_pipeline.py does not retrain."
        )

    print("[+] Loading trained IDS model...")

    bundle = joblib.load(model_path)

    model = bundle["model"]
    feature_columns = bundle["feature_columns"]

    if required_feature_columns is not None:
        required_feature_columns = list(required_feature_columns)
        if feature_columns != required_feature_columns:
            raise ValueError(
                "Model feature columns do not match "
                "data/processed/feature_columns.txt.\n"
                f"Model columns: {feature_columns}\n"
                f"Required columns: {required_feature_columns}"
            )

    print("[+] Loading new network data...")

    data = pd.read_csv(input_file)

    # Check that all expected features are available
    missing_columns = [
        col for col in feature_columns
        if col not in data.columns
    ]

    if missing_columns:
        raise ValueError(
            f"Missing required features: {missing_columns}"
        )

    # Keep the same feature order used during training
    data = data[feature_columns]

    predictions = model.predict(data)

    results = data.copy()
    results["prediction"] = predictions

    # Add prediction probabilities when supported
    if hasattr(model, "predict_proba"):
        probabilities = model.predict_proba(data)

        results["confidence"] = probabilities.max(axis=1)

    if output_file is None:
        output_file = Path(input_file).with_name("prediction_results.csv")
    else:
        output_file = Path(output_file)
    output_file.parent.mkdir(parents=True, exist_ok=True)

    results.to_csv(output_file, index=False)

    print("\n========== PREDICTION RESULTS ==========")

    for index, prediction in enumerate(predictions):
        print(f"Record {index + 1}: {prediction}")

    print(f"\n[+] Results saved to: {output_file}")
    return results


if __name__ == "__main__":

    parser = argparse.ArgumentParser(
        description="Predict suspicious network activity"
    )

    parser.add_argument(
        "--input",
        required=True,
        help="CSV file containing network features"
    )

    args = parser.parse_args()

    predict_attacks(args.input)
