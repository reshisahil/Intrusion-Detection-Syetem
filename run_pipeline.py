import argparse
import sys
from pathlib import Path

import pandas as pd

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))

from src.preprocessing import clean_dataset
from src.feature_selection import select_features
from ml.predict import predict_attacks


RAW_DATA_DEFAULT = (
    ROOT / "data" / "raw" /
    "Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv"
)
ALERT_COLUMNS = [
    "timestamp",
    "source_ip",
    "attack_type",
    "severity",
    "risk_score",
    "reason",
    "evidence",
]


def is_benign(prediction):
    return str(prediction).strip().upper() in {"BENIGN", "NORMAL", "0"}


def classify_alert(prediction, confidence=None):
    label = str(prediction).strip()
    upper = label.upper()

    if "DDOS" in upper or "DOS" in upper:
        severity = "Critical"
    elif "SCAN" in upper or "PROBE" in upper:
        severity = "High"
    elif "BRUTE" in upper or "EXPLOIT" in upper:
        severity = "High"
    else:
        severity = "Medium"

    if confidence is not None and not pd.isna(confidence):
        risk_score = int(round(max(0.0, min(1.0, float(confidence))) * 100))
        risk_score = max(1, risk_score)
    elif severity == "Critical":
        risk_score = 95
    elif severity == "High":
        risk_score = 80
    else:
        risk_score = 65

    return severity, risk_score


def generate_alerts(prediction_file, metadata_file, alert_file):
    prediction_file = Path(prediction_file)
    metadata_file = Path(metadata_file)
    alert_file = Path(alert_file)

    predictions = pd.read_csv(prediction_file)
    if "prediction" not in predictions.columns:
        raise ValueError(
            f"Prediction output is missing the 'prediction' column: {prediction_file}"
        )

    if metadata_file.exists():
        metadata = pd.read_csv(metadata_file)
        if len(metadata) != len(predictions):
            raise ValueError(
                "Processed metadata row count does not match prediction row count "
                f"({len(metadata)} != {len(predictions)})."
            )
    else:
        metadata = pd.DataFrame(index=predictions.index)
        print(
            "[!] Warning: no processed metadata file found. "
            "timestamp and source_ip will be set to UNKNOWN."
        )

    rows = []
    for index, result in predictions.iterrows():
        prediction = result["prediction"]
        if is_benign(prediction):
            continue

        confidence = result.get("confidence")
        severity, risk_score = classify_alert(prediction, confidence)

        if "Timestamp" in metadata.columns:
            timestamp = metadata.iloc[index]["Timestamp"]
        else:
            timestamp = "UNKNOWN"

        if "Source IP" in metadata.columns:
            source_ip = metadata.iloc[index]["Source IP"]
        else:
            source_ip = "UNKNOWN"

        evidence = (
            f"ML confidence={float(confidence):.3f}"
            if confidence is not None and not pd.isna(confidence)
            else "ML model prediction"
        )

        rows.append({
            "timestamp": "" if pd.isna(timestamp) else str(timestamp),
            "source_ip": "" if pd.isna(source_ip) else str(source_ip),
            "attack_type": str(prediction),
            "severity": severity,
            "risk_score": risk_score,
            "reason": f"ML model classified this flow as {prediction}.",
            "evidence": evidence,
        })

    alerts = pd.DataFrame(rows, columns=ALERT_COLUMNS)
    alert_file.parent.mkdir(parents=True, exist_ok=True)
    alerts.to_csv(alert_file, index=False)
    print(f"[+] Alerts saved to: {alert_file}")
    return alerts


def run_pipeline(raw_input, cleaned_output, processed_output,
                 feature_file, metadata_file, prediction_file,
                 alert_file, model_file):
    raw_input = Path(raw_input)
    cleaned_output = Path(cleaned_output)
    processed_output = Path(processed_output)
    feature_file = Path(feature_file)
    metadata_file = Path(metadata_file)
    prediction_file = Path(prediction_file)
    alert_file = Path(alert_file)
    model_file = Path(model_file)

    if not raw_input.exists():
        raise FileNotFoundError(
            f"Raw dataset not found: {raw_input}"
        )
    if not model_file.exists():
        raise FileNotFoundError(
            f"Saved model not found: {model_file}. "
            "This pipeline loads ml/model.pkl and never retrains."
        )

    print("[1/4] Cleaning raw data...")
    clean_dataset(raw_input, cleaned_output)

    print("[2/4] Selecting model features...")
    select_features(
        cleaned_output,
        processed_output,
        feature_file,
        metadata_file,
    )

    feature_columns = [
        line.strip()
        for line in feature_file.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    if not feature_columns:
        raise ValueError(
            f"Feature column file is empty: {feature_file}"
        )

    print("[3/4] Loading saved model and generating predictions...")
    predict_attacks(
        processed_output,
        output_file=prediction_file,
        model_path=model_file,
        required_feature_columns=feature_columns,
    )

    print("[4/4] Generating rule-based alerts...")
    generate_alerts(prediction_file, metadata_file, alert_file)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="Run the IDS preprocessing, ML prediction, and alert pipeline"
    )
    parser.add_argument("--raw", default=str(RAW_DATA_DEFAULT))
    parser.add_argument(
        "--cleaned",
        default=str(ROOT / "data" / "processed" / "cleaned_data.csv"),
    )
    parser.add_argument(
        "--processed",
        default=str(ROOT / "data" / "processed" / "processed_data.csv"),
    )
    parser.add_argument(
        "--feature-file",
        default=str(ROOT / "data" / "processed" / "feature_columns.txt"),
    )
    parser.add_argument(
        "--metadata",
        default=str(ROOT / "data" / "processed" / "processed_metadata.csv"),
    )
    parser.add_argument(
        "--predictions",
        default=str(ROOT / "data" / "processed" / "prediction_results.csv"),
    )
    parser.add_argument(
        "--alerts",
        default=str(ROOT / "data" / "processed" / "alerts.csv"),
    )
    parser.add_argument(
        "--model",
        default=str(ROOT / "ml" / "model.pkl"),
    )
    args = parser.parse_args()

    run_pipeline(
        raw_input=args.raw,
        cleaned_output=args.cleaned,
        processed_output=args.processed,
        feature_file=args.feature_file,
        metadata_file=args.metadata,
        prediction_file=args.predictions,
        alert_file=args.alerts,
        model_file=args.model,
    )
