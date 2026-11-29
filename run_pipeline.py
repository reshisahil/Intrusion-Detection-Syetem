import argparse
import sys
from pathlib import Path

import pandas as pd

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "backend"))

from src.preprocessing import clean_dataset
from src.feature_selection import select_features
from ml.predict import predict_attacks
import database
from detection_service import analyze_record
from alert_service import get_alert_by_id
from risk_scoring import calculate_risk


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
RULE_INPUT_COLUMNS = {
    "Total Length of Fwd Packets",
}
SEVERITY_RANK = {"Low": 0, "Medium": 1, "High": 2, "Critical": 3}


def is_attack_prediction(prediction):
    return str(prediction).strip().upper() not in {
        "BENIGN",
        "NORMAL",
        "0",
    }


def confidence_as_score(confidence):
    if confidence is None or pd.isna(confidence):
        raise ValueError(
            "An alerting record is missing the model's prediction confidence."
        )

    confidence = float(confidence)
    if not 0 <= confidence <= 1:
        raise ValueError(
            f"Expected model confidence between 0 and 1, got {confidence}."
        )
    return int(round(confidence * 100))


def generate_alerts(prediction_file, metadata_file, alert_file):
    prediction_file = Path(prediction_file)
    metadata_file = Path(metadata_file)
    alert_file = Path(alert_file)

    predictions = pd.read_csv(prediction_file)
    if "prediction" not in predictions.columns:
        raise ValueError(
            f"Prediction output is missing the 'prediction' column: {prediction_file}"
        )

    # Keep Member 3's SQLite side effect stable regardless of the launch directory.
    database_path = Path(database.DATABASE_NAME)
    if not database_path.is_absolute():
        database_path = ROOT / "backend" / database_path
    database.DATABASE_NAME = str(database_path)
    database.create_table()

    if metadata_file.exists():
        metadata = pd.read_csv(metadata_file)
        if len(metadata) != len(predictions):
            raise ValueError(
                "Processed metadata row count does not match prediction row count "
                f"({len(metadata)} != {len(predictions)})."
            )
        missing_metadata = {"Timestamp", "Source IP"} - set(metadata.columns)
        if missing_metadata:
            print(
                "[!] Processed metadata is missing "
                f"{', '.join(sorted(missing_metadata))}; corresponding alert "
                "CSV values will be empty (except timestamp, which uses the "
                "timestamp created by Member 3's alert engine)."
            )
    else:
        metadata = pd.DataFrame(index=predictions.index)
        print(
            "[!] Warning: no processed metadata file found. "
            "source_ip will be empty; alert timestamps will come from "
            "Member 3's alert engine."
        )

    available_columns = set(predictions.columns) | set(metadata.columns)
    missing_rule_columns = sorted(RULE_INPUT_COLUMNS - available_columns)
    if missing_rule_columns:
        print(
            "[!] Member 3's rules expect per-record fields that are not in "
            f"the ML prediction data or metadata: {', '.join(missing_rule_columns)}. "
            "No substitutes will be inferred; rules requiring these fields "
            "will not trigger."
        )

    rows = []
    for index, result in predictions.iterrows():
        record = result.to_dict()
        if not metadata.empty:
            record.update(metadata.iloc[index].to_dict())

        prediction = record["prediction"]
        ml_detected = is_attack_prediction(prediction)

        # Always run Member 3's rules, including for records classified as
        # benign by ML, so a rule can independently generate an alert.
        detection_result = analyze_record(record, record_index=int(index))
        rule_alerts = detection_result["alerts"]

        if not ml_detected and not rule_alerts:
            continue

        risk_score = confidence_as_score(record.get("confidence"))
        severity = calculate_risk(rule_score=risk_score)["severity"]

        saved_alerts = []
        for alert in rule_alerts:
            saved_alert = get_alert_by_id(alert["alert_id"])
            if saved_alert is None:
                raise RuntimeError(
                    "Member 3's alert service did not return the saved alert "
                    f"with ID {alert['alert_id']}."
                )
            saved_alerts.append(saved_alert)

        if saved_alerts:
            rule_severity = max(
                (alert["severity"] for alert in rule_alerts),
                key=lambda value: SEVERITY_RANK.get(value, -1),
            )
            if SEVERITY_RANK.get(rule_severity, -1) > SEVERITY_RANK.get(severity, -1):
                severity = rule_severity

        timestamp = record.get("Timestamp")
        if timestamp is None or pd.isna(timestamp) or timestamp == "":
            timestamp = saved_alerts[0]["timestamp"] if saved_alerts else ""

        confidence = float(record["confidence"])
        sources = []
        if ml_detected:
            sources.append("ML")
        if rule_alerts:
            sources.append("rules")

        rule_types = list(dict.fromkeys(alert["attack_type"] for alert in rule_alerts))
        attack_types = ([str(prediction)] if ml_detected else []) + rule_types
        reasons = []
        if ml_detected:
            reasons.append(
                f"ML classified this record as {prediction} "
                f"(confidence {confidence:.3f})"
            )
        if rule_alerts:
            reasons.append(
                "rules detected "
                + "; ".join(
                    f"{alert['attack_type']}: {alert['reason']}"
                    for alert in rule_alerts
                )
            )

        evidence_parts = [f"Alert source: {' and '.join(sources)}"]
        evidence_parts.append(f"ML confidence={confidence:.3f}")
        evidence_parts.extend(
            f"Rule alert ID={alert['alert_id']}" for alert in rule_alerts
        )

        rows.append({
            "timestamp": "" if pd.isna(timestamp) else str(timestamp),
            "source_ip": str(record.get("Source IP", "")),
            "attack_type": "; ".join(attack_types),
            "severity": severity,
            "risk_score": risk_score,
            "reason": "Detected by " + " and ".join(sources) + ": "
            + ". ".join(reasons) + ".",
            "evidence": "; ".join(evidence_parts),
        })

    alerts = pd.DataFrame(rows, columns=ALERT_COLUMNS)
    alert_file.parent.mkdir(parents=True, exist_ok=True)
    alerts.to_csv(alert_file, index=False)
    print(f"[+] Alerts saved to: {alert_file}")
    return alerts


def run_pipeline(raw_input, cleaned_output, processed_output,
                 feature_file, metadata_file, prediction_file,
                 alert_file, model_file, use_processed_input=False):
    raw_input = Path(raw_input) if raw_input is not None else None
    cleaned_output = Path(cleaned_output)
    processed_output = Path(processed_output)
    feature_file = Path(feature_file)
    metadata_file = Path(metadata_file)
    prediction_file = Path(prediction_file)
    alert_file = Path(alert_file)
    model_file = Path(model_file)

    if use_processed_input:
        if not processed_output.is_file():
            raise FileNotFoundError(
                f"Processed dataset not found: {processed_output}"
            )
        print("[1/4] Using already-processed data...")
    else:
        if raw_input is None or not raw_input.is_file():
            raise FileNotFoundError(f"Raw dataset not found: {raw_input}")

    if not model_file.exists():
        raise FileNotFoundError(
            f"Saved model not found: {model_file}. "
            "This pipeline loads ml/model.pkl and never retrains."
        )

    if not use_processed_input:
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
    if "Label" in feature_columns:
        raise ValueError(
            f"The model feature list must not include the target column: "
            f"{feature_file}"
        )

    print("[3/4] Loading saved model and generating predictions...")
    processed_columns = pd.read_csv(processed_output, nrows=0).columns
    labels = None
    if "Label" in processed_columns:
        labels = pd.read_csv(processed_output, usecols=["Label"])["Label"]

    predictions = predict_attacks(
        processed_output,
        output_file=prediction_file,
        model_path=model_file,
        required_feature_columns=feature_columns,
    )
    if labels is not None:
        if len(labels) != len(predictions):
            raise ValueError(
                "Processed labels do not match prediction row count "
                f"({len(labels)} != {len(predictions)})."
            )
        predictions["Label"] = labels.to_numpy()
        predictions.to_csv(prediction_file, index=False)

    print("[4/4] Calling Member 3's detection and alert services...")
    generate_alerts(prediction_file, metadata_file, alert_file)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="Run the IDS preprocessing, ML prediction, and alert pipeline"
    )
    parser.add_argument(
        "--raw",
        help="Raw CSV to preprocess (defaults to the project's raw dataset)",
    )
    parser.add_argument(
        "--processed",
        help="Use this already-processed CSV instead of preprocessing raw data",
    )
    parser.add_argument(
        "--cleaned",
        default=str(ROOT / "data" / "processed" / "cleaned_data.csv"),
    )
    parser.add_argument(
        "--processed-output",
        default=str(ROOT / "data" / "processed" / "processed_data.csv"),
        help="Output CSV for raw-data preprocessing (default: processed_data.csv)",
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

    raw_input = args.raw or RAW_DATA_DEFAULT
    processed_output = (
        args.processed
        or args.processed_output
    )
    use_processed_input = args.processed is not None
    if args.raw is None and not RAW_DATA_DEFAULT.is_file():
        use_processed_input = True

    run_pipeline(
        raw_input=raw_input,
        cleaned_output=args.cleaned,
        processed_output=processed_output,
        feature_file=args.feature_file,
        metadata_file=args.metadata,
        prediction_file=args.predictions,
        alert_file=args.alerts,
        model_file=args.model,
        use_processed_input=use_processed_input,
    )
