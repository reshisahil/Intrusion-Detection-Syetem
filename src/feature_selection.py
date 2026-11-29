
import argparse
from pathlib import Path

import pandas as pd
import numpy as np

PROJECT_DIR = Path(__file__).resolve().parents[1]

INPUT_PATH = PROJECT_DIR / "data" / "processed" / "cleaned_data.csv"
OUTPUT_PATH = PROJECT_DIR / "data" / "processed" / "processed_data.csv"
FEATURE_FILE = PROJECT_DIR / "data" / "processed" / "feature_columns.txt"
METADATA_FILE = PROJECT_DIR / "data" / "processed" / "processed_metadata.csv"


def select_features(
    input_path=INPUT_PATH,
    output_path=OUTPUT_PATH,
    feature_file=FEATURE_FILE,
    metadata_file=METADATA_FILE,
):
    input_path = Path(input_path)
    output_path = Path(output_path)
    feature_file = Path(feature_file)
    metadata_file = Path(metadata_file)

    print("=" * 50)
    print("MEMBER 1 - FEATURE SELECTION")
    print("=" * 50)

    df = pd.read_csv(input_path, low_memory=False)
    df.columns = df.columns.str.strip()

    if "Label" not in df.columns:
        raise ValueError("Cleaned dataset does not contain the required 'Label' column.")

    df["Label"] = df["Label"].astype(str).str.strip()

    metadata_columns = [c for c in ("Timestamp", "Source IP") if c in df.columns]
    metadata = df[metadata_columns].copy() if metadata_columns else pd.DataFrame(index=df.index)

    unwanted_columns = [
        "Flow ID",
        "Source IP",
        "Destination IP",
        "Timestamp",
    ]
    removed = [c for c in unwanted_columns if c in df.columns]
    df.drop(columns=removed, inplace=True)
    print("\nIdentification columns removed:", removed)

    labels = df["Label"]
    features = df.drop(columns=["Label"])
    features = features.apply(pd.to_numeric, errors="coerce")

    invalid_columns = features.columns[features.isnull().any()].tolist()
    features.drop(columns=invalid_columns, inplace=True)
    print("Non-numeric columns removed:", invalid_columns)

    features.replace([np.inf, -np.inf], np.nan, inplace=True)
    valid_rows = features.notna().all(axis=1)
    features = features.loc[valid_rows]
    labels = labels.loc[valid_rows]
    metadata = metadata.loc[valid_rows]

    constant_columns = [
        col for col in features.columns
        if features[col].nunique() <= 1
    ]
    features.drop(columns=constant_columns, inplace=True)
    print("Constant features removed:", constant_columns)

    final_df = features.copy()
    final_df["Label"] = labels

    output_path.parent.mkdir(parents=True, exist_ok=True)
    final_df.to_csv(output_path, index=False)

    feature_list = list(features.columns)
    feature_file.write_text("\n".join(feature_list), encoding="utf-8")
    metadata.to_csv(metadata_file, index=False)

    print("\nFINAL DATASET REPORT")
    print("-" * 40)
    print("Total records:", len(final_df))
    print("Total ML features:", len(feature_list))
    print("Total columns including label:", len(final_df.columns))
    print("\nTraffic distribution:")
    print(final_df["Label"].value_counts())
    print("\nRemaining missing values:", int(final_df.isnull().sum().sum()))
    print("\nRemaining infinite values:",
          int(np.isinf(final_df.select_dtypes(include="number")).sum().sum()))
    print("\nProcessed dataset saved at:", output_path)
    print("Feature list saved at:", feature_file)
    print("Row metadata saved at:", metadata_file)
    print("\nFEATURE SELECTION COMPLETED!")
    return final_df


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="Convert cleaned IDS data into model features"
    )
    parser.add_argument("--input", default=str(INPUT_PATH))
    parser.add_argument("--output", default=str(OUTPUT_PATH))
    parser.add_argument("--feature-file", default=str(FEATURE_FILE))
    parser.add_argument("--metadata-output", default=str(METADATA_FILE))
    args = parser.parse_args()
    select_features(
        args.input,
        args.output,
        args.feature_file,
        args.metadata_output,
    )
