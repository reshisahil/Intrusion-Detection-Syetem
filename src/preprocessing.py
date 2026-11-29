
import argparse
from pathlib import Path

import pandas as pd
import numpy as np

# Project directory
PROJECT_DIR = Path(__file__).resolve().parents[1]

INPUT_PATH = (
    PROJECT_DIR / "data" / "raw" /
    "Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv"
)

DEFAULT_OUTPUT_PATH = (
    PROJECT_DIR / "data" / "processed" /
    "cleaned_data.csv"
)


def clean_dataset(input_path, output_path):
    input_path = Path(input_path)
    output_path = Path(output_path)

    if not input_path.exists():
        raise FileNotFoundError(f"Dataset not found: {input_path}")

    print("=" * 50)
    print(" MEMBER 1 - DATA CLEANING")
    print("=" * 50)

    df = pd.read_csv(input_path, encoding="utf-8-sig", low_memory=False)
    df.columns = df.columns.str.strip()

    original_rows = len(df)
    print("\nOriginal records:", original_rows)

    duplicates = int(df.duplicated().sum())
    df = df.drop_duplicates()
    print("Duplicates removed:", duplicates)

    numeric_columns = df.select_dtypes(include="number").columns
    infinite_count = int(np.isinf(df[numeric_columns]).sum().sum())
    df[numeric_columns] = df[numeric_columns].replace(
        [np.inf, -np.inf], np.nan
    )
    print("Infinite values replaced:", infinite_count)

    missing_before = int(df.isnull().sum().sum())
    print("Missing values before cleaning:", missing_before)

    rows_before_dropna = len(df)
    df = df.dropna()
    rows_removed_by_missing = rows_before_dropna - len(df)
    print("Rows removed due to missing values:", rows_removed_by_missing)

    output_path.parent.mkdir(parents=True, exist_ok=True)
    df.to_csv(output_path, index=False)

    print("\nFINAL CLEANING REPORT")
    print("-" * 40)
    print("Original records:", original_rows)
    print("Final records:", len(df))
    print("Final columns:", len(df.columns))
    print("Remaining missing values:", int(df.isnull().sum().sum()))
    print("Remaining duplicates:", int(df.duplicated().sum()))

    if "Label" in df.columns:
        print("\nFinal traffic distribution:")
        print(df["Label"].value_counts())

    print("\nCleaned dataset saved successfully!")
    print("Location:", output_path)
    return df


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="Clean the IDS network traffic dataset"
    )
    parser.add_argument(
        "--input",
        default=str(INPUT_PATH),
        help="Path to the raw CSV dataset",
    )
    parser.add_argument(
        "--output",
        default=str(DEFAULT_OUTPUT_PATH),
        help="Path for the cleaned CSV dataset",
    )
    args = parser.parse_args()
    clean_dataset(args.input, args.output)
