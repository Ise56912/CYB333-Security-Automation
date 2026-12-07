"""First development step: read and display fictional sign-in records."""

import csv
from pathlib import Path


def main():
    """Open the CSV beside this script and display its records."""
    csv_path = Path(__file__).with_name("login_records.csv")
    required_columns = {"timestamp", "username", "status", "source_ip"}

    try:
        with csv_path.open("r", encoding="utf-8-sig", newline="") as csv_file:
            reader = csv.DictReader(csv_file, strict=True)
            if not required_columns.issubset(reader.fieldnames or []):
                print("Error: the CSV must contain these four column headings:")
                print("timestamp,username,status,source_ip")
                return
            records = list(reader)
    except (OSError, UnicodeError, csv.Error) as error:
        print(f"Could not read the CSV: {error}")
        return

    print("Python Login Record Review")
    print(f"Records loaded: {len(records)}")
    print()

    # Each dictionary contains the values from one sign-in record.
    for record in records:
        print(
            f"{record['timestamp']} | {record['username']} | "
            f"{record['status']} | {record['source_ip']}"
        )


# Start the program when this file is run directly.
if __name__ == "__main__":
    main()