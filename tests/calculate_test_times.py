#!/usr/bin/env python3

# Copyright 2026 Versity Software
# SPDX-License-Identifier: Apache-2.0

import argparse
import csv
from decimal import Decimal, InvalidOperation
import sys
from typing import TextIO


def read_file_test_events(source: TextIO):
    for line_number, row in enumerate(csv.reader(source, delimiter="\t"), 1):
        if len(row) < 2 or row[1] != "test":
            continue
        if len(row) != 4 or not row[2]:
            raise ValueError(f"Invalid test timing record at line {line_number}")
        if row[3] not in ("start", "end"):
            continue
        try:
            timestamp = Decimal(row[0])
        except InvalidOperation as error:
            raise ValueError(f"Invalid timestamp at line {line_number}") from error
        if not timestamp.is_finite() or timestamp < 0:
            raise ValueError(f"Invalid timestamp at line {line_number}")
        yield row[2], row[3], timestamp


def read_test_events(log_file):
    """Yield validated (test ID, start/end, Decimal timestamp) records."""
    with open(log_file, encoding="utf-8", newline="") as source:
        yield from read_file_test_events(source)


def calculate_total_test_time(log_file):
    """Return Decimal seconds from the earliest test start to the latest test end.

    Ignore other timing levels and legacy summaries. This checks the overall
    boundaries, not whether every individual test has a matching start and end.
    """
    first_start = last_end = None
    for _, event, timestamp in read_test_events(log_file):
        if event == "start":
            first_start = timestamp if first_start is None else min(first_start, timestamp)
        else:
            last_end = timestamp if last_end is None else max(last_end, timestamp)
    if first_start is None or last_end is None:
        raise ValueError("Missing test start or end record")
    if last_end < first_start:
        raise ValueError("Last test end precedes first test start")
    return last_end - first_start


def calculate_test_durations(log_file):
    """Return a mapping of test IDs to Decimal durations in seconds."""
    tests = {}
    for test_id, event, timestamp in read_test_events(log_file):
        boundaries = tests.setdefault(test_id, {})
        if event in boundaries:
            raise ValueError(f"Duplicate {event} record for test: {test_id}")
        boundaries[event] = timestamp
    if not tests:
        raise ValueError("No test timing events found")
    durations = {}
    for test_id, boundaries in tests.items():
        if "start" not in boundaries or "end" not in boundaries:
            raise ValueError(f"Missing start or end record for test: {test_id}")
        duration = boundaries["end"] - boundaries["start"]
        if duration < 0:
            raise ValueError(f"End precedes start for test: {test_id}")
        durations[test_id] = duration
    return durations


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Report overall elapsed time and individual test durations as TSV."
    )
    parser.add_argument("log_file", help="TIME_LOG file containing test-level start/end records")
    args = parser.parse_args(argv)
    try:
        durations = calculate_test_durations(args.log_file)
        total = calculate_total_test_time(args.log_file)
    except (OSError, ValueError, csv.Error) as error:
        print(f"Unable to calculate test times: {error}", file=sys.stderr)
        return 1
    writer = csv.writer(sys.stdout, delimiter="\t", lineterminator="\n")
    writer.writerow(("scope", "test_id", "duration_seconds"))
    writer.writerow(("run", "", format(total, "f")))
    for test_id, duration in durations.items():
        writer.writerow(("test", test_id, format(duration, "f")))
    return 0


if __name__ == "__main__":
    sys.exit(main())
