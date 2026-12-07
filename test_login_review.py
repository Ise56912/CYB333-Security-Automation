"""Check detection boundaries, CSV validation, and real command-line runs."""

import csv
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from login_review import build_report, find_alerts, load_records


START = datetime(2026, 12, 6, 9, 0, tzinfo=timezone.utc)
HEADERS = ["timestamp", "username", "status", "source_ip"]
SAMPLE_CSV = """timestamp,username,status,source_ip
2026-12-06 09:00:00,student1,success,192.0.2.10
2026-12-06 09:01:00,student2,failure,192.0.2.20
2026-12-06 09:10:00,testuser,failure,198.51.100.25
2026-12-06 09:12:00,testuser,failure,198.51.100.25
2026-12-06 09:14:00,testuser,failure,198.51.100.25
2026-12-06 09:16:00,testuser,failure,198.51.100.25
2026-12-06 09:18:00,testuser,failure,198.51.100.25
2026-12-06 09:20:00,student1,success,192.0.2.10
"""


def record(seconds, username="testuser", source_ip="198.51.100.25",
           status="failure"):
    """Make a sign-in at a specified offset from the shared start time."""
    return {"timestamp": START + timedelta(seconds=seconds),
            "username": username, "source_ip": source_ip, "status": status}


class DetectionTests(unittest.TestCase):
    def test_four_failures_do_not_alert(self):
        self.assertEqual(find_alerts([record(i * 120) for i in range(4)]), [])

    def test_five_failures_alert_with_correct_details(self):
        alerts = find_alerts([record(i * 120) for i in range(5)])
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["username"], "testuser")
        self.assertEqual(alerts[0]["source_ip"], "198.51.100.25")
        self.assertEqual(alerts[0]["failure_count"], 5)
        self.assertEqual(alerts[0]["first_failure"], START)
        self.assertEqual(alerts[0]["last_failure"],
                         START + timedelta(minutes=8))

    def test_exact_ten_minute_boundary_is_included(self):
        alerts = find_alerts([record(i) for i in [0, 120, 240, 360, 600]])
        self.assertEqual(alerts[0]["failure_count"], 5)

    def test_ten_minutes_and_one_second_is_outside_window(self):
        self.assertEqual(find_alerts(
            [record(i) for i in [0, 120, 240, 360, 601]]), [])

    def test_window_moves_after_an_old_failure(self):
        alerts = find_alerts([record(i) for i in [0, 601, 602, 603, 604, 605]])
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["failure_count"], 5)
        self.assertEqual(alerts[0]["first_failure"],
                         START + timedelta(seconds=601))

    def test_usernames_are_separate(self):
        rows = [record(i, username="alice") for i in range(3)]
        rows += [record(i, username="bob") for i in range(2)]
        self.assertEqual(find_alerts(rows), [])

    def test_source_ips_are_separate(self):
        rows = [record(i, source_ip="192.0.2.1") for i in range(3)]
        rows += [record(i, source_ip="192.0.2.2") for i in range(2)]
        self.assertEqual(find_alerts(rows), [])

    def test_success_does_not_reset_failures(self):
        rows = [record(i * 60) for i in range(5)]
        rows.append(record(150, status="success"))
        self.assertEqual(find_alerts(rows)[0]["failure_count"], 5)

    def test_unsorted_records_give_same_result(self):
        rows = [record(i * 120) for i in range(5)]
        self.assertEqual(find_alerts(rows), find_alerts(list(reversed(rows))))

    def test_six_failures_are_one_alert_with_count_six(self):
        alerts = find_alerts([record(i * 60) for i in range(6)])
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["failure_count"], 6)

    def test_largest_episode_is_kept_for_a_pair(self):
        rows = [record(i * 60) for i in range(5)]
        rows += [record(3600 + i * 60) for i in range(6)]
        alerts = find_alerts(rows)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["failure_count"], 6)
        self.assertEqual(alerts[0]["first_failure"],
                         START + timedelta(hours=1))

    def test_equal_count_keeps_earliest_episode(self):
        rows = [record(i * 60) for i in range(5)]
        rows += [record(3600 + i * 60) for i in range(5)]
        self.assertEqual(find_alerts(rows)[0]["first_failure"], START)

    def test_two_qualifying_pairs_each_have_an_alert(self):
        rows = [record(i, username="alice") for i in range(5)]
        rows += [record(i, username="bob") for i in range(5)]
        self.assertEqual([alert["username"] for alert in find_alerts(rows)],
                         ["alice", "bob"])

    def test_empty_records_do_not_alert(self):
        self.assertEqual(find_alerts([]), [])

    def test_parameters_must_be_positive_integers(self):
        for parameter in ["threshold", "window_minutes"]:
            for value in [0, -1, True, 1.5, "5"]:
                with self.subTest(parameter=parameter, value=value):
                    with self.assertRaises(ValueError):
                        find_alerts([], **{parameter: value})


class FileTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.path = Path(self.directory.name) / "records.csv"

    def write_rows(self, rows, headers=HEADERS):
        with self.path.open("w", newline="", encoding="utf-8") as csv_file:
            writer = csv.writer(csv_file)
            writer.writerow(headers)
            writer.writerows(rows)

    def test_eight_row_sample(self):
        self.path.write_text(SAMPLE_CSV, encoding="utf-8")
        rows, issues = load_records(self.path)
        self.assertEqual(len(rows), 8)
        self.assertEqual(issues, [])
        alerts = find_alerts(rows)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["username"], "testuser")
        report = build_report(rows, issues, alerts)
        for text in ["Valid records: 8", "Successful sign-ins: 2",
                     "Failed sign-ins: 6", "Skipped records: 0",
                     "Failures in window: 5", "09:10:00", "09:18:00"]:
            self.assertIn(text, report)

    def test_invalid_rows_are_skipped_with_line_numbers(self):
        valid = ["2026-12-06 09:00:00", "alice", "failure", "192.0.2.1"]
        invalid_rows = [
            ["", "alice", "failure", "192.0.2.1"],
            ["bad-time", "alice", "failure", "192.0.2.1"],
            ["2026-12-06 09:00:00", "alice", "failure", "bad-ip"],
            ["2026-12-06 09:00:00", "alice", "unknown", "192.0.2.1"],
            ["2026-12-06 09:00:00", "", "failure", "192.0.2.1"],
            ["2026-12-06 09:00:00", "alice", "failure"],
            valid + ["unexpected-value"],
            ["2026-12-06 9:00:00", "alice", "failure", "192.0.2.1"],
        ]
        self.write_rows([valid] + invalid_rows)
        rows, issues = load_records(self.path)
        self.assertEqual(len(rows), 1)
        self.assertEqual(len(issues), len(invalid_rows))
        for line_number, issue in enumerate(issues, start=3):
            self.assertTrue(issue.startswith(f"Line {line_number}: "))

    def test_bom_spaces_status_and_ipv6_are_normalized(self):
        self.path.write_text(
            "\ufefftimestamp,username,status,source_ip\n"
            "2026-12-06 09:00:00, alice , FAILURE ,2001:0db8:0:0::1\n",
            encoding="utf-8")
        rows, issues = load_records(self.path)
        self.assertEqual(issues, [])
        self.assertEqual(rows[0]["username"], "alice")
        self.assertEqual(rows[0]["status"], "failure")
        self.assertEqual(rows[0]["source_ip"], "2001:db8::1")
        self.assertEqual(rows[0]["timestamp"].tzinfo, timezone.utc)

    def test_missing_headers_are_a_file_error(self):
        self.write_rows([], headers=["username", "status"])
        with self.assertRaisesRegex(ValueError, "column headings"):
            load_records(self.path)

    def test_duplicate_headers_are_a_file_error(self):
        self.write_rows([], headers=HEADERS + ["username"])
        with self.assertRaisesRegex(ValueError, "duplicate"):
            load_records(self.path)

    def test_empty_file_is_a_file_error(self):
        self.path.write_text("", encoding="utf-8")
        with self.assertRaises(ValueError):
            load_records(self.path)

    def test_valid_header_without_records_is_a_clear_empty_result(self):
        self.write_rows([])
        rows, issues = load_records(self.path)
        report = build_report(rows, issues, find_alerts(rows))
        self.assertEqual((rows, issues), ([], []))
        self.assertIn("Valid records: 0", report)
        self.assertIn("No username/IP pair met the rule.", report)

    def run_cli(self, *arguments):
        script = Path(__file__).with_name("login_review.py")
        command = [sys.executable, str(script), *map(str, arguments)]
        return subprocess.run(command, capture_output=True, text=True,
                              check=False, cwd=self.directory.name)

    def test_cli_bad_header_has_a_clear_error(self):
        self.path.write_text("username,status\nalice,failure\n",
                             encoding="utf-8")
        result = self.run_cli("--input", self.path)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("column headings", result.stderr)
        self.assertNotIn("Traceback", result.stderr)

    def test_cli_broken_quoting_is_a_file_error(self):
        self.path.write_text(
            ",".join(HEADERS) + '\n"unterminated quote\n', encoding="utf-8")
        result = self.run_cli("--input", self.path)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Error:", result.stderr)
        self.assertNotIn("Traceback", result.stderr)

    def test_cli_runs_and_saves_the_report(self):
        self.path.write_text(SAMPLE_CSV, encoding="utf-8")
        output = Path(self.directory.name) / "report.txt"
        result = self.run_cli("--input", self.path, "--output", output)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Username: testuser", result.stdout)
        self.assertIn("Report saved to:", result.stdout)
        self.assertIn("Source IP: 198.51.100.25",
                      output.read_text(encoding="utf-8"))

    def test_cli_missing_file_has_clear_error_and_no_traceback(self):
        result = self.run_cli("--input", self.path)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Error:", result.stderr)
        self.assertNotIn("Traceback", result.stderr)

    def test_cli_does_not_overwrite_the_input(self):
        self.path.write_text(SAMPLE_CSV, encoding="utf-8")
        result = self.run_cli("--input", self.path, "--output", self.path)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("must not replace", result.stderr)
        self.assertEqual(self.path.read_text(encoding="utf-8"), SAMPLE_CSV)


if __name__ == "__main__":
    unittest.main(verbosity=2)