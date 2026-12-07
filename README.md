# Python Login Record Review

**Preceida Lafaele — CYB 333: Security Automation**

This Python project automates review of fictional sign-in records. It flags
**five or more failures for the same username and source IP within ten minutes**,
prints the findings, and saves a text report. Alerts require human review;
they do not prove an attack.

## Features and files

The program sorts records, checks each username/IP pair separately, validates
input, and reports invalid rows. Results include totals and qualifying patterns.

| File | Purpose |
| --- | --- |
| `login_review.py` | Reads records, checks the rule, and prints and saves results. |
| `login_records.csv` | Eight fictional sign-in records for the demonstration. |
| `login_review_report.txt` | Generated sample report; running the program regenerates it. |
| `test_login_review.py` | 27 automated tests using Python's built-in `unittest`. |
| `README.md` | Setup, operation, expected results, and limitations. |

## Setup

Use **Python 3.10 or later** and a terminal. VS Code is optional. The project
uses only Python's standard library: **no `pip` packages, API keys, or additional
dependencies are needed**.

Repository: <https://github.com/Ise56912/CYB333-Security-Automation>

The instructor must be able to open the repository. If it is private, grant
the instructor GitHub access or make it public before submission. Clone with
Git, or download and extract the repository's ZIP.

```bash
git clone https://github.com/Ise56912/CYB333-Security-Automation.git
cd CYB333-Security-Automation
```

The project files are in the repository's root folder. Run the following
commands from that folder.

## Run the program

```bash
python3 login_review.py
```

By default, the program reads `login_records.csv` beside the script, displays and
saves `login_review_report.txt` beside it, and prints the saved-report path.

On the author's Mac, this Anaconda command also works:

```bash
/opt/anaconda3/bin/python login_review.py
```

That interpreter path is specific to the author's Mac. Running from the project
folder resolved a quoted file-path problem in a VS Code command during
development.

Use `--input` and `--output` to choose files:

```bash
python3 login_review.py --input login_records.csv --output review_results.txt
```

Relative paths start from the current folder. Quote paths containing spaces.
The output folder must exist. Existing reports are replaced; the program
rejects output paths that would replace the input CSV.

For option descriptions:

```bash
python3 login_review.py --help
```

## Input format

A CSV stores rows and columns separated by commas. Use these exact headings,
in any order:

```csv
timestamp,username,status,source_ip
2026-12-06 09:10:00,testuser,failure,198.51.100.25
```

| Column | Required value |
| --- | --- |
| `timestamp` | Valid date and time: `YYYY-MM-DD HH:MM:SS`. |
| `username` | Nonempty account name; usernames are case-sensitive. |
| `status` | `success` or `failure`, normalized to lowercase. |
| `source_ip` | Valid IPv4 or IPv6 address, normalized by Python. |

Leading and trailing spaces are removed from required values. **Input times must
already be UTC.** The program labels timestamps as UTC; it does not convert
local times or accept timezone offsets in the input format.

## Detection rule

A sliding window removes each pair's failures older than ten minutes, adds the
current failure, and checks the count. Sorting first handles out-of-order rows.

- Exactly ten minutes is included; ten minutes and one second is outside.
- Different usernames or IP addresses are counted separately.
- Successful sign-ins do not count as failures and do not reset the window.
- Only the largest qualifying window per pair is reported. Equal counts keep
  the earliest window, so separate episodes for one pair are not all listed.

The command-line rule is fixed at five failures within ten minutes.

## Expected sample output

The eight-row practice file contains two successes, one isolated failure, and
five failures for `testuser` from `198.51.100.25`. Running it produces:

```text
Valid records: 8
Successful sign-ins: 2
Failed sign-ins: 6
Skipped records: 0
Alerted username/IP pairs: 1

Username: testuser
Source IP: 198.51.100.25
Failures in window: 5
First failure: 2026-12-06 09:10:00
Last failure: 2026-12-06 09:18:00
```

The isolated failure belongs to a different pair. All sample records are
fictional. The full report also includes the rule, review reminder, and any
skipped-record details.

## Validation and errors

Invalid rows are skipped with line numbers and reasons: missing values,
invalid dates or IPs, or unrecognized status. Valid rows continue through analysis.

File-level problems stop processing with `Error:` and exit status `1`: missing
files, invalid or duplicate headings, malformed CSV quoting, unreadable input,
or unwritable output. Success returns `0`, including runs with skipped rows;
check the report's skipped count.

## Automated tests

```bash
python3 -m unittest -v test_login_review.py
```

The author's Mac can also run:

```bash
/opt/anaconda3/bin/python -m unittest -v test_login_review.py
```

The author ran all **27 tests successfully on Python 3.14.6**, with the terminal
showing `Ran 27 tests` and `OK`. The tests cover detection boundaries, moving
windows, separate pairs, successes, sorting, largest-window selection, invalid
records and files, saved reports, and input-file protection. They use temporary
files and folders.

## Limitations and future work

This is an offline CSV review tool. It does not monitor live sign-ins or block
accounts. Typing errors can trigger the rule, and distributed activity across
multiple accounts or addresses can be missed. It loads and sorts records in
memory, so this course demonstration is not designed for large production logs.
Future work could report every separate episode, support more log formats, and
add configurable command-line thresholds.

## AI assistance

Codex helped with planning, explanations, drafting the program and automated
tests, and troubleshooting the VS Code command and file-path issue. The author
ran the program and test suite and captured screenshots of the results.