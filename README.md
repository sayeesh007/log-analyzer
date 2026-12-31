# SSH Auth Log Analyzer

A zero-dependency Python CLI tool that parses Linux SSH `auth.log` files, detects brute-force attacks, correlates post-failure successful logins, and exports JSON/CSV alerts.

## Features

- Line-by-line streaming for efficient handling of large logs
- Compiled regular expressions with named capture groups
- Severity tiering: `MEDIUM`, `HIGH`, and `CRITICAL`
- `argparse` command-line interface
- JSON and CSV report exports
- Correlation of successful logins with previously failed attempts from the same IP

## Quickstart

Run these commands from the `log-analyzer` directory:

```bash
python analyzer.py --help
python analyzer.py -t 2
python analyzer.py --json report.json --csv report.csv
```

The threshold command prints alerts for IP addresses with at least 2 failed login attempts. The export command analyzes `sample_auth.log` with the default threshold of 3 and writes `report.json` and `report.csv`.

## Sample terminal output

```text
Parsed 8 failed and 2 accepted SSH login events.

--- Attempts by IP ---
  203.0.113.45: 5 failed attempt(s)
  198.51.100.22: 2 failed attempt(s)
  192.168.1.50: 1 failed attempt(s)

--- Threat Alerts ---
  [CRITICAL] 203.0.113.45 — 5 failures | Targeted users: guest, root | 1 successful login(s) detected
```

## Future Improvements

- Add GeoIP lookup and reputation data through the AbuseIPDB API
- Add Apache/Nginx access log support
- Implement sliding time-window detection
- Add log timestamp normalization and timezone support
- Provide optional allowlists for trusted IP addresses
