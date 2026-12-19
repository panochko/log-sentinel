# Log Sentinel

Attack detection in SSH (`auth.log`) and nginx (`access.log`) logs: YAML rules mapped to MITRE ATT&CK,
sliding-window thresholds, "failures → successful login" correlation, Isolation Forest and a Markdown report.

## Usage
    pip install -r requirements.txt
    python -m sentinel --type ssh /var/log/auth.log --year 2026 -o report.md
    python -m sentinel --type nginx access.log --json

Tests: `pip install -r requirements-dev.txt && pytest`

## Check on public logs
| Dataset | Events | Unique IPs | Alerts |
|---|---|---|---|
| [loghub OpenSSH_2k](https://github.com/logpai/loghub/tree/master/OpenSSH) | 528 | 24 | 11 (password brute force) |
| [elastic/examples nginx_logs](https://github.com/elastic/examples/tree/master/Common%20Data%20Formats/nginx_logs) | 51,462 | 2660 | 27 |

These datasets are not labeled, so precision and recall are not measured on them. The logs themselves are not included in the repository.

## Limitations
Batch processing of a file (not a stream), everything in memory. Thresholds were picked by hand and need tuning for your system.
Isolation Forest always returns the "most unusual" IPs; that is not proof of an attack.
