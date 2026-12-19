"""Markdown incident report. Values from logs are escaped: they are attacker-controlled data."""

ADVICE = {
    "T1110": "Limit login attempts (fail2ban), disable password authentication.",
    "T1078": "Treat the account as compromised: change the password, review sessions.",
    "T1190": "Check parameter handling on this path and the server's responses.",
    "T1595": "Block the source, make sure sensitive paths are not exposed.",
}


def _cell(value):
    return str(value).replace("|", "\\|").replace("`", "'").replace("<", "&lt;")


def markdown(events, alerts, unusual):
    lines = ["# Log Sentinel Report", "",
             f"Events: {len(events)}. Unique IPs: {events['ip'].nunique()}. Alerts: {len(alerts)}.", ""]
    if alerts:
        lines += ["## Alerts", "", "| Severity | Rule | IP | Events | First seen | ATT&CK |", "|---|---|---|---|---|---|"]
        lines += [f"| {a.severity} | {_cell(a.title)} | {_cell(a.ip)} | {a.count} | {a.first_seen} | {a.mitre} |"
                  for a in alerts]
        lines += ["", "## What to do", ""]
        lines += [f"- {t}: {ADVICE[t]}" for t in sorted({a.mitre for a in alerts}) if t in ADVICE]
    if unusual:
        lines += ["", "## Unusual activity (Isolation Forest)", "", "| IP | Events | Score |", "|---|---|---|"]
        lines += [f"| {_cell(u['ip'])} | {u['events']} | {u['score']} |" for u in unusual]
    return "\n".join(lines) + "\n"
