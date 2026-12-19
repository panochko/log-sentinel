"""Rule engine: matching, sliding-window thresholds and correlation."""
from dataclasses import asdict, dataclass
from urllib.parse import unquote_plus

import pandas as pd
import yaml


@dataclass
class Alert:
    rule: str
    title: str
    severity: str
    mitre: str
    ip: str
    first_seen: str
    last_seen: str
    count: int

    def as_dict(self):
        return asdict(self)


def load_rules(path):
    with open(path, encoding="utf-8") as f:
        return yaml.safe_load(f)["rules"]


def _select(events, rule):
    mask = events["source"] == rule["source"]
    if "action" in rule:
        mask &= events["action"] == rule["action"]
    if "status" in rule:
        mask &= events["status"].isin(rule["status"])
    if "path_regex" in rule:
        decoded = events["path"].map(unquote_plus)
        mask &= decoded.str.contains(rule["path_regex"], case=False, regex=True)
    if "agent_regex" in rule:
        mask &= events["agent"].str.contains(rule["agent_regex"], case=False, regex=True)
    return events[mask]


def _alert(rule, ip, times):
    return Alert(rule["id"], rule["title"], rule["severity"], rule["mitre"], ip,
                 times.min().isoformat(), times.max().isoformat(), len(times))


def _threshold(group, rule):
    """The peak number of events in a window reaches the threshold."""
    ordered = group.sort_values("ts")
    weights = pd.Series(1, index=pd.DatetimeIndex(ordered["ts"]))
    return weights.rolling(f"{rule.get('window', 60)}s").sum().max() >= rule.get("threshold", 1)


def _success_after_failures(events, rule):
    window = pd.Timedelta(seconds=rule["window"])
    for ip, group in events[events["source"] == "ssh"].groupby("ip"):
        failed = group[group["action"] == "login_failed"]["ts"]
        for ts in group[group["action"] == "login_ok"]["ts"]:
            before = failed[(failed <= ts) & (failed >= ts - window)]
            if len(before) >= rule["threshold"]:
                yield _alert(rule, ip, pd.concat([before, pd.Series([ts])]))
                break


def detect(events, rules):
    alerts = []
    if events.empty:
        return alerts
    for rule in rules:
        if rule.get("type") == "success_after_failures":
            alerts.extend(_success_after_failures(events, rule))
            continue
        for ip, group in _select(events, rule).groupby("ip"):
            if _threshold(group, rule):
                alerts.append(_alert(rule, ip, group["ts"]))
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    return sorted(alerts, key=lambda a: (order[a.severity], -a.count, a.ip))
