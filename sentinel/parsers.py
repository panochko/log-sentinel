"""Parse auth.log (sshd) and access.log (nginx combined) into a single event table."""
import re
from datetime import datetime, timezone

import pandas as pd

COLUMNS = ["ts", "source", "ip", "user", "action", "path", "status", "agent"]

SSH_HEAD = re.compile(r"^(?P<ts>\w{3}\s+\d+ \d\d:\d\d:\d\d) \S+ sshd\[\d+\]: (?P<msg>.*)$")
SSH_FAILED = re.compile(r"^Failed password for (?:invalid user )?(?P<user>\S+) from (?P<ip>[\d.a-fA-F:]+) port")
SSH_OK = re.compile(r"^Accepted (?:password|publickey) for (?P<user>\S+) from (?P<ip>[\d.a-fA-F:]+) port")
REPEATED = re.compile(r"^message repeated (?P<n>\d+) times: \[ (?P<msg>.*)\]$")
NGINX = re.compile(
    r'^(?P<ip>\S+) \S+ (?P<user>\S+) \[(?P<ts>[^\]]+)\] "(?P<method>[A-Z]+) (?P<path>\S+)[^"]*" '
    r'(?P<status>\d{3}) \S+ "[^"]*" "(?P<agent>[^"]*)"'
)


def parse_ssh(lines, year):
    """Syslog has no year, so it is passed explicitly."""
    for line in lines:
        head = SSH_HEAD.match(line.rstrip())
        if not head:
            continue
        msg, times = head["msg"], 1
        repeated = REPEATED.match(msg)
        if repeated:
            msg, times = repeated["msg"], int(repeated["n"])
        for pattern, action in ((SSH_FAILED, "login_failed"), (SSH_OK, "login_ok")):
            m = pattern.match(msg)
            if m:
                ts = datetime.strptime(f"{year} {head['ts']}", "%Y %b %d %H:%M:%S").replace(tzinfo=timezone.utc)
                for _ in range(times):
                    yield dict(ts=ts, source="ssh", ip=m["ip"], user=m["user"], action=action,
                               path="", status=0, agent="")


def parse_nginx(lines):
    for line in lines:
        m = NGINX.match(line)
        if not m:
            continue
        yield dict(ts=datetime.strptime(m["ts"], "%d/%b/%Y:%H:%M:%S %z").astimezone(timezone.utc),
                   source="nginx", ip=m["ip"], user=m["user"], action="request",
                   path=m["path"], status=int(m["status"]), agent=m["agent"])


def load(path, kind, year=2026):
    with open(path, encoding="utf-8", errors="replace") as f:
        rows = list(parse_ssh(f, year) if kind == "ssh" else parse_nginx(f))
    frame = pd.DataFrame(rows, columns=COLUMNS)
    return frame.sort_values("ts", kind="stable").reset_index(drop=True)
