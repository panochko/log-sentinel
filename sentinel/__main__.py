"""CLI: python -m sentinel --type ssh auth.log -o report.md"""
import argparse
import json
from datetime import date

from .anomaly import anomalies
from .engine import detect, load_rules
from .parsers import load
from .report import markdown


def main(argv=None):
    p = argparse.ArgumentParser(prog="sentinel", description="Find attacks in logs")
    p.add_argument("logfile")
    p.add_argument("--type", choices=["ssh", "nginx"], required=True)
    p.add_argument("--rules", default="rules/default.yml")
    p.add_argument("--year", type=int, default=date.today().year, help="year for syslog timestamps")
    p.add_argument("--json", action="store_true")
    p.add_argument("-o", "--output")
    args = p.parse_args(argv)

    events = load(args.logfile, args.type, args.year)
    alerts = detect(events, load_rules(args.rules))
    unusual = anomalies(events)
    if args.json:
        text = json.dumps({"events": len(events), "alerts": [a.as_dict() for a in alerts],
                           "anomalies": unusual}, ensure_ascii=False, indent=2)
    else:
        text = markdown(events, alerts, unusual)
    if args.output:
        with open(args.output, "w", encoding="utf-8") as f:
            f.write(text)
    else:
        print(text)


if __name__ == "__main__":
    main()
