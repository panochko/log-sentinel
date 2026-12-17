import json
from pathlib import Path

from sentinel.__main__ import main
from sentinel.anomaly import anomalies
from sentinel.engine import detect, load_rules
from sentinel.parsers import load

RULES = load_rules(Path(__file__).parents[1] / "rules" / "default.yml")


def ssh(second, result, ip="10.0.0.1", minute=0):
    return f"Dec 10 10:{minute:02d}:{second:02d} host sshd[1]: {result} password for root from {ip} port 5 ssh2\n"


def web(path, status=200, agent="Mozilla/5.0", ip="10.0.0.2", second=0):
    return f'{ip} - - [10/Dec/2026:10:00:{second:02d} +0000] "GET {path} HTTP/1.1" {status} 10 "-" "{agent}"\n'


def run(tmp_path, lines, kind):
    log = tmp_path / "x.log"
    log.write_text("".join(lines))
    return {a.rule for a in detect(load(log, kind, 2026), RULES)}


def test_bruteforce(tmp_path):
    assert run(tmp_path, [ssh(s, "Failed") for s in range(5)], "ssh") == {"ssh-bruteforce"}


def test_slow_failures_are_not_bruteforce(tmp_path):
    assert run(tmp_path, [ssh(0, "Failed", minute=m) for m in range(0, 50, 10)], "ssh") == set()


def test_success_after_failures_is_critical(tmp_path):
    lines = [ssh(s, "Failed") for s in range(5)] + [ssh(9, "Accepted")]
    assert "ssh-compromise" in run(tmp_path, lines, "ssh")


def test_repeated_message_is_expanded(tmp_path):
    line = ("Dec 10 10:00:00 host sshd[1]: message repeated 5 times: "
            "[ Failed password for root from 10.0.0.1 port 5 ssh2]\n")
    assert run(tmp_path, [line], "ssh") == {"ssh-bruteforce"}


def test_encoded_web_attacks(tmp_path):
    lines = [web("/s?q=1%27%20OR%20%271"), web("/f?p=%2E%2E%2Fetc%2Fpasswd"), web("/.env"),
             web("/", agent="sqlmap/1.8")]
    assert run(tmp_path, lines, "nginx") == {"web-sqli", "web-traversal", "web-probe", "web-scanner"}


def test_normal_traffic_is_silent(tmp_path):
    lines = [web("/books?q=union+station", second=s) for s in range(20)]
    assert run(tmp_path, lines, "nginx") == set()


def test_outlier_ip_ranks_first(tmp_path):
    log = tmp_path / "x.log"
    lines = [web("/", ip=f"10.1.0.{i}") for i in range(30)]
    lines += [web(f"/p{i}", status=404, ip="6.6.6.6", second=i % 60) for i in range(200)]
    log.write_text("".join(lines))
    assert anomalies(load(log, "nginx"))[0]["ip"] == "6.6.6.6"


def test_cli_json_and_empty_log(tmp_path, capsys):
    log = tmp_path / "x.log"
    log.write_text("garbage\n")
    rules = str(Path(__file__).parents[1] / "rules" / "default.yml")
    main([str(log), "--type", "ssh", "--rules", rules, "--json"])
    assert json.loads(capsys.readouterr().out) == {"events": 0, "alerts": [], "anomalies": []}
