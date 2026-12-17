"""Отчёт об инцидентах в Markdown. Значения из логов экранируются: это данные атакующего."""

ADVICE = {
    "T1110": "Ограничить число попыток (fail2ban), отключить вход по паролю.",
    "T1078": "Считать учётную запись скомпрометированной: сменить пароль, проверить сессии.",
    "T1190": "Проверить обработку параметров на этом пути и ответы сервера.",
    "T1595": "Заблокировать источник, проверить, что служебные пути закрыты.",
}


def _cell(value):
    return str(value).replace("|", "\\|").replace("`", "'").replace("<", "&lt;")


def markdown(events, alerts, unusual):
    lines = ["# Отчёт Log Sentinel", "",
             f"Событий: {len(events)}. Уникальных IP: {events['ip'].nunique()}. Алертов: {len(alerts)}.", ""]
    if alerts:
        lines += ["## Алерты", "", "| Важность | Правило | IP | Событий | Начало | ATT&CK |", "|---|---|---|---|---|---|"]
        lines += [f"| {a.severity} | {_cell(a.title)} | {_cell(a.ip)} | {a.count} | {a.first_seen} | {a.mitre} |"
                  for a in alerts]
        lines += ["", "## Что делать", ""]
        lines += [f"- {t}: {ADVICE[t]}" for t in sorted({a.mitre for a in alerts}) if t in ADVICE]
    if unusual:
        lines += ["", "## Необычная активность (Isolation Forest)", "", "| IP | Событий | Оценка |", "|---|---|---|"]
        lines += [f"| {_cell(u['ip'])} | {u['events']} | {u['score']} |" for u in unusual]
    return "\n".join(lines) + "\n"
