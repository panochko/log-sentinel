# Log Sentinel

Поиск атак в логах SSH (`auth.log`) и nginx (`access.log`): правила в YAML с привязкой к MITRE ATT&CK,
пороги в скользящем окне, корреляция «неудачи → успешный вход», Isolation Forest и отчёт в Markdown.

## Запуск
    pip install -r requirements.txt
    python -m sentinel --type ssh /var/log/auth.log --year 2026 -o report.md
    python -m sentinel --type nginx access.log --json

Тесты: `pip install -r requirements-dev.txt && pytest`

## Проверка на публичных логах
| Набор | Событий | Уникальных IP | Алертов |
|---|---|---|---|
| [loghub OpenSSH_2k](https://github.com/logpai/loghub/tree/master/OpenSSH) | 528 | 24 | 11 (подбор пароля) |
| [elastic/examples nginx_logs](https://github.com/elastic/examples/tree/master/Common%20Data%20Formats/nginx_logs) | 51 462 | 2660 | 27 |

Эти наборы не размечены, поэтому точность и полнота на них не измеряются. Сами логи в репозиторий не входят.

## Ограничения
Пакетная обработка файла (не поток), всё в памяти. Пороги подобраны вручную и требуют настройки под систему.
Isolation Forest всегда выдаёт «самые необычные» IP, это не доказательство атаки.
