# linux-audit

[![CI](https://github.com/aidarshakirovr/linux-audit/actions/workflows/ci.yml/badge.svg)](https://github.com/aidarshakirovr/linux-audit/actions/workflows/ci.yml) ![Version](https://img.shields.io/badge/version-1.0.0-blue) [![Changelog](https://img.shields.io/badge/changelog-CHANGELOG.md-informational)](CHANGELOG.md)

> На базе этого движка построена [Infrastructure Security Platform](https://github.com/aidarshakirovr/infrastructure-security-platform): централизованный сбор проверок, история, контроль изменений, исключения из политик ИБ и веб-панель.

Скрипт аудита безопасности Linux-сервера: проверяет SSH, sudo, PAM, пользователей,
открытые порты, права на файлы, монтирование `/tmp` и `/dev/shm`, модули ядра,
sysctl, файрвол, обновления, журналы, auditd, cron, баннеры, AppArmor, core dump,
NTP и сокет Docker. Основной ориентир для сопоставления проверок —
[CIS Ubuntu Linux 22.04 LTS Benchmark v2.0.0](https://www.cisecurity.org/benchmark/ubuntu_linux)
(нумерация близка в 24.04 LTS v1.0.0). Дополнительные проверки отмечены отдельно. В таблице также указаны техники MITRE ATT&CK.

Только стандартная библиотека Python 3, без зависимостей. Режим только чтения:
в системе ничего не меняется. Без root часть проверок получает статус SKIP.

**English.** A read-only Linux security audit written in Python 3 stdlib. It walks
SSH, sudo, PAM, accounts, ports, file permissions, mounts, kernel modules, sysctl,
firewall, patches, logging, auditd, cron, banners, AppArmor/SELinux, core dumps,
NTP and the Docker socket. Checks include CIS Ubuntu references, selected additional checks and MITRE ATT&CK
mappings. The tool prints a coloured summary and can write offline HTML,
JSON, a manual fix-script and a report diff. Exit codes are CI-friendly. Nothing
is changed on the host.

## Как выглядит отчёт

![hardened, оценка 100/100](docs/proof/hardened.png)

![vulnerable, оценка 8/100](docs/proof/vulnerable.png)

![живой прогон, оценка 48/100](docs/proof/live-box.png)

## Зачем это нужно

Это портфолио-проект под SOC / AppSec / DevSecOps: показать, как системный
администратор формализует hardening по CIS, считает понятную оценку и отдаёт
отчёт, который можно положить в CI. Не замена Lynis или OpenSCAP, а прозрачный
разбор своих проверок с тестами на фикстурах.

## Что проверяет

Всего **138 проверок** в 20 категориях.

Число проверок и число уникальных пунктов CIS различаются. SYS-14, CORE-01 и CORE-02 описывают разные настройки для пункта 1.5.3. PKG-06 относится к пакетам FTP (2.1.6), PKG-08 — TFTP (2.1.16). PORT-02 отдельно оценивает сетевые службы. Эти сигналы помогают при ручной проверке 2.1.22, но сами по себе не подтверждают согласование списка служб.

- **SSH** — 22 проверки
- **sudo и повышение привилегий** — 7 проверок
- **Учётные записи и login.defs** — 12 проверок
- **PAM (pwquality, faillock, история паролей)** — 10 проверок
- **Права на системные файлы, world-writable, SUID** — 12 проверок
- **/tmp и /dev/shm** — 8 проверок
- **Небезопасные модули ядра** — 12 проверок
- **Параметры ядра (sysctl)** — 14 проверок
- **Файрвол** — 2 проверки
- **Обновления** — 3 проверки
- **Лишние пакеты и службы** — 9 проверок
- **Открытые порты** — 2 проверки
- **Журналирование** — 5 проверок
- **auditd** — 3 проверки
- **cron и at** — 3 проверки
- **Баннеры** — 4 проверки
- **AppArmor / SELinux** — 3 проверки
- **Core dump** — 2 проверки
- **Синхронизация времени** — 2 проверки
- **Docker (доп., CIS Docker Benchmark)** — 3 проверки

Полный каталог:

```bash
python3 -m linux_audit list
```


### SSH (22)

| ID | CIS | Серьёзность | Проверка | ATT&CK |
|---|---|---|---|---|
| SSH-01 | 5.1.1 | high | Права на /etc/ssh/sshd_config | T1222.002 |
| SSH-02 | 5.1.4 | medium | Ограничен список пользователей SSH | T1021.004, T1078 |
| SSH-03 | 5.1.5 | low | Баннер SSH настроен | T1078 |
| SSH-04 | 5.1.6 | high | Отключены слабые SSH Ciphers | T1557, T1040 |
| SSH-05 | 5.1.7 | medium | Таймаут простоя SSH (ClientAlive*) | T1021.004 |
| SSH-06 | 5.1.8 | medium | Перенаправление SSH отключено | T1572, T1021 |
| SSH-07 | 5.1.9 | low | GSSAPIAuthentication отключён | T1558 |
| SSH-08 | 5.1.10 | high | HostbasedAuthentication отключён | T1078, T1550 |
| SSH-09 | 5.1.11 | medium | IgnoreRhosts включён | T1078, T1550.003 |
| SSH-10 | 5.1.12 | high | Отключены слабые KexAlgorithms | T1557 |
| SSH-11 | 5.1.13 | medium | LoginGraceTime не больше 60 секунд | T1110 |
| SSH-12 | 5.1.14 | low | LogLevel INFO или VERBOSE | T1562.003 |
| SSH-13 | 5.1.15 | high | Отключены слабые SSH MACs | T1557, T1040 |
| SSH-14 | 5.1.16 | medium | MaxAuthTries не больше 4 | T1110 |
| SSH-15 | 5.1.17 | low | MaxSessions не больше 10 | T1021.004 |
| SSH-16 | 5.1.18 | medium | MaxStartups ограничен | T1110, T1499 |
| SSH-17 | 5.1.19 | critical | PermitEmptyPasswords отключён | T1078 |
| SSH-18 | 5.1.20 | critical | Вход root по SSH запрещён | T1078.001, T1021.004 |
| SSH-19 | 5.1.21 | medium | PermitUserEnvironment отключён | T1574, T1059.004 |
| SSH-20 | 5.1.22 | high | UsePAM включён | T1556.003 |
| SSH-21 | доп. (не L1 v2.0.0) | high | PasswordAuthentication отключён (доп. ужесточение) | T1110.001, T1021.004 |
| SSH-22 | 5.1.2 | high | Права на приватные ключи хоста SSH | T1552.004 |

### sudo и повышение привилегий (7)

| ID | CIS | Серьёзность | Проверка | ATT&CK |
|---|---|---|---|---|
| SUDO-01 | 5.2.1 | medium | Пакет sudo установлен | T1548.003 |
| SUDO-02 | 5.2.2 | medium | sudo использует PTY (use_pty) | T1548.003, T1059.004 |
| SUDO-03 | 5.2.3 | medium | Задан лог sudo | T1562.003, T1070 |
| SUDO-04 | 5.2.4 | high | Нет NOPASSWD в sudoers | T1548.003 |
| SUDO-05 | 5.2.5 | high | Нет !authenticate в sudoers | T1548.003 |
| SUDO-06 | 5.2.6 | low | timestamp_timeout sudo не больше 15 минут | T1548.003 |
| SUDO-07 | 5.2.7 | medium | Команда su ограничена (pam_wheel) | T1548, T1078 |

### Учётные записи и login.defs (12)

| ID | CIS | Серьёзность | Проверка | ATT&CK |
|---|---|---|---|---|
| USER-01 | 5.4.2.1 | critical | Только root имеет UID 0 | T1136.001, T1078.003 |
| USER-02 | 7.2.2 | critical | В shadow нет пустых паролей | T1078, T1110 |
| USER-03 | 7.2.1 | high | Учётные записи используют shadow-пароли | T1552.001 |
| USER-04 | 7.2.5 | high | Нет дублирующихся UID | T1136.001, T1078 |
| USER-05 | 7.2.4 | medium | Группа shadow пуста | T1003.008 |
| USER-06 | 5.4.1.1 | medium | PASS_MAX_DAYS не больше 365 | T1078, T1110 |
| USER-07 | 5.4.1.2 | low | PASS_MIN_DAYS не меньше 1 | T1098 |
| USER-08 | 5.4.1.3 | low | PASS_WARN_AGE не меньше 7 | T1078 |
| USER-09 | 5.4.1.4 | high | Сильный алгоритм хеширования паролей | T1003.008, T1110.002 |
| USER-10 | 5.4.1.5 | medium | Блокировка неактивных учёток (INACTIVE) | T1078 |
| USER-11 | 5.4.3.3 | medium | Umask по умолчанию 027 или строже | T1222.002 |
| USER-12 | 5.4.3.2 | low | Таймаут оболочки TMOUT не больше 900 секунд | T1021 |

### PAM (pwquality, faillock, история паролей) (10)

| ID | CIS | Серьёзность | Проверка | ATT&CK |
|---|---|---|---|---|
| PAM-01 | 5.3.2.3 | high | Модуль pam_pwquality включён | T1110.001, T1556.003 |
| PAM-02 | 5.3.3.2.2 | high | Минимальная длина пароля не меньше 14 | T1110.001 |
| PAM-03 | 5.3.3.2.3 | medium | Сложность пароля (классы символов) | T1110.001 |
| PAM-04 | 5.3.2.2 | high | Модуль pam_faillock включён | T1110 |
| PAM-05 | 5.3.3.1.1 | high | Порог блокировки faillock (deny) не больше 5 | T1110 |
| PAM-06 | 5.3.3.1.2 | medium | Время разблокировки faillock не меньше 900 секунд | T1110 |
| PAM-07 | 5.3.3.1.3 | medium | Блокировка faillock действует на root | T1110, T1078.001 |
| PAM-08 | 5.3.3.3.1 | medium | История паролей (remember) не меньше 5 | T1098, T1110 |
| PAM-09 | 5.3.3.4.1 | critical | В pam_unix нет nullok | T1078 |
| PAM-10 | 5.3.3.4.3 | high | pam_unix использует sha512 или yescrypt | T1110.002, T1003.008 |

### Права на системные файлы, world-writable, SUID (12)

| ID | CIS | Серьёзность | Проверка | ATT&CK |
|---|---|---|---|---|
| FILE-01 | 7.1.1 | high | Права на /etc/passwd | T1222.002, T1003.008 |
| FILE-02 | 7.1.5 | critical | Права на /etc/shadow | T1003.008, T1222.002 |
| FILE-03 | 7.1.7 | high | Права на /etc/gshadow | T1003.008, T1222.002 |
| FILE-04 | 7.1.3 | medium | Права на /etc/group | T1222.002 |
| FILE-05 | 7.1.2 | medium | Права на /etc/passwd- | T1222.002, T1003.008 |
| FILE-06 | 2.4.1.2 | medium | Права на /etc/crontab | T1053.003, T1222.002 |
| FILE-07 | 2.4.1.7 | medium | Права на каталоги cron | T1053.003, T1222.002 |
| FILE-08 | 7.1.11 | high | Нет посторонних world-writable файлов | T1222.002, T1574 |
| FILE-09 | 7.1.13 | medium | SUID/SGID в подозрительных путях | T1548.001 |
| FILE-10 | 7.1.9 | low | Права на /etc/shells | T1222.002 |
| FILE-11 | 7.1.4 | medium | Права на /etc/group- | T1222.002 |
| FILE-12 | 7.1.6 | critical | Права на /etc/shadow- | T1003.008, T1222.002 |

### /tmp и /dev/shm (8)

| ID | CIS | Серьёзность | Проверка | ATT&CK |
|---|---|---|---|---|
| MNT-01 | 1.1.2.1.1 | medium | /tmp на отдельном разделе | T1059.004, T1548.001 |
| MNT-02 | 1.1.2.1.2 | medium | На /tmp задан nodev | T1200 |
| MNT-03 | 1.1.2.1.3 | medium | На /tmp задан nosuid | T1548.001 |
| MNT-04 | 1.1.2.1.4 | medium | На /tmp задан noexec | T1059.004, T1574 |
| MNT-05 | 1.1.2.2.1 | medium | /dev/shm на отдельном разделе | T1059.004, T1548.001 |
| MNT-06 | 1.1.2.2.2 | medium | На /dev/shm задан nodev | T1200 |
| MNT-07 | 1.1.2.2.3 | medium | На /dev/shm задан nosuid | T1548.001 |
| MNT-08 | 1.1.2.2.4 | medium | На /dev/shm задан noexec | T1059.004 |

### Небезопасные модули ядра (12)

| ID | CIS | Серьёзность | Проверка | ATT&CK |
|---|---|---|---|---|
| MOD-01 | 1.1.1.1 | medium | Модуль cramfs отключён | T1611, T1059 |
| MOD-02 | 1.1.1.2 | low | Модуль freevxfs отключён | T1611 |
| MOD-03 | 1.1.1.3 | low | Модуль hfs отключён | T1091 |
| MOD-04 | 1.1.1.4 | low | Модуль hfsplus отключён | T1091 |
| MOD-05 | 1.1.1.5 | low | Модуль jffs2 отключён | T1611 |
| MOD-06 | 1.1.1.7 | low | Модуль udf отключён | T1091 |
| MOD-07 | 1.1.1.8 | medium | Модуль usb-storage отключён | T1091 |
| MOD-08 | 3.2.1 | medium | Модуль dccp отключён | T1090 |
| MOD-09 | 3.2.2 | medium | Модуль tipc отключён | T1090 |
| MOD-10 | 3.2.3 | medium | Модуль rds отключён | T1090 |
| MOD-11 | 3.2.4 | medium | Модуль sctp отключён | T1090 |
| MOD-12 | 1.1.1.6 | low | Модуль squashfs (предупреждение) | T1611 |

### Параметры ядра (sysctl) (14)

| ID | CIS | Серьёзность | Проверка | ATT&CK |
|---|---|---|---|---|
| SYS-01 | 3.3.1 | high | IP forwarding выключен | T1557, T1599 |
| SYS-02 | 3.3.2 | medium | Отправка ICMP redirect выключена | T1557 |
| SYS-03 | 3.3.3 | low | Игнорируются поддельные ICMP-ответы | T1498 |
| SYS-04 | 3.3.4 | medium | Игнорируются широковещательные ICMP | T1498 |
| SYS-05 | 3.3.5 | medium | Приём ICMP redirect выключен | T1557 |
| SYS-06 | 3.3.6 | medium | Приём secure ICMP redirect выключен | T1557 |
| SYS-07 | 3.3.7 | medium | Включён reverse path filtering | T1557, T1599 |
| SYS-08 | 3.3.8 | medium | Source routed пакеты отклоняются | T1557, T1599 |
| SYS-09 | 3.3.9 | low | Подозрительные пакеты логируются (log_martians) | T1562.006 |
| SYS-10 | 3.3.10 | medium | Включены TCP SYN cookies | T1499, T1498 |
| SYS-11 | 3.3.11 | medium | IPv6 router advertisements не принимаются | T1557 |
| SYS-12 | 1.5.1 | high | ASLR включён (randomize_va_space=2) | T1055 |
| SYS-13 | 1.5.2 | medium | ptrace_scope ограничен | T1055, T1622 |
| SYS-14 | 1.5.3 | medium | Дампы памяти SUID-процессов запрещены | T1003 |

### Файрвол (2)

| ID | CIS | Серьёзность | Проверка | ATT&CK |
|---|---|---|---|---|
| FW-01 | 4.1.3 / 4.2.9 / 4.3 | high | Активен межсетевой экран | T1562.004, T1190 |
| FW-02 | 4.1.7 | medium | Политика файрвола по умолчанию — deny incoming | T1562.004, T1190 |

### Обновления (3)

| ID | CIS | Серьёзность | Проверка | ATT&CK |
|---|---|---|---|---|
| UPD-01 | 1.2.2.1 | high | Установлены обновления безопасности | T1190, T1203 |
| UPD-02 | 1.2.2.1 (доп.) | medium | Включены автоматические обновления безопасности | T1190 |
| UPD-03 | 1.5.4 | low | prelink не установлен | T1574, T1036 |

### Лишние пакеты и службы (9)

| ID | CIS | Серьёзность | Проверка | ATT&CK |
|---|---|---|---|---|
| PKG-01 | 2.2.4 | high | Клиент telnet не установлен | T1021 |
| PKG-02 | 2.2.2 | high | Клиент rsh не установлен | T1021 |
| PKG-03 | 2.2.3 | low | Клиент talk не установлен | T1021 |
| PKG-04 | 2.2.1 | medium | Клиент NIS не установлен | T1557 |
| PKG-05 | 2.2.6 | medium | Клиент ftp не установлен | T1021 |
| PKG-06 | 2.1.6 | high | FTP-сервер не установлен | T1021 |
| PKG-07 | 2.1.19 | medium | xinetd не установлен | T1543.002 |
| PKG-08 | 2.1.16 | high | TFTP-сервер не установлен | T1021 |
| PKG-09 | 1.5.5 | low | Automatic Error Reporting (Apport) выключен | T1562.001 |

### Открытые порты (2)

| ID | CIS | Серьёзность | Проверка | ATT&CK |
|---|---|---|---|---|
| PORT-01 | 2.1.22 | medium | Слушающие порты на 0.0.0.0 / :: | T1046, T1190 |
| PORT-02 | 2.1.6 / 2.1.16 / 2.1.22 | high | Нет опасных сетевых служб | T1046, T1021, T1190 |

### Журналирование (5)

| ID | CIS | Серьёзность | Проверка | ATT&CK |
|---|---|---|---|---|
| LOG-01 | 6.2.1.1.1 | high | Служба журналирования активна | T1562.001, T1070.002 |
| LOG-02 | 6.2.1.1.5 | medium | journald хранит логи на диске | T1070.002, T1562.006 |
| LOG-03 | 6.2.1.1.6 | low | journald сжимает логи | T1562.006 |
| LOG-04 | 6.2.1 / 6.2.2 | medium | rsyslog установлен или journald используется | T1562.001 |
| LOG-05 | 6.2.2.1 | medium | Каталог /var/log не world-writable | T1070.002, T1222.002 |

### auditd (3)

| ID | CIS | Серьёзность | Проверка | ATT&CK |
|---|---|---|---|---|
| AUD-01 | 6.3.1.1 | medium | auditd установлен | T1562.001, T1070 |
| AUD-02 | 6.3.1.2 | medium | Служба auditd включена и активна | T1562.001 |
| AUD-03 | 6.3.3 | medium | Правила auditd заданы | T1562.001, T1548.003 |

### cron и at (3)

| ID | CIS | Серьёзность | Проверка | ATT&CK |
|---|---|---|---|---|
| CRON-01 | 2.4.1.1 | low | Служба cron включена | T1053.003 |
| CRON-02 | 2.4.1.8 | medium | crontab ограничен через cron.allow | T1053.003 |
| CRON-03 | 2.4.2.1 | low | at ограничен через at.allow | T1053.002 |

### Баннеры (4)

| ID | CIS | Серьёзность | Проверка | ATT&CK |
|---|---|---|---|---|
| BAN-01 | 1.6.1 | low | MOTD не раскрывает версию ОС | T1592 |
| BAN-02 | 1.6.2 | low | Локальный баннер /etc/issue настроен | T1592 |
| BAN-03 | 1.6.3 | low | Удалённый баннер /etc/issue.net настроен | T1592 |
| BAN-04 | 1.6.5 | low | Права на /etc/issue | T1222.002 |

### AppArmor / SELinux (3)

| ID | CIS | Серьёзность | Проверка | ATT&CK |
|---|---|---|---|---|
| MAC-01 | 1.3.1.1 | high | AppArmor или SELinux установлен | T1611, T1055 |
| MAC-02 | 1.3.1.2 | high | AppArmor/SELinux включён | T1562.001, T1611 |
| MAC-03 | 1.3.1.3 | medium | Профили AppArmor в enforce или complain | T1611 |

### Core dump (2)

| ID | CIS | Серьёзность | Проверка | ATT&CK |
|---|---|---|---|---|
| CORE-01 | 1.5.3 | medium | Лимит core dump равен 0 | T1003 |
| CORE-02 | 1.5.3 | low | systemd не сохраняет core dump | T1003 |

### Синхронизация времени (2)

| ID | CIS | Серьёзность | Проверка | ATT&CK |
|---|---|---|---|---|
| NTP-01 | 2.3.1.1 | medium | Синхронизация времени используется | T1070.006, T1497 |
| NTP-02 | 2.3.3.3 / 2.3.2.2 | low | Демон времени включён в автозагрузку | T1070.006 |

### Docker (доп., CIS Docker Benchmark) (3)

| ID | CIS | Серьёзность | Проверка | ATT&CK |
|---|---|---|---|---|
| DOCK-01 | CIS Docker 3.14 / 3.15 | high | Права на сокет Docker | T1609, T1610, T1611 |
| DOCK-02 | CIS Docker 2.6 | critical | Демон Docker не слушает на 2375/tcp | T1609, T1046 |
| DOCK-03 | CIS Docker 1.2.1 | high | Состав группы docker | T1548, T1611 |

Пункты с пометкой «доп.» или «CIS Docker» не входят в Level 1 CIS Ubuntu v2.0.0,
но полезны как ужесточение.

## Быстрый старт

```bash
# аудит текущего хоста (без установки пакетов)
python3 -m linux_audit scan

# JSON + офлайн HTML + черновик исправлений (сам ничего не применяет)
python3 -m linux_audit scan --json report.json --html report.html --fix-script fix.sh

# только SSH и sudo, игнорировать low
python3 -m linux_audit scan --only ssh,sudo --min-severity medium

# сравнение двух прогонов
python3 -m linux_audit diff old.json new.json --html diff.html

# демо по учебным деревьям (без Docker и без root)
make demo
```

Запуск из каталога репозитория работает без установки: `python3 -m linux_audit ...`
или `./linux-audit ...`. При желании проект можно поставить как Python-пакет
(версия задаётся в `linux_audit/__init__.py`, сейчас `1.0.0`):

```bash
pip install .
# или из релизного тега
pip install https://github.com/aidarshakirovr/linux-audit/archive/refs/tags/v1.0.0.tar.gz
linux-audit --version
```

После установки доступны и команда `linux-audit`, и `python3 -m linux_audit`.
Пакет использует только стандартную библиотеку Python.

`make demo` собирает отчёты в `docs/proof/`. На фикстурах этого репозитория
оценка **hardened = 100/100**, **vulnerable = 8/100**.

Живые контейнеры (сеть Docker по умолчанию, без своих сетей 172.x):

```bash
docker build -f demo/Dockerfile.hardened -t linux-audit:hardened .
docker build -f demo/Dockerfile.vulnerable -t linux-audit:vulnerable .
docker run --rm linux-audit:hardened
```

## Пример вывода

```
Linux Audit  v1.0.0
хост: hardened.example   время: 2026-12-05 00:17:48 MSK   корень: .../hardened
оценка 100/100 (хорошо)   PASS 134  FAIL 0  WARN 1  SKIP 3  всего 138
```

WARN на hardened — SSH слушает на 0.0.0.0:22 (это допустимо, но стоит помнить).
SKIP — проверки Docker, если демон не установлен.

На vulnerable те же проверки дают оценку 8/100: root по SSH, пустые пароли,
NOPASSWD, слабые шифры, telnet/ftp, открытый Docker API на 2375, выключенный
ASLR и десятки других замечаний. Готовые отчёты:

- [hardened.html](docs/proof/hardened.html), [hardened.json](docs/proof/hardened.json)
- [vulnerable.html](docs/proof/vulnerable.html), [vulnerable.json](docs/proof/vulnerable.json)
- [diff.html](docs/proof/diff.html) — сравнение, оценка 8 → 100
- черновики исправлений: `docs/proof/*-fix.sh`

## Живой прогон

Архивный отчёт содержит 136 проверок. В текущем каталоге их 138. В старом отчёте отсутствуют FILE-11 и FILE-12. Оценка относится только к составу проверок на момент запуска.

4 декабря 2026, 23:12 (МСК), сканер прогнали вживую на учебной Linux-машине:
только чтение, с sudo без пароля. Оценка **48/100** (44 PASS, 57 FAIL, 5 WARN, 30 SKIP).

OpenSSH на этой машине не установлен, поэтому все SSH-проверки получили SKIP
и не вошли в знаменатель. Среди замечаний: NOPASSWD в sudoers, слабая политика
паролей и PAM, /tmp без отдельного раздела и noexec, нет файрвола и auditd,
открытый Docker API на 2375/tcp, нет синхронизации времени.

Имена хоста, пользователей и внутренних служб в отчёте обезличены.

- [live-box.html](docs/proof/live-box.html), [live-box.json](docs/proof/live-box.json)

HTML-отчёт полностью офлайн: поиск, фильтры по статусу, серьёзности и категории.

Оценка 0–100 считается по весам: critical 10, high 6, medium 3, low 1.
PASS даёт полный вес, WARN половину, SKIP не входит в знаменатель.

Код выхода ненулевой, если есть FAIL не ниже `--fail-on` (по умолчанию любой FAIL).
Для CI удобно `--fail-on high`.

## Как встроить в CI

Пример workflow лежит в [`docs/ci-example.yml`](docs/ci-example.yml).
Скопируйте его в `.github/workflows/` своего репозитория (в этот репозиторий
workflow намеренно не кладётся). Сканер только читает систему и пишет артефакты.

```bash
python3 -m linux_audit scan --json audit.json --html audit.html --fail-on high
```

Тесты (нужен pytest только для разработки):

```bash
make test
```

## Флаги

| Флаг | Смысл |
|---|---|
| `--root PATH` | Корень дерева файлов (хост, chroot или фикстура) |
| `--json PATH` | JSON-отчёт |
| `--html PATH` | Офлайн HTML |
| `--fix-script PATH` | Черновик bash-исправлений, только для ручного просмотра |
| `--only id,category` | Запустить подмножество |
| `--skip id,category` | Пропустить подмножество |
| `--min-severity` | critical / high / medium / low |
| `--fail-on` | Порог ненулевого кода; `never` — всегда 0 |
| `linux-audit diff old.json new.json` | Сравнение двух отчётов; переход в SKIP или из SKIP — «не применимо», не регресс |

## Ограничения

- Это не полный проход всех нескольких сотен пунктов CIS и не замена сертифицированному сканеру (OpenSCAP, Lynis).
- Нумерация приведена по CIS Ubuntu 22.04 LTS Benchmark v2.0.0 (28.03.2024). В 24.04 LTS v1.0.0 большинство тех же контролей сохранено, отдельные номера могут сдвигаться.
- `sshd -T` предпочтительнее разбора `sshd_config`; если его нет, парсер раскрывает `Include` и игнорирует блоки `Match`.
- Обход world-writable и SUID ограничен по путям и по времени, чтобы не зависнуть на больших дисках.
- Без root не читаются `/etc/shadow`, часть sysctl и состояние файрвола — такие проверки получают SKIP, а не ложный PASS.
- `--fix-script` не выполняет команды и может быть неполным: его нужно читать глазами.
- Образы в `demo/` учебные и не рассчитаны на публикацию в интернет.

## Лицензия

MIT. Автор: Aidar Shakirov.
