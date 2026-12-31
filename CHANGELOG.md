# История изменений — linux-audit

Формат основан на [Keep a Changelog](https://keepachangelog.com/ru/1.1.0/), проект использует [Semantic Versioning](https://semver.org/lang/ru/).

## [Unreleased]

### Исправлено
- PKG-06 больше не учитывает TFTP-сервер: проверка FTP (2.1.6) и проверка TFTP PKG-08 (2.1.16) считаются раздельно. На хостах, где установлен только TFTP-сервер, оценка может измениться.
- Исправлены опечатка в названии SYS-14, заголовок раздела FILE в README (12 вместо 10) и повтор «CIS CIS» в выводе `linux-audit list`.
- Добавлены 3 автотеста, которые сверяют каталог в README с реестром проверок и раздельный учёт FTP и TFTP.

## [1.0.0] - 2026-12-27

### CLI и упаковка
- Оформлен как полноценный Python-пакет с `pyproject.toml` (setuptools, динамическая версия из `linux_audit.__version__`) и точкой входа `linux-audit`.
- Сохранена полная совместимость CLI (`linux-audit scan`, `linux-audit diff`, `linux-audit list`, `linux-audit --version`) и работы без внешних зависимостей (только стандартная библиотека Python 3.10+).

### Проверки и отчёты
- 138 read-only проверок в 20 категориях с привязкой к пунктам CIS Ubuntu 22.04/24.04 и техникам MITRE ATT&CK.
- Генерация отчётов в терминале, JSON, HTML, скрипте исправлений (`--fix-script`) и сравнение двух прогонов (`diff`).
- 180 автотестов (каталог, парсеры, фикстуры `hardened`/`vulnerable`, скоринг, diff, CLI).

### Документация
- Добавлена ссылка на [Infrastructure Security Platform](https://github.com/aidarshakirovr/infrastructure-security-platform) и примеры интеграции.
