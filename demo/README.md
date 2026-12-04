# Демонстрационные стенды

Отчёты в `docs/proof/` собраны по фикстурам `tests/fixtures/{hardened,vulnerable}`:
это полные деревья файловой системы с конфигами, `/proc` и подставленными
выводами команд. Так сравнение оценок воспроизводится без Docker и без root.

Если хотите прогнать живой образ:

```bash
# только сеть Docker по умолчанию, без пользовательских сетей 172.x
docker build -f demo/Dockerfile.hardened -t linux-audit:hardened .
docker build -f demo/Dockerfile.vulnerable -t linux-audit:vulnerable .
docker run --rm linux-audit:hardened
docker run --rm linux-audit:vulnerable
```

Образы учебные и не предназначены для публикации в сеть.
