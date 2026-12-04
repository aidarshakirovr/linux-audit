#!/bin/bash
# Скрипт ИСПРАВЛЕНИЙ, сгенерированный linux-audit.
# Он ничего не применяет сам по себе: откройте, проверьте каждую команду
# и выполняйте только то, что подходит этому хосту.
# Дата отчёта: 2026-12-05 00:17:48 MSK
# Хост: vulnerable.example
# Оценка: 8/100
set -euo pipefail

echo "Это черновик исправлений. Команды ниже нужно просмотреть вручную."
echo "Снимите комментарии только с проверенных блоков."
echo


# --- SSH-01 [FAIL/high] Права на /etc/ssh/sshd_config
# CIS 5.1.1: Ensure permissions on /etc/ssh/sshd_config are configured
# MITRE ATT&CK: T1222.002
# Найдено: /etc/ssh/sshd_config режим 0644 root:root
# chown root:root /etc/ssh/sshd_config; chmod 0600 /etc/ssh/sshd_config

# --- SSH-02 [FAIL/medium] Ограничен список пользователей SSH
# CIS 5.1.4: Ensure sshd access is configured
# MITRE ATT&CK: T1021.004, T1078
# Найдено: sshd -T: AllowUsers/AllowGroups/DenyUsers/DenyGroups не заданы
# Добавьте AllowUsers или AllowGroups в sshd_config и перезапустите sshd.

# --- SSH-03 [FAIL/low] Баннер SSH настроен
# CIS 5.1.5: Ensure sshd Banner is configured
# MITRE ATT&CK: T1078
# Найдено: sshd -T: Banner не задан
# Укажите Banner /etc/issue.net в sshd_config.

# --- SSH-04 [FAIL/high] Отключены слабые SSH Ciphers
# CIS 5.1.6: Ensure sshd Ciphers are configured
# MITRE ATT&CK: T1557, T1040
# Найдено: sshd -T: слабые шифры: 3des-cbc, aes128-cbc, aes256-cbc
# Уберите CBC/3DES/arcfour из Ciphers и перезапустите sshd.

# --- SSH-05 [FAIL/medium] Таймаут простоя SSH (ClientAlive*)
# CIS 5.1.7: Ensure sshd ClientAliveInterval and ClientAliveCountMax are configured
# MITRE ATT&CK: T1021.004
# Найдено: sshd -T: ClientAliveInterval=0 ClientAliveCountMax=0
# Нулевой интервал и счётчик отключают таймаут. Задайте Interval 1–300.

# --- SSH-06 [FAIL/medium] Перенаправление SSH отключено
# CIS 5.1.8: Ensure sshd DisableForwarding is enabled
# MITRE ATT&CK: T1572, T1021
# Найдено: sshd -T: DisableForwarding=no X11Forwarding=yes AllowTcpForwarding=yes
# Установите DisableForwarding yes (или X11Forwarding no и AllowTcpForwarding no).

# --- SSH-07 [FAIL/low] GSSAPIAuthentication отключён
# CIS 5.1.9: Ensure sshd GSSAPIAuthentication is disabled
# MITRE ATT&CK: T1558
# Найдено: sshd -T: GSSAPIAuthentication yes
# Установите GSSAPIAuthentication no.

# --- SSH-08 [FAIL/high] HostbasedAuthentication отключён
# CIS 5.1.10: Ensure sshd HostbasedAuthentication is disabled
# MITRE ATT&CK: T1078, T1550
# Найдено: sshd -T: HostbasedAuthentication yes
# Установите HostbasedAuthentication no.

# --- SSH-09 [FAIL/medium] IgnoreRhosts включён
# CIS 5.1.11: Ensure sshd IgnoreRhosts is enabled
# MITRE ATT&CK: T1078, T1550.003
# Найдено: sshd -T: IgnoreRhosts no
# Установите IgnoreRhosts yes.

# --- SSH-10 [FAIL/high] Отключены слабые KexAlgorithms
# CIS 5.1.12: Ensure sshd KexAlgorithms is configured
# MITRE ATT&CK: T1557
# Найдено: sshd -T: слабые KEX: diffie-hellman-group1-sha1, diffie-hellman-group14-sha1
# Уберите SHA1 KEX из KexAlgorithms.

# --- SSH-11 [FAIL/medium] LoginGraceTime не больше 60 секунд
# CIS 5.1.13: Ensure sshd LoginGraceTime is configured
# MITRE ATT&CK: T1110
# Найдено: sshd -T: LoginGraceTime 120
# Установите LoginGraceTime 60 или меньше, но не 0.

# --- SSH-12 [FAIL/low] LogLevel INFO или VERBOSE
# CIS 5.1.14: Ensure sshd LogLevel is configured
# MITRE ATT&CK: T1562.003
# Найдено: sshd -T: LogLevel DEBUG
# Установите LogLevel INFO или VERBOSE.

# --- SSH-13 [FAIL/high] Отключены слабые SSH MACs
# CIS 5.1.15: Ensure sshd MACs are configured
# MITRE ATT&CK: T1557, T1040
# Найдено: sshd -T: слабые MAC: hmac-md5, hmac-sha1, hmac-sha1-96
# Уберите MD5/SHA1/umac-64 из MACs.

# --- SSH-14 [FAIL/medium] MaxAuthTries не больше 4
# CIS 5.1.16: Ensure sshd MaxAuthTries is configured
# MITRE ATT&CK: T1110
# Найдено: sshd -T: MaxAuthTries 10
# Установите MaxAuthTries 4 или меньше.

# --- SSH-15 [FAIL/low] MaxSessions не больше 10
# CIS 5.1.17: Ensure sshd MaxSessions is configured
# MITRE ATT&CK: T1021.004
# Найдено: sshd -T: MaxSessions 50
# Установите MaxSessions 10 или меньше.

# --- SSH-16 [FAIL/medium] MaxStartups ограничен
# CIS 5.1.18: Ensure sshd MaxStartups is configured
# MITRE ATT&CK: T1110, T1499
# Найдено: sshd -T: MaxStartups 100:50:200
# Задайте MaxStartups 10:30:60 или строже.

# --- SSH-17 [FAIL/critical] PermitEmptyPasswords отключён
# CIS 5.1.19: Ensure sshd PermitEmptyPasswords is disabled
# MITRE ATT&CK: T1078
# Найдено: sshd -T: PermitEmptyPasswords yes
# Установите PermitEmptyPasswords no.

# --- SSH-18 [FAIL/critical] Вход root по SSH запрещён
# CIS 5.1.20: Ensure sshd PermitRootLogin is disabled
# MITRE ATT&CK: T1078.001, T1021.004
# Найдено: sshd -T: PermitRootLogin yes
# Установите PermitRootLogin no и перезапустите sshd.

# --- SSH-19 [FAIL/medium] PermitUserEnvironment отключён
# CIS 5.1.21: Ensure sshd PermitUserEnvironment is disabled
# MITRE ATT&CK: T1574, T1059.004
# Найдено: sshd -T: PermitUserEnvironment yes
# Установите PermitUserEnvironment no.

# --- SSH-20 [FAIL/high] UsePAM включён
# CIS 5.1.22: Ensure sshd UsePAM is enabled
# MITRE ATT&CK: T1556.003
# Найдено: sshd -T: UsePAM no
# Установите UsePAM yes выше директив Include.

# --- SSH-21 [FAIL/high] PasswordAuthentication отключён (доп. ужесточение)
# CIS доп. (не L1 v2.0.0): Disable SSH password authentication (hardening)
# MITRE ATT&CK: T1110.001, T1021.004
# Найдено: sshd -T: PasswordAuthentication yes
# Для входа только по ключам установите PasswordAuthentication no. Сначала проверьте, что ключи работают.

# --- SSH-22 [FAIL/high] Права на приватные ключи хоста SSH
# CIS 5.1.2: Ensure permissions on SSH private host key files are configured
# MITRE ATT&CK: T1552.004
# Найдено: /etc/ssh/ssh_host_ed25519_key 0644 root:root
# chmod 0600 /etc/ssh/ssh_host_*_key и chown root:root.

# --- SUDO-02 [FAIL/medium] sudo использует PTY (use_pty)
# CIS 5.2.2: Ensure sudo commands use pty
# MITRE ATT&CK: T1548.003, T1059.004
# Найдено: use_pty не задан в Defaults
# Добавьте в /etc/sudoers строку: Defaults use_pty

# --- SUDO-03 [FAIL/medium] Задан лог sudo
# CIS 5.2.3: Ensure sudo log file exists
# MITRE ATT&CK: T1562.003, T1070
# Найдено: logfile не задан
# Добавьте: Defaults logfile="/var/log/sudo.log"

# --- SUDO-04 [FAIL/high] Нет NOPASSWD в sudoers
# CIS 5.2.4: Ensure users must provide password for privilege escalation
# MITRE ATT&CK: T1548.003
# Найдено: /etc/sudoers: ubuntu ALL=(ALL) NOPASSWD: ALL; /etc/sudoers.d/99-nopass: alice ALL=(ALL) NOPASSWD: /bin/bash
# Уберите NOPASSWD: из sudoers и файлов в /etc/sudoers.d.

# --- SUDO-05 [FAIL/high] Нет !authenticate в sudoers
# CIS 5.2.5: Ensure re-authentication for privilege escalation is not disabled globally
# MITRE ATT&CK: T1548.003
# Найдено: /etc/sudoers: Defaults !authenticate
# Уберите !authenticate из Defaults в sudoers.

# --- SUDO-06 [FAIL/low] timestamp_timeout sudo не больше 15 минут
# CIS 5.2.6: Ensure sudo authentication timeout is configured correctly
# MITRE ATT&CK: T1548.003
# Найдено: timestamp_timeout=-1
# Установите Defaults timestamp_timeout=15 или меньше. Значение -1 отключает таймаут.

# --- SUDO-07 [FAIL/medium] Команда su ограничена (pam_wheel)
# CIS 5.2.7: Ensure access to the su command is restricted
# MITRE ATT&CK: T1548, T1078
# Найдено: pam_wheel.so не используется в /etc/pam.d/su
# Добавьте: auth required pam_wheel.so use_uid  и включите нужных пользователей в группу wheel или sucsoders.

# --- USER-01 [FAIL/critical] Только root имеет UID 0
# CIS 5.4.2.1: Ensure root is the only UID 0 account
# MITRE ATT&CK: T1136.001, T1078.003
# Найдено: UID 0: root, toor
# У всех учёток, кроме root, смените UID. Учётку-дубль заблокируйте.

# --- USER-02 [FAIL/critical] В shadow нет пустых паролей
# CIS 7.2.2: Ensure /etc/shadow password fields are not empty
# MITRE ATT&CK: T1078, T1110
# Найдено: пустой пароль: root, toor, alice
# passwd -l <user> или задайте пароль. Пустое поле в shadow означает вход без пароля.

# --- USER-03 [FAIL/high] Учётные записи используют shadow-пароли
# CIS 7.2.1: Ensure accounts in /etc/passwd use shadowed passwords
# MITRE ATT&CK: T1552.001
# Найдено: пароль не в shadow: alice
# Поле пароля в /etc/passwd должно быть 'x'. Перенесите хеши в /etc/shadow.

# --- USER-04 [FAIL/high] Нет дублирующихся UID
# CIS 7.2.5: Ensure no duplicate UIDs exist
# MITRE ATT&CK: T1136.001, T1078
# Найдено: UID 0: root, toor; UID 1001: alice, bob
# Назначьте уникальные UID каждой учётной записи.

# --- USER-05 [FAIL/medium] Группа shadow пуста
# CIS 7.2.4: Ensure shadow group is empty
# MITRE ATT&CK: T1003.008
# Найдено: члены группы shadow: ubuntu, alice
# Уберите пользователей из группы shadow.

# --- USER-06 [FAIL/medium] PASS_MAX_DAYS не больше 365
# CIS 5.4.1.1: Ensure password expiration is configured
# MITRE ATT&CK: T1078, T1110
# Найдено: PASS_MAX_DAYS=99999
# Задайте PASS_MAX_DAYS 365 или меньше, но не -1.

# --- USER-07 [FAIL/low] PASS_MIN_DAYS не меньше 1
# CIS 5.4.1.2: Ensure minimum password age is configured
# MITRE ATT&CK: T1098
# Найдено: PASS_MIN_DAYS=0
# Задайте PASS_MIN_DAYS 1 или больше.

# --- USER-08 [FAIL/low] PASS_WARN_AGE не меньше 7
# CIS 5.4.1.3: Ensure password expiration warning days is configured
# MITRE ATT&CK: T1078
# Найдено: PASS_WARN_AGE=0
# Задайте PASS_WARN_AGE 7 или больше.

# --- USER-09 [FAIL/high] Сильный алгоритм хеширования паролей
# CIS 5.4.1.4: Ensure strong password hashing algorithm is configured
# MITRE ATT&CK: T1003.008, T1110.002
# Найдено: ENCRYPT_METHOD=MD5
# Задайте ENCRYPT_METHOD SHA512 или YESCRYPT в /etc/login.defs.

# --- USER-10 [FAIL/medium] Блокировка неактивных учёток (INACTIVE)
# CIS 5.4.1.5: Ensure inactive password lock is configured
# MITRE ATT&CK: T1078
# Найдено: INACTIVE=-1
# Задайте INACTIVE от 1 до 45 (useradd -D -f 45).

# --- USER-11 [FAIL/medium] Umask по умолчанию 027 или строже
# CIS 5.4.3.3: Ensure default user umask is configured
# MITRE ATT&CK: T1222.002
# Найдено: /etc/login.defs=022; /etc/profile=022; /etc/bash.bashrc=022; /etc/profile.d/umask.sh=002
# Установите umask 027 или 077.

# --- USER-12 [FAIL/low] Таймаут оболочки TMOUT не больше 900 секунд
# CIS 5.4.3.2: Ensure default user shell timeout is configured
# MITRE ATT&CK: T1021
# Найдено: TMOUT не задан
# Добавьте TMOUT=900 и readonly TMOUT в /etc/profile.d/tmout.sh.

# --- PAM-01 [FAIL/high] Модуль pam_pwquality включён
# CIS 5.3.2.3: Ensure pam_pwquality module is enabled
# MITRE ATT&CK: T1110.001, T1556.003
# Найдено: pam_pwquality не подключён
# apt-get install libpam-pwquality и включите модуль в common-password.

# --- PAM-02 [FAIL/high] Минимальная длина пароля не меньше 14
# CIS 5.3.3.2.2: Ensure minimum password length is configured
# MITRE ATT&CK: T1110.001
# Найдено: minlen=6
# Задайте minlen=14 (или больше) в /etc/security/pwquality.conf.

# --- PAM-03 [FAIL/medium] Сложность пароля (классы символов)
# CIS 5.3.3.2.3: Ensure password complexity is configured
# MITRE ATT&CK: T1110.001
# Найдено: minclass=0 dcredit/ucredit/lcredit/ocredit=[0, 0, 0, 0]
# Задайте minclass=4 либо отрицательные dcredit/ucredit/lcredit/ocredit в pwquality.conf.

# --- PAM-04 [FAIL/high] Модуль pam_faillock включён
# CIS 5.3.2.2: Ensure pam_faillock module is enabled
# MITRE ATT&CK: T1110
# Найдено: pam_faillock не подключён
# Включите pam_faillock в /etc/pam.d/common-auth и common-account.

# --- PAM-05 [FAIL/high] Порог блокировки faillock (deny) не больше 5
# CIS 5.3.3.1.1: Ensure password failed attempts lockout is configured
# MITRE ATT&CK: T1110
# Найдено: deny=20
# Задайте deny=5 в /etc/security/faillock.conf.

# --- PAM-06 [FAIL/medium] Время разблокировки faillock не меньше 900 секунд
# CIS 5.3.3.1.2: Ensure password unlock time is configured
# MITRE ATT&CK: T1110
# Найдено: unlock_time=60
# unlock_time должен быть не меньше 900 либо 0 (без авторазблокировки).

# --- PAM-07 [FAIL/medium] Блокировка faillock действует на root
# CIS 5.3.3.1.3: Ensure password failed attempts lockout includes root account
# MITRE ATT&CK: T1110, T1078.001
# Найдено: root не включён в faillock
# Добавьте even_deny_root в /etc/security/faillock.conf.

# --- PAM-08 [FAIL/medium] История паролей (remember) не меньше 5
# CIS 5.3.3.3.1: Ensure password history remember is configured
# MITRE ATT&CK: T1098, T1110
# Найдено: pam_pwhistory не настроен
# Включите pam_pwhistory.so remember=5 в common-password.

# --- PAM-09 [FAIL/critical] В pam_unix нет nullok
# CIS 5.3.3.4.1: Ensure pam_unix does not include nullok
# MITRE ATT&CK: T1078
# Найдено: pam_unix.so содержит nullok
# Уберите параметр nullok из pam_unix в /etc/pam.d.

# --- PAM-10 [FAIL/high] pam_unix использует sha512 или yescrypt
# CIS 5.3.3.4.3: Ensure pam_unix includes a strong password hashing algorithm
# MITRE ATT&CK: T1110.002, T1003.008
# Найдено: сильный алгоритм не задан в pam_unix
# Добавьте sha512 или yescrypt к pam_unix.so.

# --- FILE-06 [FAIL/medium] Права на /etc/crontab
# CIS 2.4.1.2: Ensure permissions on /etc/crontab are configured
# MITRE ATT&CK: T1053.003, T1222.002
# Найдено: /etc/crontab режим 0666 root:root
# chown root:root /etc/crontab; chmod 0600 /etc/crontab

# --- FILE-07 [FAIL/medium] Права на каталоги cron
# CIS 2.4.1.7: Ensure permissions on /etc/cron.d are configured
# MITRE ATT&CK: T1053.003, T1222.002
# Найдено: /etc/cron.hourly 0755 root:root; /etc/cron.daily 0755 root:root; /etc/cron.weekly 0755 root:root; /etc/cron.monthly 0755 root:root; /etc/cron.d 0755 root:root
# chown root:root и chmod 0700 для /etc/cron.*

# --- FILE-08 [FAIL/high] Нет посторонних world-writable файлов
# CIS 7.1.11: Ensure world writable files and directories are secured
# MITRE ATT&CK: T1222.002, T1574
# Найдено: /tmp/backdoor.sh 0777 (файл); /home/ubuntu/world.txt 0666 (файл); /etc/group- 0666 (файл); /etc/crontab 0666 (файл)
# Уберите право на запись для other (chmod o-w) или поставьте sticky bit на каталог (chmod +t).

# --- FILE-09 [FAIL/medium] SUID/SGID в подозрительных путях
# CIS 7.1.13: Ensure SUID and SGID files are reviewed
# MITRE ATT&CK: T1548.001
# Найдено: /tmp/suid-evil SUID 4755
# Проверьте и уберите лишние SUID/SGID биты (chmod u-s,g-s).

# --- FILE-11 [FAIL/medium] Права на /etc/group-
# CIS 7.1.4: Ensure permissions on /etc/group- are configured
# MITRE ATT&CK: T1222.002
# Найдено: /etc/group- режим 0666 root:root
# chown root:root /etc/group-; chmod 0644 /etc/group-

# --- FILE-12 [FAIL/critical] Права на /etc/shadow-
# CIS 7.1.6: Ensure permissions on /etc/shadow- are configured
# MITRE ATT&CK: T1003.008, T1222.002
# Найдено: /etc/shadow- режим 0644 root:shadow
# chown root:root/shadow /etc/shadow-; chmod 0640 /etc/shadow-

# --- MNT-01 [FAIL/medium] /tmp на отдельном разделе
# CIS 1.1.2.1.1: Ensure /tmp is a separate partition
# MITRE ATT&CK: T1059.004, T1548.001
# Найдено: /tmp не является отдельной точкой монтирования
# Вынесите /tmp на отдельный раздел или tmpfs.

# --- MNT-02 [FAIL/medium] На /tmp задан nodev
# CIS 1.1.2.1.2: Ensure nodev option set on /tmp partition
# MITRE ATT&CK: T1200
# Найдено: /tmp не смонтирован как отдельная точка
# Вынесите /tmp на отдельный раздел и добавьте nodev в опции монтирования (fstab).

# --- MNT-03 [FAIL/medium] На /tmp задан nosuid
# CIS 1.1.2.1.3: Ensure nosuid option set on /tmp partition
# MITRE ATT&CK: T1548.001
# Найдено: /tmp не смонтирован как отдельная точка
# Вынесите /tmp на отдельный раздел и добавьте nosuid в опции монтирования (fstab).

# --- MNT-04 [FAIL/medium] На /tmp задан noexec
# CIS 1.1.2.1.4: Ensure noexec option set on /tmp partition
# MITRE ATT&CK: T1059.004, T1574
# Найдено: /tmp не смонтирован как отдельная точка
# Вынесите /tmp на отдельный раздел и добавьте noexec в опции монтирования (fstab).

# --- MNT-06 [FAIL/medium] На /dev/shm задан nodev
# CIS 1.1.2.2.2: Ensure nodev option set on /dev/shm partition
# MITRE ATT&CK: T1200
# Найдено: /dev/shm tmpfs opts=rw,relatime
# Добавьте nodev в опции /dev/shm в /etc/fstab и перемонтируйте.

# --- MNT-07 [FAIL/medium] На /dev/shm задан nosuid
# CIS 1.1.2.2.3: Ensure nosuid option set on /dev/shm partition
# MITRE ATT&CK: T1548.001
# Найдено: /dev/shm tmpfs opts=rw,relatime
# Добавьте nosuid в опции /dev/shm в /etc/fstab и перемонтируйте.

# --- MNT-08 [FAIL/medium] На /dev/shm задан noexec
# CIS 1.1.2.2.4: Ensure noexec option set on /dev/shm partition
# MITRE ATT&CK: T1059.004
# Найдено: /dev/shm tmpfs opts=rw,relatime
# Добавьте noexec в опции /dev/shm в /etc/fstab и перемонтируйте.

# --- MOD-01 [FAIL/medium] Модуль cramfs отключён
# CIS 1.1.1.1: Ensure cramfs kernel module is not available
# MITRE ATT&CK: T1611, T1059
# Найдено: cramfs: загружен
# echo 'install cramfs /bin/false' > /etc/modprobe.d/cramfs.conf
# echo 'blacklist cramfs' >> /etc/modprobe.d/cramfs.conf

# --- MOD-02 [FAIL/low] Модуль freevxfs отключён
# CIS 1.1.1.2: Ensure freevxfs kernel module is not available
# MITRE ATT&CK: T1611
# Найдено: freevxfs: нет явного запрета в modprobe.d
# echo 'install freevxfs /bin/false' > /etc/modprobe.d/freevxfs.conf
# echo 'blacklist freevxfs' >> /etc/modprobe.d/freevxfs.conf

# --- MOD-03 [FAIL/low] Модуль hfs отключён
# CIS 1.1.1.3: Ensure hfs kernel module is not available
# MITRE ATT&CK: T1091
# Найдено: hfs: нет явного запрета в modprobe.d
# echo 'install hfs /bin/false' > /etc/modprobe.d/hfs.conf
# echo 'blacklist hfs' >> /etc/modprobe.d/hfs.conf

# --- MOD-04 [FAIL/low] Модуль hfsplus отключён
# CIS 1.1.1.4: Ensure hfsplus kernel module is not available
# MITRE ATT&CK: T1091
# Найдено: hfsplus: нет явного запрета в modprobe.d
# echo 'install hfsplus /bin/false' > /etc/modprobe.d/hfsplus.conf
# echo 'blacklist hfsplus' >> /etc/modprobe.d/hfsplus.conf

# --- MOD-05 [FAIL/low] Модуль jffs2 отключён
# CIS 1.1.1.5: Ensure jffs2 kernel module is not available
# MITRE ATT&CK: T1611
# Найдено: jffs2: нет явного запрета в modprobe.d
# echo 'install jffs2 /bin/false' > /etc/modprobe.d/jffs2.conf
# echo 'blacklist jffs2' >> /etc/modprobe.d/jffs2.conf

# --- MOD-06 [FAIL/low] Модуль udf отключён
# CIS 1.1.1.7: Ensure udf kernel module is not available
# MITRE ATT&CK: T1091
# Найдено: udf: нет явного запрета в modprobe.d
# echo 'install udf /bin/false' > /etc/modprobe.d/udf.conf
# echo 'blacklist udf' >> /etc/modprobe.d/udf.conf

# --- MOD-07 [FAIL/medium] Модуль usb-storage отключён
# CIS 1.1.1.8: Ensure usb-storage kernel module is not available
# MITRE ATT&CK: T1091
# Найдено: usb-storage: нет явного запрета в modprobe.d
# echo 'install usb-storage /bin/false' > /etc/modprobe.d/usb-storage.conf
# echo 'blacklist usb-storage' >> /etc/modprobe.d/usb-storage.conf

# --- MOD-08 [FAIL/medium] Модуль dccp отключён
# CIS 3.2.1: Ensure dccp kernel module is not available
# MITRE ATT&CK: T1090
# Найдено: dccp: нет явного запрета в modprobe.d
# echo 'install dccp /bin/false' > /etc/modprobe.d/dccp.conf
# echo 'blacklist dccp' >> /etc/modprobe.d/dccp.conf

# --- MOD-09 [FAIL/medium] Модуль tipc отключён
# CIS 3.2.2: Ensure tipc kernel module is not available
# MITRE ATT&CK: T1090
# Найдено: tipc: нет явного запрета в modprobe.d
# echo 'install tipc /bin/false' > /etc/modprobe.d/tipc.conf
# echo 'blacklist tipc' >> /etc/modprobe.d/tipc.conf

# --- MOD-10 [FAIL/medium] Модуль rds отключён
# CIS 3.2.3: Ensure rds kernel module is not available
# MITRE ATT&CK: T1090
# Найдено: rds: нет явного запрета в modprobe.d
# echo 'install rds /bin/false' > /etc/modprobe.d/rds.conf
# echo 'blacklist rds' >> /etc/modprobe.d/rds.conf

# --- MOD-11 [FAIL/medium] Модуль sctp отключён
# CIS 3.2.4: Ensure sctp kernel module is not available
# MITRE ATT&CK: T1090
# Найдено: sctp: загружен
# echo 'install sctp /bin/false' > /etc/modprobe.d/sctp.conf
# echo 'blacklist sctp' >> /etc/modprobe.d/sctp.conf

# --- MOD-12 [WARN/low] Модуль squashfs (предупреждение)
# CIS 1.1.1.6: Ensure squashfs kernel module is not available
# MITRE ATT&CK: T1611
# Найдено: squashfs доступен: нет явного запрета в modprobe.d
# Отключайте squashfs только если snap и подобные ФС не используются.

# --- SYS-01 [FAIL/high] IP forwarding выключен
# CIS 3.3.1: Ensure ip forwarding is disabled
# MITRE ATT&CK: T1557, T1599
# Найдено: net.ipv4.ip_forward=1
# sysctl -w net.ipv4.ip_forward=0
# echo 'net.ipv4.ip_forward = 0' >> /etc/sysctl.d/99-hardening.conf  # допустимо: 0

# --- SYS-02 [FAIL/medium] Отправка ICMP redirect выключена
# CIS 3.3.2: Ensure packet redirect sending is disabled
# MITRE ATT&CK: T1557
# Найдено: net.ipv4.conf.all.send_redirects=1, net.ipv4.conf.default.send_redirects=1
# sysctl -w net.ipv4.conf.all.send_redirects=0
# sysctl -w net.ipv4.conf.default.send_redirects=0  # закрепите в /etc/sysctl.d (ожидается 0)

# --- SYS-03 [FAIL/low] Игнорируются поддельные ICMP-ответы
# CIS 3.3.3: Ensure bogus icmp responses are ignored
# MITRE ATT&CK: T1498
# Найдено: net.ipv4.icmp_ignore_bogus_error_responses=0
# sysctl -w net.ipv4.icmp_ignore_bogus_error_responses=1
# echo 'net.ipv4.icmp_ignore_bogus_error_responses = 1' >> /etc/sysctl.d/99-hardening.conf  # допустимо: 1

# --- SYS-04 [FAIL/medium] Игнорируются широковещательные ICMP
# CIS 3.3.4: Ensure broadcast icmp requests are ignored
# MITRE ATT&CK: T1498
# Найдено: net.ipv4.icmp_echo_ignore_broadcasts=0
# sysctl -w net.ipv4.icmp_echo_ignore_broadcasts=1
# echo 'net.ipv4.icmp_echo_ignore_broadcasts = 1' >> /etc/sysctl.d/99-hardening.conf  # допустимо: 1

# --- SYS-05 [FAIL/medium] Приём ICMP redirect выключен
# CIS 3.3.5: Ensure icmp redirects are not accepted
# MITRE ATT&CK: T1557
# Найдено: net.ipv4.conf.all.accept_redirects=1, net.ipv4.conf.default.accept_redirects=1
# sysctl -w net.ipv4.conf.all.accept_redirects=0
# sysctl -w net.ipv4.conf.default.accept_redirects=0  # закрепите в /etc/sysctl.d (ожидается 0)

# --- SYS-06 [FAIL/medium] Приём secure ICMP redirect выключен
# CIS 3.3.6: Ensure secure icmp redirects are not accepted
# MITRE ATT&CK: T1557
# Найдено: net.ipv4.conf.all.secure_redirects=1, net.ipv4.conf.default.secure_redirects=1
# sysctl -w net.ipv4.conf.all.secure_redirects=0
# sysctl -w net.ipv4.conf.default.secure_redirects=0  # закрепите в /etc/sysctl.d (ожидается 0)

# --- SYS-07 [FAIL/medium] Включён reverse path filtering
# CIS 3.3.7: Ensure reverse path filtering is enabled
# MITRE ATT&CK: T1557, T1599
# Найдено: net.ipv4.conf.all.rp_filter=0, net.ipv4.conf.default.rp_filter=0
# Задайте net.ipv4.conf.all.rp_filter=1 (или 2) и то же для default.

# --- SYS-08 [FAIL/medium] Source routed пакеты отклоняются
# CIS 3.3.8: Ensure source routed packets are not accepted
# MITRE ATT&CK: T1557, T1599
# Найдено: net.ipv4.conf.all.accept_source_route=1, net.ipv4.conf.default.accept_source_route=1
# sysctl -w net.ipv4.conf.all.accept_source_route=0
# sysctl -w net.ipv4.conf.default.accept_source_route=0  # закрепите в /etc/sysctl.d (ожидается 0)

# --- SYS-09 [FAIL/low] Подозрительные пакеты логируются (log_martians)
# CIS 3.3.9: Ensure suspicious packets are logged
# MITRE ATT&CK: T1562.006
# Найдено: net.ipv4.conf.all.log_martians=0, net.ipv4.conf.default.log_martians=0
# sysctl -w net.ipv4.conf.all.log_martians=1
# sysctl -w net.ipv4.conf.default.log_martians=1  # закрепите в /etc/sysctl.d (ожидается 1)

# --- SYS-10 [FAIL/medium] Включены TCP SYN cookies
# CIS 3.3.10: Ensure tcp syn cookies is enabled
# MITRE ATT&CK: T1499, T1498
# Найдено: net.ipv4.tcp_syncookies=0
# sysctl -w net.ipv4.tcp_syncookies=1
# echo 'net.ipv4.tcp_syncookies = 1' >> /etc/sysctl.d/99-hardening.conf  # допустимо: 1

# --- SYS-11 [FAIL/medium] IPv6 router advertisements не принимаются
# CIS 3.3.11: Ensure ipv6 router advertisements are not accepted
# MITRE ATT&CK: T1557
# Найдено: net.ipv6.conf.all.accept_ra=1, net.ipv6.conf.default.accept_ra=1
# sysctl -w net.ipv6.conf.all.accept_ra=0
# sysctl -w net.ipv6.conf.default.accept_ra=0  # закрепите в /etc/sysctl.d (ожидается 0)

# --- SYS-12 [FAIL/high] ASLR включён (randomize_va_space=2)
# CIS 1.5.1: Ensure address space layout randomization is enabled
# MITRE ATT&CK: T1055
# Найдено: kernel.randomize_va_space=0
# sysctl -w kernel.randomize_va_space=2
# echo 'kernel.randomize_va_space = 2' >> /etc/sysctl.d/99-hardening.conf  # допустимо: 2

# --- SYS-13 [FAIL/medium] ptrace_scope ограничен
# CIS 1.5.2: Ensure ptrace_scope is restricted
# MITRE ATT&CK: T1055, T1622
# Найдено: kernel.yama.ptrace_scope=0
# Задайте kernel.yama.ptrace_scope=1 (или выше).

# --- SYS-14 [FAIL/medium] Дампам ядра SUID-процессов запрещены
# CIS 1.5.3: Ensure core dumps are restricted
# MITRE ATT&CK: T1003
# Найдено: fs.suid_dumpable=2
# sysctl -w fs.suid_dumpable=0
# echo 'fs.suid_dumpable = 0' >> /etc/sysctl.d/99-hardening.conf  # допустимо: 0

# --- FW-01 [FAIL/high] Активен межсетевой экран
# CIS 4.1.3 / 4.2.9 / 4.3: Ensure a host-based firewall is enabled (ufw/nftables/iptables)
# MITRE ATT&CK: T1562.004, T1190
# Найдено: активный файрвол не обнаружен
# Включите ufw (ufw enable) либо настройте nftables/iptables с политикой по умолчанию deny.

# --- FW-02 [FAIL/medium] Политика файрвола по умолчанию — deny incoming
# CIS 4.1.7: Ensure ufw default deny firewall policy
# MITRE ATT&CK: T1562.004, T1190
# Найдено: ufw выключен
# ufw default deny incoming
# ufw enable

# --- UPD-01 [FAIL/high] Установлены обновления безопасности
# CIS 1.2.2.1: Ensure updates, patches, and additional security software are installed
# MITRE ATT&CK: T1190, T1203
# Найдено: ожидают обновления: 42, из них security: 12
# apt-get update
# apt-get upgrade --security или unattended-upgrades.

# --- UPD-02 [FAIL/medium] Включены автоматические обновления безопасности
# CIS 1.2.2.1 (доп.): Ensure unattended-upgrades is configured
# MITRE ATT&CK: T1190
# Найдено: unattended-upgrades не установлен
# apt-get install unattended-upgrades
# dpkg-reconfigure unattended-upgrades

# --- UPD-03 [FAIL/low] prelink не установлен
# CIS 1.5.4: Ensure prelink is not installed
# MITRE ATT&CK: T1574, T1036
# Найдено: установлен prelink
# apt-get purge prelink  # prelink ломает ASLR и целостность бинарников

# --- PKG-01 [FAIL/high] Клиент telnet не установлен
# CIS 2.2.4: Ensure telnet / telnet-client is not installed / not in use
# MITRE ATT&CK: T1021
# Найдено: установлен: telnet
# apt-get purge telnet telnet-client

# --- PKG-02 [FAIL/high] Клиент rsh не установлен
# CIS 2.2.2: Ensure rsh-client / rsh-redone-client is not installed / not in use
# MITRE ATT&CK: T1021
# Найдено: установлен: rsh-client
# apt-get purge rsh-client rsh-redone-client

# --- PKG-03 [FAIL/low] Клиент talk не установлен
# CIS 2.2.3: Ensure talk is not installed / not in use
# MITRE ATT&CK: T1021
# Найдено: установлен: talk
# apt-get purge talk

# --- PKG-04 [FAIL/medium] Клиент NIS не установлен
# CIS 2.2.1: Ensure nis / yp-tools / ypbind is not installed / not in use
# MITRE ATT&CK: T1557
# Найдено: установлен: nis
# apt-get purge nis yp-tools ypbind

# --- PKG-05 [FAIL/medium] Клиент ftp не установлен
# CIS 2.2.6: Ensure ftp is not installed / not in use
# MITRE ATT&CK: T1021
# Найдено: установлен: ftp
# apt-get purge ftp

# --- PKG-06 [FAIL/high] FTP/TFTP-сервер не установлен
# CIS 2.1.6: Ensure vsftpd / proftpd-basic / tftpd-hpa is not installed / not in use
# MITRE ATT&CK: T1021
# Найдено: установлен: vsftpd, tftpd-hpa
# apt-get purge vsftpd proftpd-basic tftpd-hpa

# --- PKG-07 [FAIL/medium] xinetd не установлен
# CIS 2.1.19: Ensure xinetd is not installed / not in use
# MITRE ATT&CK: T1543.002
# Найдено: установлен: xinetd
# apt-get purge xinetd

# --- PKG-08 [FAIL/high] TFTP-сервер не установлен
# CIS 2.1.16: Ensure tftpd / tftpd-hpa is not installed / not in use
# MITRE ATT&CK: T1021
# Найдено: установлен: tftpd-hpa
# apt-get purge tftpd tftpd-hpa

# --- PKG-09 [FAIL/low] Automatic Error Reporting (Apport) выключен
# CIS 1.5.5: Ensure Automatic Error Reporting is not enabled
# MITRE ATT&CK: T1562.001
# Найдено: apport enabled=1 service=active
# Установите enabled=0 в /etc/default/apport и остановите службу.

# --- PORT-01 [WARN/medium] Слушающие порты на 0.0.0.0 / ::
# CIS 2.1.22: Ensure only approved services are listening on a network interface
# MITRE ATT&CK: T1046, T1190
# Найдено: 0.0.0.0:22 (sshd), 0.0.0.0:21 (vsftpd), 0.0.0.0:23 (telnetd), 0.0.0.0:2375 (dockerd)
# Оставьте на 0.0.0.0 только необходимые службы, остальное привяжите к localhost или уберите.

# --- PORT-02 [FAIL/high] Нет опасных сетевых служб
# CIS 2.1.6 / 2.1.16 / 2.1.22: Ensure insecure network services are not listening
# MITRE ATT&CK: T1046, T1021, T1190
# Найдено: ftp 0.0.0.0:21 (vsftpd); telnet 0.0.0.0:23 (telnetd); docker-unencrypted 0.0.0.0:2375 (dockerd)
# Остановите и удалите небезопасные службы (telnet, ftp, rsh, tftp, открытый docker API и т.д.).

# --- LOG-01 [FAIL/high] Служба журналирования активна
# CIS 6.2.1.1.1: Ensure journald service is enabled and active
# MITRE ATT&CK: T1562.001, T1070.002
# Найдено: активного журналирования не видно (journald=inactive, rsyslog=inactive)
# Включите systemd-journald или rsyslog.

# --- LOG-02 [FAIL/medium] journald хранит логи на диске
# CIS 6.2.1.1.5: Ensure journald Storage is configured
# MITRE ATT&CK: T1070.002, T1562.006
# Найдено: Storage=volatile
# Задайте Storage=persistent в /etc/systemd/journald.conf.

# --- LOG-03 [FAIL/low] journald сжимает логи
# CIS 6.2.1.1.6: Ensure journald Compress is configured
# MITRE ATT&CK: T1562.006
# Найдено: Compress=no
# Задайте Compress=yes в /etc/systemd/journald.conf.

# --- LOG-04 [FAIL/medium] rsyslog установлен или journald используется
# CIS 6.2.1 / 6.2.2: Ensure a logging service is installed
# MITRE ATT&CK: T1562.001
# Найдено: не найден ни rsyslog, ни journald
# Установите rsyslog или используйте systemd-journald.

# --- LOG-05 [FAIL/medium] Каталог /var/log не world-writable
# CIS 6.2.2.1: Ensure access to all logfiles has been configured
# MITRE ATT&CK: T1070.002, T1222.002
# Найдено: /var/log режим 0777
# chmod 0755 /var/log  # без записи для other

# --- AUD-01 [FAIL/medium] auditd установлен
# CIS 6.3.1.1: Ensure auditd packages are installed
# MITRE ATT&CK: T1562.001, T1070
# Найдено: auditd не установлен
# apt-get install auditd audispd-plugins

# --- AUD-02 [FAIL/medium] Служба auditd включена и активна
# CIS 6.3.1.2: Ensure auditd service is enabled and active
# MITRE ATT&CK: T1562.001
# Найдено: auditd state=inactive enabled=disabled
# Установите и включите auditd: systemctl enable --now auditd

# --- AUD-03 [FAIL/medium] Правила auditd заданы
# CIS 6.3.3: Ensure auditd rules are configured
# MITRE ATT&CK: T1562.001, T1548.003
# Найдено: правил auditd не найдено
# Добавьте базовые правила в /etc/audit/rules.d/ и загрузите их.

# --- CRON-01 [FAIL/low] Служба cron включена
# CIS 2.4.1.1: Ensure cron daemon is enabled and active
# MITRE ATT&CK: T1053.003
# Найдено: демон cron установлен, но не активен
# systemctl enable --now cron

# --- CRON-02 [FAIL/medium] crontab ограничен через cron.allow
# CIS 2.4.1.8: Ensure crontab is restricted to authorized users
# MITRE ATT&CK: T1053.003
# Найдено: есть только /etc/cron.deny, нет /etc/cron.allow
# Создайте /etc/cron.allow со списком доверенных пользователей и правами 0600. При наличии allow файл deny не используется.

# --- CRON-03 [FAIL/low] at ограничен через at.allow
# CIS 2.4.2.1: Ensure at is restricted to authorized users
# MITRE ATT&CK: T1053.002
# Найдено: есть только /etc/at.deny
# Создайте /etc/at.allow с правами 0600.

# --- BAN-01 [FAIL/low] MOTD не раскрывает версию ОС
# CIS 1.6.1: Ensure message of the day is configured properly
# MITRE ATT&CK: T1592
# Найдено: /etc/motd: баннер раскрывает ОС или содержит escape-коды \m/\r/\s/\v
# Уберите данные об ОС и коды \m \r \s \v, оставьте предупреждение о доступе.

# --- BAN-02 [FAIL/low] Локальный баннер /etc/issue настроен
# CIS 1.6.2: Ensure local login warning banner is configured properly
# MITRE ATT&CK: T1592
# Найдено: /etc/issue: баннер раскрывает ОС или содержит escape-коды \m/\r/\s/\v
# Очистите /etc/issue от данных об ОС, задайте текст предупреждения.

# --- BAN-03 [FAIL/low] Удалённый баннер /etc/issue.net настроен
# CIS 1.6.3: Ensure remote login warning banner is configured properly
# MITRE ATT&CK: T1592
# Найдено: /etc/issue.net: баннер раскрывает ОС или содержит escape-коды \m/\r/\s/\v
# Очистите /etc/issue.net от данных об ОС.

# --- MAC-01 [FAIL/high] AppArmor или SELinux установлен
# CIS 1.3.1.1: Ensure AppArmor is installed
# MITRE ATT&CK: T1611, T1055
# Найдено: ни AppArmor, ни SELinux не найдены
# apt-get install apparmor apparmor-utils
# systemctl enable --now apparmor

# --- MAC-02 [FAIL/high] AppArmor/SELinux включён
# CIS 1.3.1.2: Ensure AppArmor is enabled in the bootloader configuration
# MITRE ATT&CK: T1562.001, T1611
# Найдено: в cmdline указано apparmor=0
# Уберите apparmor=0 из GRUB_CMDLINE_LINUX.

# --- MAC-03 [FAIL/medium] Профили AppArmor в enforce или complain
# CIS 1.3.1.3: Ensure all AppArmor Profiles are in enforce or complain mode
# MITRE ATT&CK: T1611
# Найдено: enforce=0 complain=0 unconfined_procs=0
# Загрузите профили AppArmor (aa-enforce /etc/apparmor.d/*).

# --- CORE-01 [FAIL/medium] Лимит core dump равен 0
# CIS 1.5.3: Ensure core dumps are restricted
# MITRE ATT&CK: T1003
# Найдено: /etc/security/limits.conf: * soft core unlimited
# Задайте '* hard core 0'.

# --- CORE-02 [FAIL/low] systemd не сохраняет core dump
# CIS 1.5.3: Ensure core dumps are restricted
# MITRE ATT&CK: T1003
# Найдено: Storage=external ProcessSizeMax=None
# Задайте Storage=none и ProcessSizeMax=0 в /etc/systemd/coredump.conf.

# --- NTP-01 [FAIL/medium] Синхронизация времени используется
# CIS 2.3.1.1: Ensure a single time synchronization daemon is in use
# MITRE ATT&CK: T1070.006, T1497
# Найдено: синхронизация времени не обнаружена
# Установите и включите chrony или systemd-timesyncd.

# --- NTP-02 [FAIL/low] Демон времени включён в автозагрузку
# CIS 2.3.3.3 / 2.3.2.2: Ensure chrony/systemd-timesyncd is enabled and running
# MITRE ATT&CK: T1070.006
# Найдено: chrony state=inactive enabled=unknown; systemd-timesyncd state=inactive enabled=unknown; ntp state=inactive enabled=unknown
# systemctl enable --now chrony  # либо systemd-timesyncd

# --- DOCK-01 [FAIL/high] Права на сокет Docker
# CIS CIS Docker 3.14 / 3.15: Ensure docker.sock is not world-accessible
# MITRE ATT&CK: T1609, T1610, T1611
# Найдено: /var/run/docker.sock 0777 root:docker
# chmod 0660 /var/run/docker.sock
# chown root:docker /var/run/docker.sock

# --- DOCK-02 [FAIL/critical] Демон Docker не слушает на 2375/tcp
# CIS CIS Docker 2.6: Ensure the Docker daemon is not listening on an unencrypted TCP socket
# MITRE ATT&CK: T1609, T1046
# Найдено: открыт незашифрованный Docker API: 0.0.0.0:2375
# Уберите -H tcp://0.0.0.0:2375. Если нужен удалённый API, используйте TLS на 2376 и ограничьте доступ.

# --- DOCK-03 [WARN/high] Состав группы docker
# CIS CIS Docker 1.2.1: Ensure only trusted users are in the docker group
# MITRE ATT&CK: T1548, T1611
# Найдено: члены группы docker (фактически root): alice, bob, ubuntu
# Оставьте в группе docker только доверенных администраторов.
