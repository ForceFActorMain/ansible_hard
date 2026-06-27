# Universal Linux Hardening Ansible

Проект предназначен для базового hardening Linux-серверов через Ansible.

Поддерживаемые семейства ОС:

- Debian family: Ubuntu, Debian, Astra Linux-подобные системы.
- RedHat family: RHEL, Rocky Linux, AlmaLinux, CentOS, Fedora.

Важное ограничение: это универсальный baseline по семействам дистрибутивов, а не магический playbook для любой Linux-системы в мире. На редких или сильно изменённых сборках могут потребоваться правки переменных пакетов и сервисов.

## Что делает playbook

- precheck: определение ОС и проверка базовых команд.
- baseline: сохранение состояния до hardening.
- updates: обновление пакетов и установка базовых утилит.
- users: проверка администратора и sudo.
- ssh_hardening: настройка SSH на отдельном порту.
- packages_minimize: удаление лишних пакетов и служб.
- firewall_iptables: безопасная настройка iptables.
- port_knocking: настройка knockd.
- fail2ban: защита SSH и веб-сервисов при наличии Nginx.
- mac: AppArmor для Debian-family, SELinux для RedHat-family.
- sysctl_hardening: настройки ядра и сетевого стека.
- disable_unused: отключение редких протоколов, ФС и usb-storage.
- audit_logging: auditd, rsyslog, sysstat/psacct.
- clamav: установка и запуск ClamAV, где поддерживается пакетами ОС.
- backup: резервная копия /etc, firewall-правил и списка пакетов.
- aide: контроль целостности файлов.
- banners: предупреждающие баннеры.
- postcheck: сохранение состояния после hardening.

## Быстрый запуск

1. Отредактировать `inventory.ini`.
2. Отредактировать `group_vars/all.yml`.
3. Проверить SSH-ключ, если `ssh_disable_password_auth: true`.
4. Выполнить:

```bash
ansible -i inventory.ini hardened -m ping -K
ansible-playbook -i inventory.ini site.yml --syntax-check
ansible-playbook -i inventory.ini site.yml --check -K
ansible-playbook -i inventory.ini site.yml -K
```

## Важные переменные

`group_vars/all.yml`:

```yaml
admin_user: msn
ssh_port: 2026
management_cidr: "192.168.122.0/24"
firewall_allow_management_ssh: true
```

Пока `firewall_allow_management_ssh: true`, SSH остаётся доступен из сети управления.

Для строгого режима с PortKnocking:

```bash
ansible-playbook -i inventory.ini finalize-portknocking.yml -K
```

После этого SSH открывается так:

```bash
knock -v <IP-сервера> 7000 8000 9000
ssh -p 2026 <user>@<IP-сервера>
```

Закрывается так:

```bash
knock -v <IP-сервера> 9000 8000 7000
```

## Проверка результата на сервере

```bash
sudo iptables -L INPUT -n -v --line-numbers
sudo ss -tulpn
sudo systemctl status ssh || sudo systemctl status sshd
sudo systemctl status fail2ban --no-pager
sudo aa-status || sestatus
sudo auditctl -l
sudo ls -lh /root/hardening-baseline
sudo ls -lh /root/hardening-after
sudo ls -lh /root/backups
```

## RedHat/Rocky/Alma/RHEL

Для некоторых пакетов вроде knockd, fail2ban и clamav может потребоваться EPEL. Роль `updates` пытается установить `epel-release` best-effort. Если пакет недоступен в твоём репозитории, включи EPEL вручную.

## Безопасность SSH

По умолчанию:

```yaml
ssh_disable_password_auth: true
```

Перед реальным запуском проверь доступ по ключу:

```bash
ssh -p 2026 -o PreferredAuthentications=publickey -o PasswordAuthentication=no msn@192.168.122.8 'whoami'
```

Если ключ не настроен:

```bash
ssh-copy-id -p 2026 msn@192.168.122.8
```

## После финализации

Если после `finalize-portknocking.yml` снова запустить `site.yml` с `firewall_allow_management_ssh: true`, постоянный SSH-доступ из сети управления вернётся. Для строгого режима поставь в `group_vars/all.yml`:

```yaml
firewall_allow_management_ssh: false
```
