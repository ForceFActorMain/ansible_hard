# Universal Linux Hardening Ansible

Проект предназначен для базового hardening Linux-серверов через Ansible. Создавал этот проект, опираясь на материал из книги Александра Чайкина "Практическая безопаснсть ОС". Применили только те технолгии в которых разобрался. 

Поддерживаемые семейства ОС:

- Debian family: Ubuntu, Debian, Astra Linux-подобные системы.
- RedHat family: RHEL, Rocky Linux, AlmaLinux, CentOS, Fedora.

Тесты проводились на ОС Rocky 9 и Debian 12 при помощи Vagrant, а также на ОС Ubuntu live server 24.04 и  Alma 10 при помощи Virt-Manager.
В связи с некоторыми особенностями Vagrant, пришлось развернуть доп лабу.

## Что делает playbook

- precheck: определение ОС и проверка базовых команд.
- baseline: сохранение состояния до hardening.
- updates: обновление пакетов и установка базовых утилит.
- users: проверка администратора и sudo.
- ssh_hardening: настройка SSH.
- packages_minimize: удаление лишних пакетов и служб.
- firewall_iptables: безопасная настройка iptables.
- port_knocking: настройка knockd.
- nginx: установка веб-сервера и его запуск без доп конфигурации.
- fail2ban: защита SSH и веб-сервисов.
- mac: AppArmor для Debian-family, SELinux для RedHat-family.
- sysctl_hardening: настройки ядра и сетевого стека.
- disable_unused: отключение редких протоколов, ФС и usb-storage.
- audit_logging: auditd, rsyslog, sysstat/psacct.
- clamav: установка и запуск ClamAV, где поддерживается пакетами ОС.
- backup: резервная копия /etc, firewall-правил и списка пакетов.
- aide: контроль целостности файлов.
- banners: предупреждающие баннеры.
- postcheck: сохранение состояния после hardening.

Первый запуск: 
```bash
ansible test_server_1 -m ping -K
ansible-playbook site.yml --syntax-check -e host_targets=test_server_1
ansible-playbook site.yml --check -K -e host_targets=test_server_1
ansible-playbook site.yml -K -e host_targets=test_server_1
ansible-playbook site.yml -e host_targets=test_server_1
```
Для строгого режима SSH:
```bash
ansible-playbook finalize-ssh-port.yml -K
```

Для строгого режима ядра ОС:
```bash
ansible-playbook finalize-kernel-lockdown.yml -K
```
после выполнения этой конфигурации будет невозможно установить сторонее ПО

## RedHat/Rocky/Alma/RHEL

Для некоторых пакетов вроде knockd, fail2ban и clamav может потребоваться EPEL. Роль `updates` пытается установить `epel-release` best-effort.

## Безопасность SSH

Перед реальным запуском проверь доступ по ключу:
```bash
ssh -p 2026 -o PreferredAuthentications=publickey -o PasswordAuthentication=no {name}@{IP} 'whoami'
```

Если ключ не настроен:
```bash
ssh-copy-id -p 2026 {name}@{IP}
```
