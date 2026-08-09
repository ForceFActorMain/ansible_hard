#!/usr/bin/env bash
set -euo pipefail

echo "=== iptables INPUT ==="
sudo iptables -L INPUT -n -v --line-numbers || true

echo "=== nftables ==="
sudo nft list ruleset || true

echo "=== listening ports ==="
sudo ss -tulpn || true

echo "=== ssh service ==="
sudo systemctl status ssh --no-pager || sudo systemctl status sshd --no-pager || true

echo "=== fail2ban ==="
sudo fail2ban-client status || true

echo "=== MAC ==="
sudo aa-status || sudo sestatus || true

echo "=== audit rules ==="
sudo auditctl -l || true

echo "=== reports ==="
sudo ls -lh /root/hardening-baseline || true
sudo ls -lh /root/hardening-after || true
sudo ls -lh /root/backups || true
