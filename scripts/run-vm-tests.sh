#!/usr/bin/env bash
# Explicit lab invocation only. Takes normal ansible-playbook arguments, including -K.
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."
ansible-playbook playbook/lab-preflight.yml "$@"
ansible-playbook site.yml "$@"
ansible-playbook site.yml "$@"
ansible-playbook playbook/lab-reboot.yml "$@"
ansible-playbook playbook/lab-checks.yml "$@"
ansible-playbook playbook/lab-rollback.yml "$@"
# Network test has separate probe inventory requirements; run explicitly afterwards.
