#!/usr/bin/env bash
# Offline checks only: no inventory connection and no host policy changes.
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."
validation_tmp=$(mktemp -d)
trap 'rm -rf -- "$validation_tmp"' EXIT
export ANSIBLE_LOCAL_TEMP="$validation_tmp/ansible"
python3 -m unittest discover -s tests -v
yamllint .
for playbook in site.yml playbook/*.yml; do
    ansible-playbook "$playbook" --syntax-check -e host_targets=test_server_1
done
for script in scripts/*.sh; do
    bash -n "$script"
done
git diff --check
