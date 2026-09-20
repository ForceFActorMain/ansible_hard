#!/usr/bin/env bash
set -euo pipefail
# Returns nonzero for failed checks; evidence remains available in JSON and journal.
sudo /usr/local/sbin/hardeningctl health
