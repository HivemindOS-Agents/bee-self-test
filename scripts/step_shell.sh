#!/usr/bin/env bash
# The step shell of host-checks.yml's fixtures job (guard 431; 2 Dec 2026 dev update, rows 200 and 217): each step's
# script runs as GitHub's own `bash -e {0}` runs it, and the command that stops a step is named in a public annotation,
# with the check it belongs to, so a red run's annotations name the failing check id and never only "Process completed
# with exit code 1". A live check's own verdict is still live_gate.py's (it names every failing id itself); this covers
# a fixture, a self-test, a clone or a setup line that stops a step before any verdict.
#   defaults: run: shell: bash --noprofile --norc scripts/step_shell.sh {0}
set -eE  # as GitHub runs a step with no shell named: bash -e, no pipefail
step_failed() {
  local code=$1 cmd
  cmd=$(printf '%s' "$BASH_COMMAND" | tr '\n' ' ' | cut -c1-240)
  local id
  id=$(printf '%s' "$cmd" | grep -oE '(scripts|tests)/[A-Za-z0-9_.-]+\.(py|sh)|-p '"'"'test_[A-Za-z0-9_]+\.py'"'"'' | head -1 | sed "s/-p '//; s/'//")
  printf '::error title=failing check %s::%s: exit %s at: %s\n' "${id:-step}" "${id:-a step line}" "$code" "$cmd"
}
trap 'step_failed $?' ERR
# shellcheck disable=SC1090
. "$1"
