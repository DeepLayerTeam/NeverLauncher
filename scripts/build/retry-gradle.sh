#!/usr/bin/env bash
# Retry real Gradle builds only for explicitly diagnosed transient HTTP errors.
set -euo pipefail
log="$(mktemp)"
trap 'rm -f "$log"' EXIT
for attempt in 1 2 3; do
  if gradle "$@" 2>&1 | tee "$log"; then
    exit 0
  else
    statuses=("${PIPESTATUS[@]}")
  fi
  # Do not retry if tee failed, or if Gradle did not report a transient HTTP response.
  if (( statuses[1] != 0 )); then exit "${statuses[1]}"; fi
  if (( attempt == 3 )) || ! grep -Eq 'Received status code (429|502|503|504) from server' "$log"; then
    exit "${statuses[0]}"
  fi
  printf '[Launcher] Временная ошибка HTTP при сборке Gradle, повтор %d/3\n' "$((attempt+1))" >&2
  sleep "$((attempt*30))"
done
