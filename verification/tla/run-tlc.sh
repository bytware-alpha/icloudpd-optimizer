#!/usr/bin/env bash
# Model-check the per-asset delete lifecycle with TLC (user-space, no sudo).
#   run-tlc.sh            MC.cfg: safety invariants + liveness (3 assets, both lanes)
#   run-tlc.sh large      MCLarge.cfg: safety only (4 assets, 2 retries)
# Needs java on PATH (or JAVA=/path/to/java). Downloads tla2tools.jar once.
set -euo pipefail
cd "$(dirname "$0")"
JAVA="${JAVA:-java}"
JAR="${TLA2TOOLS_JAR:-${XDG_CACHE_HOME:-$HOME/.cache}/tla/tla2tools.jar}"
if [[ ! -s "$JAR" ]] || ! unzip -tq "$JAR" >/dev/null 2>&1; then
  mkdir -p "$(dirname "$JAR")"
  curl -fsSL -o "$JAR" https://github.com/tlaplus/tlaplus/releases/latest/download/tla2tools.jar
fi
model="${1:-MC}"; [[ "$model" == large ]] && model=MCLarge
out=$(mktemp -d)
"$JAVA" -XX:+UseParallelGC -Xmx${TLC_HEAP:-4g} -cp "$JAR" tlc2.TLC \
  -workers "${TLC_WORKERS:-auto}" -metadir "$out" -config "$model.cfg" "$model.tla" | tee "$out/tlc.log"
grep -q "Model checking completed. No error has been found." "$out/tlc.log"
