#!/usr/bin/env bash
# Reproduces the precision evaluation on the pinned repositories.
#
# Usage: evaluation/run.sh [workdir] [sectool flags...]
# Defaults: workdir /tmp/sectool-eval, flags -test=false
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
work="${1:-/tmp/sectool-eval}"
shift || true
if [ "$#" -eq 0 ]; then
  set -- -test=false
fi
flags=("$@")

out="$work/results"
mkdir -p "$work/repos" "$out"

(cd "$root" && GOTOOLCHAIN=local go build -o "$work/sectool" ./cmd/sectool)

repos=(
  "cobra|https://github.com/spf13/cobra.git|v1.10.2"
  "fzf|https://github.com/junegunn/fzf.git|v0.77.0"
  "gin|https://github.com/gin-gonic/gin.git|v1.10.1"
  "echo|https://github.com/labstack/echo.git|v4.13.4"
  "migrate|https://github.com/golang-migrate/migrate.git|v4.18.3"
  "goose|https://github.com/pressly/goose.git|v3.26.0"
  "lf|https://github.com/gokcehan/lf.git|r38"
)

total=0
for entry in "${repos[@]}"; do
  IFS='|' read -r name url ref <<<"$entry"
  dir="$work/repos/$name"
  if [ ! -d "$dir/.git" ]; then
    git clone -q --depth 1 --branch "$ref" "$url" "$dir"
  fi
  echo "== $name $ref"
  set +e
  (cd "$dir" && GOTOOLCHAIN=local timeout 300 "$work/sectool" "${flags[@]}" ./...) >"$out/$name.log" 2>&1
  code=$?
  set -e
  if [ "$code" -ne 0 ] && [ "$code" -ne 3 ]; then
    echo "sectool failed for $name (exit $code):" >&2
    cat "$out/$name.log" >&2
    exit 1
  fi
  n=$(grep -cE '^.+:[0-9]+:[0-9]+: ' "$out/$name.log" || true)
  total=$((total + n))
  echo "   $n findings (exit $code)"
done
echo "total findings: $total"
