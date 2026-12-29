#!/usr/bin/env bash
# Runs the checks of .github/workflows/tests.yml. Usage: scripts/check.sh [lint|test|vuln|dashboard]...
# Without arguments: lint, test, vuln, and dashboard if it differs from CHECK_BASE (default origin/development).
# The linter reports only lines that differ from CHECK_BASE.
set -euo pipefail
cd "$(dirname "$0")/.."

GOLANGCI_LINT=github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v2.16.0
GOVULNCHECK=golang.org/x/vuln/cmd/govulncheck@v1.8.0
base="${CHECK_BASE:-origin/development}"

mongo=""
trap '[ -z "$mongo" ] || docker rm -f "$mongo" >/dev/null' EXIT

require_base() {
  git rev-parse --verify --quiet "$base^{commit}" >/dev/null || { echo "CHECK_BASE $base does not exist, fetch it first" >&2; exit 1; }
}

lint() {
  require_base
  local unformatted
  unformatted=$(git ls-files -z --cached --others --exclude-standard '*.go' |
    while IFS= read -r -d '' f; do [ ! -f "$f" ] || printf '%s\0' "$f"; done | xargs -0 gofmt -l)
  [ -z "$unformatted" ] || { printf 'Run gofmt -w on:\n%s\n' "$unformatted"; return 1; }
  go vet ./...
  CGO_ENABLED=0 go run "$GOLANGCI_LINT" run --new-from-merge-base="$base" ./...
}

start_mongo() {
  mongo=$(docker run -d --rm -p 127.0.0.1::27017 "${MONGO_IMAGE:-mongo:8.0}")
  local i
  for i in {1..60}; do
    docker exec "$mongo" mongosh --quiet --eval 'db.runCommand({ping: 1})' >/dev/null 2>&1 && break
    [ "$i" -lt 60 ] || { echo "MongoDB did not start" >&2; return 1; }
    sleep 0.5
  done
  export MONGODB_URL_TESTS="mongodb://$(docker port "$mongo" 27017/tcp | head -1)/cb_faynosync_db_tests"
}

# From a `go test -v` log: the output of failed tests, build errors and panics.
show_failures() {
  awk '
    /^=== RUN +[^\/]+$/ { block = "" }
    { block = block $0 "\n" }
    /^--- FAIL/ { printf "%s", block; subtests = 1; next }
    subtests && /^ +--- / { print; next }
    { subtests = 0 }
    /^(panic:|# )/ { rest = 25 }
    /^(---|ok|FAIL|=== RUN)/ { rest = 0 }
    rest-- > 0 || /^FAIL\t/ { print }
  ' "$1" | head -200
}

run_tests() {
  [ -n "${MONGODB_URL_TESTS:-}" ] || start_mongo
  local log
  log=$(mktemp)
  if ! go test ./server/... ./mongod/... -race -v >"$log" 2>&1; then
    show_failures "$log" || true # head closes the pipe on long output
    echo "Full log: $log"
    return 1
  fi
  .github/scripts/check-skipped-tests.sh "$log"
  rm -f "$log"
}

vuln() {
  go run "$GOVULNCHECK" ./...
}

dashboard() (
  cd dashboard
  yarn install --frozen-lockfile
  yarn lint
  yarn test
  yarn build
)

steps=("$@")
if [ $# -eq 0 ]; then
  require_base
  steps=(lint test vuln)
  [ -z "$(git diff --name-only "$(git merge-base "$base" HEAD)" -- dashboard; git ls-files --others --exclude-standard dashboard)" ] || steps+=(dashboard)
fi
for step in "${steps[@]}"; do
  echo "== $step"
  case "$step" in
    lint) lint ;;
    test) run_tests ;;
    vuln) vuln ;;
    dashboard) dashboard ;;
    *) echo "unknown check: $step" >&2; exit 2 ;;
  esac
done
echo "== ok: ${steps[*]}"
