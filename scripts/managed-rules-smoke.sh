#!/bin/sh
# Only runs test fixtures in temporary directories. No system proxy, TUN or external service.
set -eu
cd "$(dirname "$0")/.."
: "${NODAL_ROUTE_TEST_SING_BOX:?Set the absolute path to a trusted local sing-box binary}"
case "$NODAL_ROUTE_TEST_SING_BOX" in
    /*) ;;
    *) echo 'Expected an absolute sing-box path' >&2; exit 2 ;;
esac
test -x "$NODAL_ROUTE_TEST_SING_BOX"
command -v python3 >/dev/null
command -v openssl >/dev/null
cargo test --offline -p orchestrator --lib managed_rules -- --include-ignored --nocapture
cargo test --offline -p orchestrator --test managed_rules -- --include-ignored --nocapture
