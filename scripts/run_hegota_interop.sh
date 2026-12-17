#!/usr/bin/env bash
set -euo pipefail

# Runs real go-ethereum@hegota-devnet-0 EIP-8141 & public framepool end-to-end interop tests
# against freshly compiled FrameEnvReal.yul, HybridAgileValidator, ReferenceFrameAccount,
# and EmbeddedHybridFrameAccount.

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
GETH_DIR="${HEGOTA_GETH_DIR:-/tmp/hegota-work/go-ethereum}"
GETH_BRANCH="hegota-devnet-0"
GETH_PINNED_COMMIT="7ef6550909252655cb12c437712302d7884c2861"

export PATH="${HOME}/.foundry/bin:${PATH}"

if [ ! -d "${GETH_DIR}/.git" ]; then
  mkdir -p "${GETH_DIR}"
  git -C "${GETH_DIR}" init -q
  git -C "${GETH_DIR}" remote add origin https://github.com/ethereum/go-ethereum.git
fi

CURRENT_COMMIT="$(git -C "${GETH_DIR}" rev-parse HEAD 2>/dev/null || true)"
if [ "${CURRENT_COMMIT}" != "${GETH_PINNED_COMMIT}" ]; then
  git -C "${GETH_DIR}" fetch --depth 1 origin "${GETH_PINNED_COMMIT}"
  git -C "${GETH_DIR}" checkout -q --detach FETCH_HEAD
fi

ACTUAL_COMMIT="$(git -C "${GETH_DIR}" rev-parse HEAD)"
if [ "${ACTUAL_COMMIT}" != "${GETH_PINNED_COMMIT}" ] && [ "${ALLOW_UNPINNED_GETH:-0}" != "1" ]; then
  echo "ERROR: go-ethereum HEAD (${ACTUAL_COMMIT}) != pinned (${GETH_PINNED_COMMIT})" >&2
  exit 1
fi
echo "Using go-ethereum@${GETH_BRANCH} pinned commit: ${ACTUAL_COMMIT}"

# Ensure Foundry artifacts exist and are up to date.
(cd "${REPO_ROOT}" && forge build)

WORK_DIR="$(mktemp -d)"
trap 'rm -rf "${WORK_DIR}"' EXIT

cat > "${WORK_DIR}/go.work" <<EOF
go 1.25.0

use "${REPO_ROOT}/interop/hegota"

replace github.com/ethereum/go-ethereum => "${GETH_DIR}"
EOF

echo "Running real go-ethereum@hegota-devnet-0 interop tests..."
(cd "${REPO_ROOT}/interop/hegota" && GOWORK="${WORK_DIR}/go.work" go test -v -count=1 ./...)
