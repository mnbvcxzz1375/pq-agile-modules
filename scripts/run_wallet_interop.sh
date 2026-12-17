#!/usr/bin/env bash
set -euo pipefail

# Runs live Anvil end-to-end interoperability across three pinned upstream ERC-7579 wallets:
#   - Rhinestone Safe7579 (MIT repo; some source SPDX headers GPL-3.0/LGPL-3.0-only) + Safe v1.4.1 (LGPL-3.0-only)
#   - Biconomy Nexus v1.2.1 (MIT) with K1Validator default & ERC-7579 module installation
#   - OpenZeppelin AccountERC7579 v5.7 (MIT)
# against canonical eth-infinitism EntryPoint v0.7.0 (GPL-3.0, test-only external harness; never imported in src/)
# sharing ONE deployed HybridAgileValidator instance with real ML-DSA-44 & SLH-DSA-128s verifiers.

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORK_DIR="${WALLETS_WORK_DIR:-/tmp/wallets-work}"
SAFE_DIR="${WORK_DIR}/safe7579"
NEXUS_DIR="${WORK_DIR}/nexus"
AA07_DIR="${WORK_DIR}/account-abstraction-v07"

# Exact pinned upstream commits for reproducible interop builds.
SAFE7579_PIN="1d7e41b2782b0a78b31df486c335debb4bf3b386"
NEXUS_PIN="9007ba1352e606575e32456512e25c41a9bf449c"
AA07_PIN="7af70c8993a6f42973f520ae0752386a5032abe7"
EXCESSIVELY_SAFE_CALL_PIN="81cd99ce3e69117d665d7601c330ea03b97acce0"
COMPOSABILITY_PIN="e22f8199dd48b9dbc04586d7334f11767d7b043d"
ERC7739_VALIDATOR_PIN="d1e38493f58f28e62e12e41773086a90e8f60840"

export PATH="${HOME}/.foundry/bin:${PATH}"

checkout_pinned() {
  local dir="$1"
  local url="$2"
  local pin="$3"
  if [ ! -d "${dir}/.git" ]; then
    mkdir -p "${dir}"
    git -C "${dir}" init -q
    git -C "${dir}" remote add origin "${url}"
  fi
  local cur
  cur="$(git -C "${dir}" rev-parse HEAD 2>/dev/null || true)"
  if [ "${cur}" != "${pin}" ]; then
    git -C "${dir}" fetch --depth 1 origin "${pin}"
    git -C "${dir}" checkout -q --detach FETCH_HEAD
  fi
  local actual
  actual="$(git -C "${dir}" rev-parse HEAD)"
  if [ "${actual}" != "${pin}" ]; then
    echo "ERROR: ${dir} HEAD (${actual}) != pinned (${pin})" >&2
    exit 1
  fi
}

mkdir -p "${WORK_DIR}"

# 1. Canonical eth-infinitism/account-abstraction@v0.7.0 (EntryPoint v0.7.0)
checkout_pinned "${AA07_DIR}" "https://github.com/eth-infinitism/account-abstraction.git" "${AA07_PIN}"
mkdir -p "${AA07_DIR}/node_modules/@openzeppelin"
ln -sfn "${REPO_ROOT}/lib/openzeppelin-contracts/contracts" "${AA07_DIR}/node_modules/@openzeppelin/contracts"
if [ ! -f "${AA07_DIR}/out/EntryPoint.sol/EntryPoint.json" ]; then
  (cd "${AA07_DIR}" && forge build contracts/core/EntryPoint.sol \
    --remappings "@openzeppelin/contracts/=node_modules/@openzeppelin/contracts/" \
    --use 0.8.30 --evm-version osaka --optimize --optimizer-runs 200)
fi

# 2. Rhinestone Safe7579 (pinned commit) + Safe v1.4.1
checkout_pinned "${SAFE_DIR}" "https://github.com/rhinestonewtf/safe7579.git" "${SAFE7579_PIN}"
if [ ! -d "${SAFE_DIR}/node_modules/@safe-global/safe-contracts" ]; then
  (cd "${SAFE_DIR}" && pnpm install --frozen-lockfile --ignore-scripts)
fi
mkdir -p "${SAFE_DIR}/node_modules/@openzeppelin"
ln -sfn "${REPO_ROOT}/lib/openzeppelin-contracts/contracts" "${SAFE_DIR}/node_modules/@openzeppelin/contracts"
if [ ! -f "${SAFE_DIR}/out/Safe7579.sol/Safe7579.json" ] || [ ! -f "${SAFE_DIR}/out/Safe7579Launchpad.sol/Safe7579Launchpad.json" ]; then
  (cd "${SAFE_DIR}" && forge build src/)
fi

# 3. Biconomy Nexus v1.2.1 (pinned commit + pinned deps + canonical EntryPoint v0.7.0 interfaces)
checkout_pinned "${NEXUS_DIR}" "https://github.com/bcnmy/nexus.git" "${NEXUS_PIN}"
mkdir -p "${NEXUS_DIR}/node_modules/@openzeppelin" "${NEXUS_DIR}/node_modules/@biconomy"
ln -sfn "${SAFE_DIR}/node_modules/solady" "${NEXUS_DIR}/node_modules/solady"
ln -sfn "${SAFE_DIR}/node_modules/@rhinestone/sentinellist" "${NEXUS_DIR}/node_modules/sentinellist"
ln -sfn "${SAFE_DIR}/node_modules/erc7579" "${NEXUS_DIR}/node_modules/erc7579"
ln -sfn "${AA07_DIR}" "${NEXUS_DIR}/node_modules/account-abstraction"
ln -sfn "${REPO_ROOT}/lib/openzeppelin-contracts/contracts" "${NEXUS_DIR}/node_modules/@openzeppelin/contracts"
checkout_pinned "${NEXUS_DIR}/node_modules/excessively-safe-call" "https://github.com/nomad-xyz/ExcessivelySafeCall.git" "${EXCESSIVELY_SAFE_CALL_PIN}"
checkout_pinned "${NEXUS_DIR}/node_modules/@biconomy/composability" "https://github.com/bcnmy/composability.git" "${COMPOSABILITY_PIN}"
checkout_pinned "${NEXUS_DIR}/node_modules/erc7739-validator-base" "https://github.com/erc7579/erc7739Validator.git" "${ERC7739_VALIDATOR_PIN}"

NEXUS_JSON="${NEXUS_DIR}/out/Nexus.sol/Nexus.json"
K1_JSON="${NEXUS_DIR}/out/K1Validator.sol/K1Validator.json"
NEEDS_NEXUS_BUILD=0
if [ ! -f "${NEXUS_JSON}" ] || [ ! -f "${K1_JSON}" ]; then
  NEEDS_NEXUS_BUILD=1
else
  NEXUS_SIZE="$(python3 -B -c 'import json, sys; d = json.load(open(sys.argv[1])); print(len(d["deployedBytecode"]["object"][2:]) // 2)' "${NEXUS_JSON}")"
  if [ "${NEXUS_SIZE}" -gt 24576 ]; then
    NEEDS_NEXUS_BUILD=1
  fi
fi

if [ "${NEEDS_NEXUS_BUILD}" -eq 1 ]; then
  (cd "${NEXUS_DIR}" && forge build \
    contracts/Nexus.sol \
    contracts/utils/NexusBootstrap.sol \
    contracts/factory/NexusAccountFactory.sol \
    contracts/modules/validators/K1Validator.sol \
    --remappings "excessively-safe-call/=node_modules/excessively-safe-call/src/" \
    --remappings "sentinellist/=node_modules/sentinellist/src/" \
    --remappings "erc7739Validator/=node_modules/erc7739-validator-base/src/" \
    --use 0.8.30 --evm-version osaka --via-ir --optimize --optimizer-runs 200 --force)
fi

if [ ! -d "${REPO_ROOT}/scripts/node_modules/@noble/post-quantum" ]; then
  npm install --prefix "${REPO_ROOT}/scripts" --no-package-lock
fi

# Ensure pq-agile-modules artifacts are freshly built.
(cd "${REPO_ROOT}" && forge build)

PYTHONDONTWRITEBYTECODE=1 \
  ENTRYPOINT_V07_JSON="${AA07_DIR}/out/EntryPoint.sol/EntryPoint.json" \
  SAFE7579_DIR="${SAFE_DIR}" \
  NEXUS_DIR="${NEXUS_DIR}" \
  python3 -B "${REPO_ROOT}/interop/wallets/run_anvil_interop.py"
