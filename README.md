# pq-agile-modules

> **UNAUDITED / RESEARCH ONLY.** This repository is an open-source research prototype and reference implementation for post-quantum hybrid smart account validation and crypto-agility. The contracts have **not** been audited and must **not** be deployed to Ethereum mainnet or used to custody real assets.

`pq-agile-modules` is an MIT-licensed smart-contract module library that gives any standard modular Ethereum smart account two capabilities using a single shared validator deployment:

1. **Cross-Family Hybrid Post-Quantum Validation (Dual-Lock AND)**: Every daily transaction and ERC-1271 signature must be authorized by **all** required signature slots (`2..4` slots) spanning at least **2 distinct cryptographic hardness assumption classes** (`ECC`, `LATTICE`, `HASH`) with at least **1 post-quantum class**.
2. **Crypto-Agile Hot-Swap Control Plane**: When a cryptographic family is compromised, a dedicated hash-based emergency key (`SLH-DSA-SHA2-128s`) can immediately freeze the broken slot and propose a timelocked replacement — without moving the account address or funds, without granting the emergency key fund-execution power, with independent `ownerNonce` / `emergencyNonce` separation so emergency spam cannot front-run owner recovery, and with a structural single-slot `UNCONFIRMED` cap that prevents an offline-owner takeover even if the emergency key is stolen.

The **exact same `HybridAgileValidator` contract** runs end-to-end on both:
- **Today (ERC-4337 / ERC-7579 Type 1)**: Works across heterogeneous ERC-7579 smart accounts (tested simultaneously on OpenZeppelin `AccountERC7579Hooked` and a standalone ERC-7579 wallet) with real NIST FIPS 204 ML-DSA-44, real NIST FIPS 205 SLH-DSA-SHA2-128s, Osaka EIP-7951 P-256 (`0x100`), and secp256k1 ECDSA.
- **2027 Hegotá (EIP-8141 / ERC-8286 Type 11)**: Includes a clean-room per-instance contract-dispatched ERC-8286 reference account (`ReferenceFrameAccount`), isolated frame-opcode wrappers (`FrameEnvLib` + 190 B `FrameEnvReal.yul` with immutable `self` guard), a Foundry frame emulator (`MockFrameEnv`), and end-to-end validation for EIP-8141 protocol verifiers (`0x81a1` secp256k1 + `0x81a3` leanSPHINCS).

---

## Architecture

```mermaid
flowchart LR
    subgraph Accounts["Host Smart Accounts"]
        W4337["Any ERC-7579 Account (Safe7579 / Kernel / Nexus / OZ)"]
        RFA["ReferenceFrameAccount (Per-Instance ERC-8286 Type 1 + Type 11)"]
    end

    subgraph Core["pq-agile-modules (MIT)"]
        HAV["HybridAgileValidator (Type 1 + Type 11 + Control Plane)"]
        POL["HybridPolicyLib (S2 Diversity and S6 Retirement)"]
        AD_ML["ERC7913MlDsa44Adapter (32 B Key Commitment)"]
        AD_SLH["ERC7913SlhDsa128sAdapter (FIPS 205 Wrapper)"]
        FE["FrameEnvLib (MockFrameEnv / FrameEnvReal.yul)"]
    end

    subgraph UpstreamMIT["MIT Cryptographic and Account Libraries"]
        OZ["OpenZeppelin v5.7.0 (AccountERC7579Hooked / SignatureChecker / P-256)"]
        ZKN["ZKNox ETHDILITHIUM (NIST ML-DSA-44)"]
        SKL["Skale slhdsa-solidity (NIST SLH-DSA-128s)"]
    end

    subgraph ProtocolCC0["CC0 Protocol Primitives"]
        EIP["EIP-8141 Protocol Verifiers (0x81a1 and 0x81a3)"]
    end

    W4337 --> HAV
    RFA --> HAV
    RFA --> OZ
    RFA --> FE
    HAV --> POL
    HAV --> OZ
    HAV --> AD_ML
    HAV --> AD_SLH
    HAV --> FE
    AD_ML --> ZKN
    AD_SLH --> SKL
    FE --> EIP
```

---

## Key Capabilities & Security Model

- **Strict Hybrid Enforcement (`S1`, `S2`)**: 2–4 unique slots, `>= 2` distinct assumption classes, `>= 1` PQ class (`LATTICE` or `HASH`), all slots `ACTIVE`, `emergencySigner` strictly distinct from all slot signers, and bare 20-byte EOAs rejected for all PQ slots and emergency keys. Any `FROZEN` or `UNCONFIRMED` slot halts daily ERC-4337, ERC-1271, and EIP-8141 execution.
- **Option-A `UNCONFIRMED` Emergency Cap (`S3`)**: The `HASH_SLHDSA` emergency key can only `freeze` and `proposeSwap`. Executing an emergency swap places the new slot into `UNCONFIRMED`, blocks any second swap (`UnconfirmedSwapExists`), and defers classical retirement until the owner calls `confirmSwap` — or lets the owner roll back via `revertSwap` using remaining original keys plus the preserved `previousSlot`.
- **Bounded Timelocks, Independent Nonces & Permanent Tombstones (`S4`, `S5`, `S6`, `S8`)**: Timelocks bounded to `[1 hours, 30 days]` (default `48 hours`), cancellable only by all original slots (including frozen slots). Independent `ownerNonce` and `emergencyNonce` prevent emergency `freeze`/`proposeSwap` calls from invalidating pending owner recovery signatures; `AuthKind` is bound into `ControlAction` and `Freeze`/`ProposeSwap` digests. Removing the last `ECC` slot (or installing a pure-PQ policy initially) permanently latches `classicalRetired = true`; `classicalRetired`, `policyEpoch`, `ownerNonce`, and `emergencyNonce` persist across `onUninstall` in ERC-7201 storage.
- **Frame Safety, Zero-Copy Validation & `STATICCALL` Isolation (`S7`, `S9`, `S10`)**: `ReferenceFrameAccount` enforces active `VERIFY` mode, `resolvedTarget == account`, SENDER-frame self-target & execution-mode checks, Type-4 hook integration, and never trusts `msg.sender == 0xaa`; `FrameEnvReal.yul` blocks direct calls to `approve` via an immutable `self` guard. All external verifier calls run strictly via bounded 32-byte assembly `STATICCALL`, and a zero-copy calldata slicer (`_trySliceSignatures`) rejects malformed ABI and memory bombs without reverting.

For the full adversary model, `S1`–`S10` line-by-line traceability matrix, operational caveats (including ERC-7562 non-compliance, EIP-8141 `MAX_VERIFY_GAS`, and the EIP-8141 `tx.sender`-only `SLOAD` public mempool rule), and stateful invariant fuzzing evidence, see [`docs/threat-model.md`](./docs/threat-model.md).

For exact cold-state gas numbers, EIP-7623 / EIP-7976 calldata floors, and L1 vs. L2 cost context, see [`docs/gas-benchmarks.md`](./docs/gas-benchmarks.md).

---

## Repository Layout

```text
pq-agile-modules/
├── src/
│   ├── frame/
│   │   ├── FrameConstants.sol          # Pinned EIP-8141 & ERC-8286 protocol constants
│   │   ├── FrameEnvLib.sol             # Isolated STATICCALL/CALL/DELEGATECALL wrappers
│   │   └── FrameEnvReal.yul            # 190 B standalone Yul adapter for Hegotá opcodes
│   ├── interfaces/
│   │   ├── IERC8286FrameAccount.sol    # IFrameValidator (Type 11) & IERC8286FrameAccount
│   │   ├── IFrameEnv.sol               # TXPARAM / FRAMEPARAM / HASCLAIM / APPROVE ABI
│   │   └── IHybridAgileValidator.sol   # Policy structs, enums, errors, events, control plane
│   ├── modules/
│   │   ├── HybridAgileValidator.sol    # Dual-target validator + EIP-712 control plane (23,989 B)
│   │   └── HybridPolicyLib.sol         # Pure S2 diversity, S6 retirement & uniqueness checks
│   ├── reference/
│   │   └── ReferenceFrameAccount.sol   # Per-instance ERC-8286 reference account (16,718 B)
│   └── verifiers/
│       ├── ERC7913MlDsa44Adapter.sol   # Non-reverting commitment-key NIST ML-DSA-44 adapter (1,470 B)
│       └── ERC7913SlhDsa128sAdapter.sol# Non-reverting NIST SLH-DSA-SHA2-128s adapter (1,258 B)
├── test/
│   ├── unit/                           # Policy, adapters, 4337/1271, control plane, FrameEnv, ERC-8286 S7
│   ├── integration/                    # Real-crypto 4337 S1-S5, 8141 S1-S5, multi-wallet compat
│   ├── invariant/                      # 256x64 (16,384 calls, 19 selectors) stateful invariant suite
│   ├── bench/                          # Reproducible cold-state gas & EIP-7623/7976 floor suite
│   ├── fixtures/                       # Committed NIST ML-DSA-44 & SLH-DSA-128s vectors (ffi = false)
│   └── mocks/                          # Clean-room MockFrameEnv, MockERC7579Wallet, test helpers
├── scripts/
│   ├── gen_fixtures.py                 # Offline deterministic NIST ML-DSA-44 / SLH-DSA-128s vector generator
│   └── package.json                    # Pinned @noble/post-quantum@0.8.0 & @noble/hashes@2.5.0 (dev-only)
├── docs/
│   ├── threat-model.md                 # Threat model, S1-S10 matrix, Option-A proof & caveats
│   ├── gas-benchmarks.md               # Live gas & calldata floor benchmarks + L1/L2 analysis
│   └── upstream/                       # 4 ready-to-submit upstream contribution drafts
├── LICENSES.md                         # Pinned dependency SHAs, MIT boundary & clean-room policy
└── foundry.toml                        # solc 0.8.30, evm_version = osaka, via_ir = true, isolate = true, ffi = false
```

---

## Quickstart

### Prerequisites

- [Foundry](https://book.getfoundry.sh/) (`forge 1.10.1+`)
- `solc 0.8.30` (auto-cached by Foundry under `~/.svm/0.8.30/solc-0.8.30`)

### Clone & Initialize Submodules

```bash
git clone https://github.com/mnbvcxzz1375/pq-agile-modules.git pq-agile-modules
cd pq-agile-modules
git submodule update --init --recursive
```

### Run Full Test Suite (Zero FFI)

```bash
forge test
```

All **11 test suites (109/109 tests)** — unit, real-crypto ERC-4337 integration, EIP-8141 integration, multi-wallet compatibility, stateful invariant fuzzing, and gas benchmarks — run deterministically with `ffi = false` and `isolate = true`.

### Reproduce Gas Benchmarks

```bash
forge test --match-path test/bench/GasBenchmarks.t.sol -vv
```

### Run Stateful Invariant Fuzzing Suite

```bash
forge test --match-path test/invariant/HybridAgileInvariant.t.sol -vv
```

### Check Contract Bytecode Sizes (EIP-170 / EIP-3860)

```bash
forge build --sizes
```

### Compile Standalone Hegotá Yul Adapter (`FrameEnvReal.yul`)

Foundry skips standalone Yul files (`foundry.toml`), so compile `FrameEnvReal.yul` directly with `solc 0.8.30`:

```bash
solc --strict-assembly --evm-version osaka --optimize --bin src/frame/FrameEnvReal.yul
```

*(If `solc` is not on your `PATH`, invoke Foundry's cached binary directly, e.g. `~/.svm/0.8.30/solc-0.8.30`.)*

---

## Pinned Ethereum Specification Commits

EIP-8141 and ERC-8286 are active drafts. All opcodes, parameter IDs, frame modes, approval masks, and interfaces in this repository are pinned to:

| Specification | Repository & Exact Pinned Commit | Commit Date |
|---|---|---|
| **EIP-8141** (Frame Transactions) | `ethereum/EIPs@2a8d5a46622e01fe04eb602965c33fdd1cc6d57f` | 2026-12-11 |
| **ERC-8286** (Modular Frame Accounts) | `ethereum/ERCs@30bfdf9cd3c6c31eb180dded09c2e162a2c248e2` | 2026-09-13 |

All EIP-8141 opcode touchpoints are isolated in `src/frame/` (`FrameConstants.sol`, `FrameEnvLib.sol`, `FrameEnvReal.yul`) to keep tracking future Hegotá spec revisions straightforward.

---

## Licensing & Clean-Room Compliance

- **Project License**: MIT ([`LICENSE`](./LICENSE)).
- **Strict `src/` MIT Boundary**: Production library code under `src/` imports **only** MIT-licensed dependencies at compile time (`@openzeppelin/contracts/` from `OpenZeppelin/openzeppelin-contracts` v5.7.0 and `pq-verifier-interface/` from `skalenetwork/pq-verifier-interface`). Upstream PQ verifier implementations (`ZKNoxHQ/ETHDILITHIUM` `perf/dot-kernels`, `skalenetwork/slhdsa-solidity` v0.1.0, both MIT) are invoked via runtime ABI addresses in `src/` and imported directly only by `test/`. `eth-infinitism/account-abstraction` v0.9.0 (`GPL-3.0-only`) is strictly **`test-only`** and is never imported by `src/`.
- **Clean-Room Policy**: Unlicensed third-party repositories are explicitly excluded; `FrameEnvLib`, `FrameEnvReal.yul`, `MockFrameEnv`, and `ReferenceFrameAccount` are implemented clean-room directly from EIP-8141 and ERC-8286.

See [`LICENSES.md`](./LICENSES.md) for the complete pinned SHA table, offline script dependencies, and verification notes.

---

## Upstream Contribution Drafts

This repository is structured to feed four standalone contributions back to Ethereum standards and ecosystem libraries:

1. **Ethereum Magicians (ERC-8286)**: [`docs/upstream/erc-8286-reference-post.md`](./docs/upstream/erc-8286-reference-post.md) — Clean-room MIT ERC-8286 reference account + dual-type validator + S7 attack suite + 5 concrete spec implementation observations.
2. **OpenZeppelin `community-contracts`**: [`docs/upstream/oz-community-issue.md`](./docs/upstream/oz-community-issue.md) — Proposal for cross-family hybrid validation + freeze/policyEpoch + capped emergency swap extending `ERC7579Multisig` patterns.
3. **ZKNox `ETHDILITHIUM`**: [`docs/upstream/zknox-erc7913-pr.md`](./docs/upstream/zknox-erc7913-pr.md) — PR pitch for `ERC7913MlDsa44Adapter` (32-byte `keccak256(expandedPk)` commitment key + non-reverting bounded-32 B `staticcall` wrapper catching `BadPubKeyBlob`).
4. **Ethereum Foundation Kohaku**: [`docs/upstream/kohaku-killswitch-note.md`](./docs/upstream/kohaku-killswitch-note.md) — Technical note on the SLH-DSA-128s emergency freeze + capped single-slot timelocked swap + `confirmSwap`/`revertSwap` killswitch design.
