# pq-agile-modules

> **UNAUDITED / RESEARCH ONLY.** This repository is an open-source research prototype and reference implementation for post-quantum hybrid smart account validation and crypto-agility. The contracts have **not** been audited and must **not** be deployed to Ethereum mainnet or used to custody real assets.

`pq-agile-modules` is an MIT-licensed smart-contract module library that gives Ethereum smart accounts two capabilities:

1. **Cross-Family Hybrid Post-Quantum Validation (Dual-Lock AND)**: Every daily transaction and ERC-1271 signature must be authorized by **all** required signature slots (`2..4` slots) spanning at least **2 distinct cryptographic hardness assumption classes** (`ECC`, `LATTICE`, `HASH`) with at least **1 post-quantum class**, with optional on-chain cryptographic family attestation via `VerifierFamilyRegistry`.
2. **Crypto-Agile Hot-Swap Control Plane**: When a cryptographic family is compromised, a dedicated hash-based emergency key (`SLH-DSA-SHA2-128s`) can immediately freeze the broken slot and propose a timelocked replacement — without moving the account address or funds, without granting the emergency key fund-execution power, with independent `ownerNonce` / `emergencyNonce` separation so emergency spam cannot front-run owner recovery, and with a structural single-slot `UNCONFIRMED` cap that prevents an offline-owner takeover even if the emergency key is stolen.

The repository ships **both** architectures and validates them end-to-end against real upstream wallets and a real Hegotá devnet client:
- **Today (ERC-4337 / ERC-7579 Type 1)**: One shared `HybridAgileValidator` (`19,635 B` runtime, `4,941 B` EIP-170 margin) interoperates simultaneously across **real upstream Rhinestone Safe7579 + Safe v1.4.1**, **Biconomy Nexus v1.2.1**, and **OpenZeppelin `AccountERC7579` v5.7** against canonical EntryPoint v0.7.0 / v0.9.0 with real NIST FIPS 204 ML-DSA-44, real NIST FIPS 205 SLH-DSA-SHA2-128s, Osaka EIP-7951 P-256 (`0x100`), and secp256k1 ECDSA.
- **2027 Hegotá (EIP-8141 / ERC-8286 Type 11 & Public `framepool`)**: Tested end-to-end on real **`ethereum/go-ethereum@hegota-devnet-0`** (`7ef655090925`) with real `FrameEnvReal.yul` (`190 B`), real secp256k1 (`0x81a1`), and real leanSPHINCS (`0x81a3`) PROOF frames:
  - **Modular ERC-8286 path** (`ReferenceFrameAccount` + external singleton `HybridAgileValidator`): `41,225` VERIFY gas (`65,625 <= 100,000` prefix gas), consensus-valid (rejected by strict public `framepool` due to EIP-8141's `tx.sender`-only `SLOAD` rule).
  - **Public-mempool-compatible embedded path** (`EmbeddedHybridFrameAccount`, `23,656 B` runtime): stores the full S1–S10 policy in packed ERC-7201 storage inside `tx.sender`, executes VERIFY in **`27,206` gas** (`51,606 <= 100,000` prefix gas; `56,697 <= 100,000` with canonical `EXPIRY` + 2 `SENDER` frames), and is **admitted with `err == nil` by real `go-ethereum@hegota-devnet-0` `framepool.Add`**.

---

## Architecture

```mermaid
flowchart LR
    subgraph Accounts["Host Smart Accounts"]
        W4337["Upstream ERC-7579 Accounts (Safe7579 / Nexus / OZ AccountERC7579)"]
        RFA["ReferenceFrameAccount (Modular ERC-8286 Type 1 + Type 11)"]
        EFA["EmbeddedHybridFrameAccount (EIP-8141 Public FramePool Account)"]
    end

    subgraph Core["pq-agile-modules (MIT)"]
        HAV["HybridAgileValidator (Type 1 + Type 11 + Control Plane)"]
        POL["HybridPolicyLib and HybridSigLib (S2 / S6 / S9 / S10)"]
        REG["VerifierFamilyRegistry (Optional On-Chain Family Attestation)"]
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
    EFA --> POL
    EFA --> REG
    EFA --> FE
    HAV --> POL
    HAV --> REG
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

- **Strict Hybrid Enforcement (`S1`, `S2`)**: 2–4 unique slots, `>= 2` distinct assumption classes, `>= 1` PQ class (`LATTICE` or `HASH`), all slots `ACTIVE`, `emergencySigner` strictly distinct from all slot signers, and codeless or EIP-7702 delegated EOAs rejected for all PQ signers/verifiers (both 20 B and `>20 B` ERC-7913), emergency keys, and PQ custom `frameVerifier`s. Any `FROZEN` or `UNCONFIRMED` slot halts daily ERC-4337, ERC-1271, and EIP-8141 execution.
- **Optional On-Chain Family Attestation (`VerifierFamilyRegistry`)**: Accounts can opt into strict verifier-family attestation (`setVerifierRegistry`) against an append-only (with permanent revocation) `IVerifierFamilyRegistry`, preventing mislabeled classical verifiers from being installed into PQ slots or emergency keys while preserving migration off revoked verifiers without deadlock.
- **Option-A `UNCONFIRMED` Emergency Cap (`S3`)**: The `HASH_SLHDSA` emergency key can only `freeze` and `proposeSwap`. Executing an emergency swap places the new slot into `UNCONFIRMED`, blocks any second swap (`UnconfirmedSwapExists`), and defers classical retirement until the owner calls `confirmSwap` — or lets the owner roll back via `revertSwap` using remaining original keys plus the preserved `previousSlot`.
- **Bounded Timelocks, Independent Nonces & Permanent Tombstones (`S4`, `S5`, `S6`, `S8`)**: Timelocks bounded to `[1 hours, 30 days]` (default `48 hours`), cancellable only by all original slots (including frozen slots). Independent `ownerNonce` and `emergencyNonce` prevent emergency `freeze`/`proposeSwap` calls from invalidating pending owner recovery signatures; `AuthKind` is bound into `ControlAction` and `Freeze`/`ProposeSwap` digests. Removing the last `ECC` slot (or installing a pure-PQ policy initially) permanently latches `classicalRetired = true`; `classicalRetired`, `policyEpoch`, `ownerNonce`, and `emergencyNonce` persist across `onUninstall` in ERC-7201 storage.
- **Frame Safety, Zero-Copy Validation & `STATICCALL` Isolation (`S7`, `S9`, `S10`)**: `ReferenceFrameAccount` and `EmbeddedHybridFrameAccount` enforce active `VERIFY` mode, `resolvedTarget == txSender == account`, SENDER-frame self-target & execution-mode checks, and never trust `msg.sender == 0xaa`; `FrameEnvReal.yul` blocks direct calls to `approve` via an immutable `self` guard. All external verifier and registry calls run strictly via bounded 32-byte assembly `STATICCALL`, and a zero-copy calldata slicer (`HybridSigLib.trySliceSignatures`) rejects malformed ABI and memory bombs without reverting.

For the full adversary model, `S1`–`S10` line-by-line traceability matrix, operational caveats (including ERC-7562 non-compliance and EIP-8141 modular vs. embedded public mempool tradeoffs), and stateful invariant fuzzing evidence, see [`docs/threat-model.md`](./docs/threat-model.md).

For exact cold-state gas numbers, real `go-ethereum@hegota-devnet-0` measurements, EIP-7623 / EIP-7976 calldata floors, split compiler profile bytecode sizes, and L1 vs. L2 cost context, see [`docs/gas-benchmarks.md`](./docs/gas-benchmarks.md).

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
│   │   ├── IHybridAgileValidator.sol   # Policy structs, enums, errors, events, control plane
│   │   └── IVerifierFamilyRegistry.sol # Optional verifier -> AlgoFamily attestation interface
│   ├── modules/
│   │   ├── HybridAgileValidator.sol    # Dual-target validator + EIP-712 control plane (19,635 B)
│   │   ├── HybridPolicyLib.sol         # Pure S2 diversity, S6 retirement & uniqueness checks
│   │   └── HybridSigLib.sol            # Shared S9/S10 zero-copy slicer, STATICCALL & registry checks
│   ├── reference/
│   │   ├── ReferenceFrameAccount.sol   # Per-instance modular ERC-8286 account (11,389 B)
│   │   └── EmbeddedHybridFrameAccount.sol # EIP-8141 public-framepool hybrid account (23,656 B)
│   └── verifiers/
│       ├── ERC7913MlDsa44Adapter.sol   # Canonical non-reverting NIST ML-DSA-44 adapter (1,312 B)
│       ├── ERC7913SlhDsa128sAdapter.sol# Non-reverting NIST SLH-DSA-SHA2-128s adapter (800 B)
│       └── VerifierFamilyRegistry.sol  # Append-only + revocable verifier-family registry (1,336 B)
├── test/
│   ├── unit/                           # Policy, adapters, registry, 4337/1271, control plane, 8141 accounts
│   ├── integration/                    # Real-crypto 4337 S1-S5, 8141 S1-S5, 3-wallet compat
│   ├── invariant/                      # 256x64 (16,384 calls, 19 selectors) stateful invariant suite
│   ├── bench/                          # Reproducible cold-state gas & EIP-7623/7976 floor suite
│   ├── fixtures/                       # Committed NIST ML-DSA-44 & SLH-DSA-128s vectors (ffi = false)
│   └── mocks/                          # Clean-room MockFrameEnv, MockERC7579Wallet, PlainOZAccountERC7579
├── interop/
│   ├── hegota/                         # Real go-ethereum@hegota-devnet-0 EVM & public framepool Go tests
│   └── wallets/                        # Live Anvil interop (Safe7579 + Biconomy Nexus + OZ AccountERC7579)
├── scripts/
│   ├── gen_fixtures.py                 # Offline deterministic NIST ML-DSA-44 / SLH-DSA-128s vector generator
│   ├── run_hegota_interop.sh           # Runs real pinned go-ethereum@hegota-devnet-0 interop suite
│   ├── run_wallet_interop.sh           # Runs live Anvil 3-wallet upstream ERC-7579 interop suite
│   └── package.json                    # Pinned @noble/post-quantum@0.8.0 & @noble/hashes@2.5.0 (dev-only)
├── .github/workflows/ci.yml            # CI: fmt, lint, EIP-170/3860 sizes, Yul, MIT guard, Foundry, Hegotá interop
├── docs/
│   ├── threat-model.md                 # Threat model, S1-S10 matrix, Option-A proof & caveats
│   ├── gas-benchmarks.md               # Live gas, real Hegotá & calldata floor benchmarks + L1/L2 analysis
│   └── upstream/                       # 4 ready-to-submit upstream contribution drafts
├── LICENSES.md                         # Pinned dependency SHAs, MIT boundary & clean-room policy
└── foundry.toml                        # Split compiler profiles: src/** @ 200 runs, PQ verifiers @ 1,000,000 runs
```

---

## Quickstart

### Prerequisites

- [Foundry](https://book.getfoundry.sh/) (`forge 1.10.1+`)
- `solc 0.8.30` (auto-cached by Foundry under `~/.local/share/svm/0.8.30/solc-0.8.30` or `~/.svm/0.8.30/solc-0.8.30`)
- Optional (for external interop suites): Go `1.25+` (for `run_hegota_interop.sh`), Node.js `22+`, `pnpm`, and Python `3.12+` (for `run_wallet_interop.sh`)

### Clone & Initialize Submodules

```bash
git clone https://github.com/mnbvcxzz1375/pq-agile-modules.git pq-agile-modules
cd pq-agile-modules
git submodule update --init --recursive
```

### Run Full Foundry Test Suite (Zero FFI)

```bash
forge test --summary
```

All **13 test suites (136/136 tests** via `forge test --list --json`: 131 unit/integration/benchmark tests + 5 stateful invariants) — unit, verifier registry, embedded account, real-crypto ERC-4337 integration, EIP-8141 integration, 3-wallet compatibility, stateful invariant fuzzing, and gas benchmarks — run deterministically with `ffi = false` and `isolate = true`.

### Run Real `go-ethereum@hegota-devnet-0` EIP-8141 Interop & Public `framepool` Tests

```bash
./scripts/run_hegota_interop.sh
```

Checks out pinned `ethereum/go-ethereum@hegota-devnet-0` (`7ef6550909252655cb12c437712302d7884c2861`) into `/tmp`, compiles real `FrameEnvReal.yul`, and executes all **8 Go tests** verifying real `0x81a1` + `0x81a3` PROOF frames, consensus execution of `ReferenceFrameAccount + HybridAgileValidator`, public `framepool` rejection of external singleton `SLOAD`, and **public `framepool` admission (`err == nil`, `TxStatusPending`) + E2E execution of `EmbeddedHybridFrameAccount`** (including canonical `EXPIRY` + multi-`SENDER` frames).

### Run Real Upstream 3-Wallet Live Anvil Interop (Safe7579 + Biconomy Nexus + OZ)

```bash
./scripts/run_wallet_interop.sh
```

Deploys pinned upstream Rhinestone Safe7579 + Safe v1.4.1, Biconomy Nexus v1.2.1, and OpenZeppelin `AccountERC7579` v5.7 on live Anvil Osaka against canonical EntryPoint v0.7.0, installs ONE shared `HybridAgileValidator`, and runs real dynamically signed ML-DSA-44 + SLH-DSA-128s `handleOps` bundles, ERC-1271 checks, emergency freeze, and timelocked swap/confirm flows.

### Reproduce Gas Benchmarks & Contract Bytecode Sizes

```bash
forge test --match-path test/bench/GasBenchmarks.t.sol -vv
forge build --sizes
```

### Compile Standalone Hegotá Yul Adapter (`FrameEnvReal.yul`)

```bash
solc --strict-assembly --evm-version osaka --optimize --bin src/frame/FrameEnvReal.yul
```

*(If `solc` is not on your `PATH`, invoke Foundry's cached binary directly, e.g. `~/.local/share/svm/0.8.30/solc-0.8.30` or `~/.svm/0.8.30/solc-0.8.30`.)*

---

## Pinned Ethereum Specification Commits

EIP-8141 and ERC-8286 are active drafts. All opcodes, parameter IDs, frame modes, approval masks, and interfaces in this repository are pinned to:

| Specification | Repository & Exact Pinned Commit | Commit Date |
|---|---|---|
| **EIP-8141** (Frame Transactions) | `ethereum/EIPs@2a8d5a46622e01fe04eb602965c33fdd1cc6d57f` | 2026-12-11 |
| **ERC-8286** (Modular Frame Accounts) | `ethereum/ERCs@30bfdf9cd3c6c31eb180dded09c2e162a2c248e2` | 2026-09-13 |
| **Hegotá Reference Client** | `ethereum/go-ethereum@7ef6550909252655cb12c437712302d7884c2861` (`hegota-devnet-0`) | — |

All EIP-8141 opcode touchpoints are isolated in `src/frame/` (`FrameConstants.sol`, `FrameEnvLib.sol`, `FrameEnvReal.yul`) to keep tracking future Hegotá spec revisions straightforward.

---

## Licensing & Clean-Room Compliance

- **Project License**: MIT ([`LICENSE`](./LICENSE)).
- **Strict `src/` MIT Boundary**: Production library code under `src/` imports **only** MIT-licensed dependencies at compile time (`@openzeppelin/contracts/` from `OpenZeppelin/openzeppelin-contracts` v5.7.0 and `pq-verifier-interface/` from `skalenetwork/pq-verifier-interface`). Upstream PQ verifier implementations (`ZKNoxHQ/ETHDILITHIUM` `perf/dot-kernels`, `skalenetwork/slhdsa-solidity` v0.1.0, both MIT) are invoked via runtime ABI addresses in `src/` and deployed from compiled artifacts in `test/`. `eth-infinitism/account-abstraction` (`GPL-3.0-only`) and all external `/tmp` interop harnesses (`go-ethereum`, `Safe7579`/`Safe v1.4.1`, `Nexus`, `EntryPoint v0.7.0`) are strictly **test/interop-only** and are never imported by `src/`.
- **Clean-Room Policy**: Unlicensed third-party repositories are explicitly excluded; `FrameEnvLib`, `FrameEnvReal.yul`, `MockFrameEnv`, `ReferenceFrameAccount`, and `EmbeddedHybridFrameAccount` are implemented clean-room directly from EIP-8141 and ERC-8286.

See [`LICENSES.md`](./LICENSES.md) for the complete pinned SHA table, external interop harnesses, offline script dependencies, and verification notes.

---

## Upstream Contribution Drafts

This repository is structured to feed four standalone contributions back to Ethereum standards and ecosystem libraries:

1. **Ethereum Magicians (ERC-8286)**: [`docs/upstream/erc-8286-reference-post.md`](./docs/upstream/erc-8286-reference-post.md) — Clean-room MIT ERC-8286 reference account + dual-type validator + real `go-ethereum@hegota-devnet-0` interop & public `framepool` findings.
2. **OpenZeppelin `openzeppelin-accounts`**: [`docs/upstream/oz-community-issue.md`](./docs/upstream/oz-community-issue.md) — Proposal for cross-family hybrid validation + freeze/policyEpoch + capped emergency swap + optional `IVerifierFamilyRegistry`.
3. **ZKNox `ETHDILITHIUM`**: [`docs/upstream/zknox-erc7913-pr.md`](./docs/upstream/zknox-erc7913-pr.md) — PR pitch for `ERC7913MlDsa44Adapter` (32-byte `keccak256(expandedPk)` commitment key + SWAR `< q` anti-aliasing + non-reverting bounded-32 B `staticcall` wrapper catching `BadPubKeyBlob` / `BadHelper`).
4. **Ethereum Foundation Kohaku**: [`docs/upstream/kohaku-killswitch-note.md`](./docs/upstream/kohaku-killswitch-note.md) — Technical note on the SLH-DSA-128s emergency freeze + capped single-slot timelocked swap + `confirmSwap`/`revertSwap` killswitch design.
