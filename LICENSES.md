# Third-Party Licenses, Pinned Dependencies & Clean-Room Compliance

## Project License & Boundary Rules

`pq-agile-modules` is licensed under the **MIT License** (see [`LICENSE`](./LICENSE)).

To preserve clean MIT licensing for all library consumers:
- Production library code under `src/` **MUST ONLY** import MIT-licensed dependencies. Specifically, at compile time `src/` imports **only** `@openzeppelin/contracts/` and `pq-verifier-interface/`; upstream PQ verifiers (`ZKNOX_dilithium` and `SLHDSAVerifier`, both MIT) are invoked at runtime via deployed contract addresses and imported as Solidity sources only by `test/`.
- `eth-infinitism/account-abstraction` is licensed under **GPL-3.0-only** and is strictly **`test-only`**. It **MUST NEVER** be imported by any file under `src/`.
- `forge-std` is dual-licensed (`MIT OR Apache-2.0`) and is strictly **`test-only`**.
- Offline vector-generation dependencies in `scripts/package.json` (`@noble/post-quantum`, `@noble/hashes`, both MIT) are strictly **dev-only** and are never required to build or run `forge test` (`ffi = false`).
- Only NIST-standard algorithms are used from upstream PQ libraries (FIPS 204 ML-DSA-44 via `ZKNOX_dilithium` and FIPS 205 SLH-DSA-SHA2-128s via `SLHDSAVerifier`). ZKNox's Keccak-based `ZKNOX_ethdilithium` variant is not used.

---

## Direct Submodule Dependencies (`lib/`)

All Solidity dependencies are pinned to exact git commit SHAs as git submodules and their `LICENSE` files have been verified directly in the checked-out commits.

| Path | Repository URL | Pinned Commit SHA | Ref / Tag | License (Verified File) | Scope | Notes |
|---|---|---|---|---|---|---|
| `lib/openzeppelin-contracts` | https://github.com/OpenZeppelin/openzeppelin-contracts | `cab19933c33c2ad1d4c7a84864a3601dddfd16f3` | `v5.7.0` | MIT (`LICENSE`) | `src` (compile-time) & `test` | ERC-7579, ERC-7913, `SignatureChecker`, `AccountERC7579Hooked`, EIP-712, ECDSA/P-256 |
| `lib/ethdilithium` | https://github.com/ZKNoxHQ/ETHDILITHIUM | `3c8a728c0fa795678397f1c81fbd8204ca49aae8` | `perf/dot-kernels` | MIT (`LICENSE`) | `test` (compile-time) / runtime target | NIST FIPS 204 ML-DSA-44 (`ZKNOX_dilithium`); `test/f1600_170.hex` helper bytecode used in tests; `src/` calls via `IERC7913SignatureVerifier` ABI |
| `lib/slhdsa-solidity` | https://github.com/skalenetwork/slhdsa-solidity | `30b9d8bdeb2cf28a6fb7f8885b83f14b07049dc6` | `v0.1.0` | MIT (`LICENSE`) | `test` (compile-time) / runtime target | NIST FIPS 205 SLH-DSA-SHA2-128s (`SLHDSAVerifier`); `src/` calls via `IPQVerifier` ABI |
| `lib/forge-std` | https://github.com/foundry-rs/forge-std | `429be6ed31a005436cf769b5919680a53d3cefac` | `v1.18.0` | MIT OR Apache-2.0 (`LICENSE-MIT`, `LICENSE-APACHE`) | `test-only` | Foundry test standard library |
| `lib/account-abstraction` | https://github.com/eth-infinitism/account-abstraction | `b36a1ed52ae00da6f8a4c8d50181e2877e4fa410` | `v0.9.0` | GPL-3.0-only (`LICENSE`) | `test-only` | ERC-4337 EntryPoint v0.9 integration testing only; **NEVER imported by `src/`** |

---

## Nested (Transitive) Submodule Dependencies

Initialized transitive submodules inside `lib/ethdilithium` and `lib/slhdsa-solidity`:

| Path | Repository URL | Pinned Commit SHA | License (Verified File) | Scope | Parent & Notes |
|---|---|---|---|---|---|
| `lib/ethdilithium/lib/InterfaceVerifier` | https://github.com/ZKNOXHQ/InterfaceVerifier | `5ec0596c7fad2fcdde8bdb2dd50565858c84007c` | MIT (`LICENSE`) | `test` (transitive) | Transitive dep of `lib/ethdilithium` (`ISigVerifier` imported by `ZKNOX_dilithium.sol`) |
| `lib/ethdilithium/lib/sstore2` | https://github.com/0xsequence/sstore2 | `0a28fe61b6e81de9a05b462a24b9f4ba8c70d5b7` | MIT (`LICENSE.md`) | transitive (unused by `src`) | Transitive dep of `lib/ethdilithium` (imported only by unused `ZKNOX_ethdilithium.sol`) |
| `lib/slhdsa-solidity/lib/pq-verifier-interface` | https://github.com/skalenetwork/pq-verifier-interface | `6efa8e3eed3d89c301856e3fa8bb74b63eaa9f02` | MIT (`LICENSE`) | `src` (compile-time) & `test` | Transitive dep of `lib/slhdsa-solidity` (`IPQVerifier`, `PQAlgorithms`, `IERC165`) |
| `lib/slhdsa-solidity/lib/pq-verifier-interface/lib/forge-std` | https://github.com/foundry-rs/forge-std | `bf647bd6046f2f7da30d0c2bf435e5c76a780c1b` | MIT OR Apache-2.0 (`LICENSE-MIT`, `LICENSE-APACHE`) | `test-only` (transitive) | Transitive `v1.16.2` dep of `pq-verifier-interface`; never imported by `src/` |

---

## Offline Dev-Only Fixture Generator Dependencies (`scripts/package.json`)

Used exclusively offline by `scripts/gen_fixtures.py` to deterministically regenerate `test/fixtures/mldsa44_vectors.json` and `test/fixtures/slhdsa128s_vectors.json` (`scripts/node_modules/` is gitignored and never committed):

| Package | Repository URL | Pinned Version | License | Scope | Notes |
|---|---|---|---|---|---|
| `@noble/post-quantum` | https://github.com/paulmillr/noble-post-quantum | `0.8.0` | MIT | `dev-only` (offline) | NIST FIPS 204 ML-DSA-44 and FIPS 205 SLH-DSA-SHA2-128s keygen & signing |
| `@noble/hashes` | https://github.com/paulmillr/noble-hashes | `2.5.0` | MIT | `dev-only` (offline) | Keccak-256 / SHA-2 hashing for EIP-712 digests and key commitments |

---

## Pinned Ethereum Specification Commits

EIP-8141 and ERC-8286 are active draft specifications. All constants, interfaces, and emulator semantics in this repository are pinned to the following exact specification commits (published under CC0-1.0 in the Ethereum EIPs/ERCs repositories):

| Specification | Repository URL | Pinned Commit SHA | Commit Date | Usage |
|---|---|---|---|---|
| EIP-8141 (Frame Transactions) | https://github.com/ethereum/EIPs | `2a8d5a46622e01fe04eb602965c33fdd1cc6d57f` | 2026-12-11 | Opcode numbers, `TXPARAM`/`FRAMEPARAM`/`HASCLAIM`/`APPROVE` semantics, protocol verifiers (`0x81a1`, `0x81a3`) |
| ERC-8286 (Modular Frame Accounts) | https://github.com/ethereum/ERCs | `30bfdf9cd3c6c31eb180dded09c2e162a2c248e2` | 2026-09-13 | `IFrameValidator` (Type 11), `IERC8286FrameAccount`, approval modes, execution route & SENDER target checks |

---

## Explicitly Excluded Repositories (Clean-Room Policy)

The following repositories have **NO confirmed open-source license** and are **explicitly excluded** from this project. Zero files, snippets, Yul blocks, or emulator logic have been copied or derived from them:

| Repository | URL | Reason for Exclusion | Mitigation |
|---|---|---|---|
| `ethlabs-org/PQAI-Accounts` | https://github.com/ethlabs-org/PQAI-Accounts | No license file in repository | All frame opcode wrappers (`FrameEnvLib`, `FrameEnvReal.yul`) and `MockFrameEnv` are implemented clean-room directly from EIP-8141 / ERC-8286 specifications |
| `RivaLabs-Core/Post-Quantum-AA-Infra` | https://github.com/RivaLabs-Core/Post-Quantum-AA-Infra | Unverified / unlicensed repository status | Excluded completely; zero code reused or referenced |
