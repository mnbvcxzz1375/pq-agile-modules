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

Uninitialized upstream transitive gitlinks (present in parent submodules' `.gitmodules`; fetched only when running `git submodule update --init --recursive`, **never** imported or compiled by `src/` or `test/`):

| Path | Repository URL | Pinned Commit SHA | Upstream License | Scope | Parent & Notes |
|---|---|---|---|---|---|
| `lib/ethdilithium/lib/forge-std` | https://github.com/foundry-rs/forge-std | `8ba9031ffcbe25aa0d1224d3ca263a995026e477` | MIT OR Apache-2.0 | unused transitive | Upstream test dep of `lib/ethdilithium`; never imported by `src/` or `test/` |
| `lib/slhdsa-solidity/lib/forge-std` | https://github.com/foundry-rs/forge-std | `bf647bd6046f2f7da30d0c2bf435e5c76a780c1b` | MIT OR Apache-2.0 | unused transitive | Upstream test dep of `lib/slhdsa-solidity`; never imported by `src/` or `test/` |
| `lib/openzeppelin-contracts/lib/forge-std` | https://github.com/foundry-rs/forge-std | `1801b0541f4fda118a10798fd3486bb7051c5dd6` | MIT OR Apache-2.0 | unused transitive | Upstream test dep of `lib/openzeppelin-contracts`; never imported by `src/` or `test/` |
| `lib/openzeppelin-contracts/lib/erc4626-tests` | https://github.com/a16z/erc4626-tests | `232ff9ba8194e406967f52ecc5cb52ed764209e9` | AGPL-3.0 | unused transitive | Upstream ERC-4626 property-test dep of `openzeppelin-contracts`; never imported or compiled by `pq-agile-modules` |
| `lib/openzeppelin-contracts/lib/halmos-cheatcodes` | https://github.com/a16z/halmos-cheatcodes | `7328abe100445fc53885c21d0e713b95293cf14c` | AGPL-3.0 | unused transitive | Upstream Halmos test dep of `openzeppelin-contracts`; never imported or compiled by `pq-agile-modules` |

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

## External Test-Only Interoperability Harnesses (`scripts/` & `interop/`)

The optional end-to-end interoperability suites (`scripts/run_hegota_interop.sh` and `scripts/run_wallet_interop.sh`) check out pinned upstream client/wallet repositories into `/tmp` at runtime for live EVM / Anvil validation. **None of these repositories are vendored as git submodules or imported by `src/`.**

| Repository | Pinned Commit SHA / Version | Ref / Tag | License | Scope | Usage |
|---|---|---|---|---|---|
| https://github.com/ethereum/go-ethereum | `7ef6550909252655cb12c437712302d7884c2861` | `hegota-devnet-0` | LGPL-3.0 / GPL-3.0 | `interop-only` (`/tmp`) | Real Hegotá EVM (`0xb0`/`0xb3`/`0xb4`/`0xaa`), real `0x81a1`/`0x81a3` verifiers, real `core/txpool/framepool` admission tests |
| https://github.com/holiman/uint256 | `v1.3.2` | `v1.3.2` | BSD-3-Clause | `interop-only` (`interop/hegota/go.mod`) | Direct Go dependency used by `interop/hegota/hegota_interop_test.go` for 256-bit fee/balance values |
| https://github.com/eth-infinitism/account-abstraction | `7af70c8993a6f42973f520ae0752386a5032abe7` | `v0.7.0` | GPL-3.0-only | `interop-only` (`/tmp`) | Canonical ERC-4337 EntryPoint v0.7.0 for live Safe7579 + Nexus + OZ Anvil bundle |
| https://github.com/rhinestonewtf/safe7579 | `1d7e41b2782b0a78b31df486c335debb4bf3b386` | pinned main | MIT repo (some source SPDX headers GPL-3.0 / LGPL-3.0-only) | `interop-only` (`/tmp`) | Real Rhinestone Safe7579 adapter + Safe v1.4.1 (`@safe-global/safe-contracts@1.4.1`, LGPL-3.0-only) live Anvil interop |
| https://github.com/bcnmy/nexus | `9007ba1352e606575e32456512e25c41a9bf449c` | `v1.2.1` | MIT | `interop-only` (`/tmp`) | Real Biconomy Nexus v1.2.1 live Anvil interop (with pinned MIT transitive deps `ExcessivelySafeCall@81cd99ce`, `composability@e22f8199`, `erc7739Validator@d1e38493`) |

---

## Explicitly Excluded Repositories (Clean-Room Policy)

The following repositories have **NO confirmed open-source license** and are **explicitly excluded** from this project. Zero files, snippets, Yul blocks, or emulator logic have been copied or derived from them:

| Repository | URL | Reason for Exclusion | Mitigation |
|---|---|---|---|
| `ethlabs-org/PQAI-Accounts` | https://github.com/ethlabs-org/PQAI-Accounts | No license file in repository | All frame opcode wrappers (`FrameEnvLib`, `FrameEnvReal.yul`) and `MockFrameEnv` are implemented clean-room directly from EIP-8141 / ERC-8286 specifications |
| `RivaLabs-Core/Post-Quantum-AA-Infra` | https://github.com/RivaLabs-Core/Post-Quantum-AA-Infra | Unverified / unlicensed repository status | Excluded completely; zero code reused or referenced |
