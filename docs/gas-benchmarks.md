# Gas & Calldata Floor Benchmarks

> **UNAUDITED / RESEARCH ONLY.** All execution gas and calldata measurements below are directly reproduced from [`test/bench/GasBenchmarks.t.sol`](../test/bench/GasBenchmarks.t.sol) with real NIST post-quantum verifiers and `ffi = false`.

---

## 1. Benchmark Environment & Methodology

### Toolchain & Compiler Profile

| Parameter | Value |
|---|---|
| Foundry (`forge`) | `1.10.1` (`7c15a1dd0ca75f2b4d6d7961ac55aacbe5cf6378`) |
| Solidity (`solc`) | `0.8.30` |
| EVM Version | `osaka` (enables EIP-7951 P-256 precompile at `0x100`) |
| Pipeline | `via_ir = true`, `optimizer = true`, `optimizer_runs = 1_000_000`, `isolate = true` |
| Determinism | `ffi = false` (committed NIST vectors in `test/fixtures/`) |

### Real Cryptographic Implementations Benchmarked

- **NIST FIPS 204 ML-DSA-44**: Real ZKNox [`ZKNOX_dilithium`](../lib/ethdilithium/src/ZKNOX_dilithium.sol) (`perf/dot-kernels` @ `3c8a728`) + Keccak-f[1600] helper bytecode (`f1600_170.hex`), wrapped by [`ERC7913MlDsa44Adapter`](../src/verifiers/ERC7913MlDsa44Adapter.sol) (`key` = 32 B `keccak256(expandedPk)`, `signature` = `21,216 B` `expandedPk || 2,420 B` raw sig = `23,636 B`).
- **NIST FIPS 205 SLH-DSA-SHA2-128s**: Real Skale [`SLHDSAVerifier`](../lib/slhdsa-solidity/src/SLHDSAVerifier.sol) (`v0.1.0` @ `30b9d8b`), wrapped by [`ERC7913SlhDsa128sAdapter`](../src/verifiers/ERC7913SlhDsa128sAdapter.sol) (`key` = 32 B, `signature` = `7,856 B`).
- **P-256 (secp256r1)**: OpenZeppelin `v5.7.0` `ERC7913P256Verifier` executing the Osaka EIP-7951 precompile at `0x100` (verified explicitly via `P256.verifyNative`).
- **secp256k1 ECDSA**: Native `ecrecover` precompile (`0x01`).
- **EIP-8141 / ERC-8286 Frame Path**: Emulated via [`MockFrameEnv`](../test/mocks/MockFrameEnv.sol) for `SECP256K1_VERIFIER (0x81a1)` + `LEANSPHINCS_VERIFIER (0x81a3)` (see explicit caveats in Section 3).

### `GasMeter` Cold-State Isolation Methodology

`foundry.toml` pins `isolate = true`, which wraps mutable top-level calls in an isolated EVM transaction (adding 21,000 base tx gas + 4/16 calldata gas) while executing `view` (`STATICCALL`) calls without transaction intrinsic overhead.

To ensure **uniform cold-state measurements** across both `view` (`validateUserOp`, `validateFrame`) and mutable (`freeze`, `proposeSwap`, `executeSwap`, `confirmSwap`, `cancelSwap`, `revertSwap`, `verify`) operations, every benchmark executes through [`GasMeter.measureCall` / `GasMeter.measureStaticCall`](../test/bench/GasBenchmarks.t.sol#L41-L87):

1. Calling `gasMeter` starts a fresh isolated EVM transaction so every verifier contract, helper bytecode, and account storage slot starts **cold** per EIP-2929.
2. Inside `GasMeter`, `bytes memory data = callData;` is copied into memory **before** reading `g0 = gasleft()`, the inner `call` / `staticcall` executes directly via inline assembly, and `returndatacopy` happens **after** computing `execGas = g0 - gasleft()`. This eliminates large-payload (8–32 KB) calldata-copy and memory-expansion distortion from the metered execution gas while excluding the 21,000 base tx gas and standard calldata intrinsic gas.
3. Every standalone `test_bench_*` test matches `test_bench_printFullBenchmarkTable` to the exact single gas unit, and every benchmark asserts successful validation/state transition.

### Calldata & Floor Formulas

For each benchmark's representative L1 transaction calldata (`zeroBytes` = $z$, `nonzeroBytes` = $nz$):

- **Calldata tokens**: $t = z + 4 \cdot nz$
- **Standard calldata gas** (pre-floor): $4t = 4z + 16nz$
- **EIP-7623 tx floor** (Pectra, active on Ethereum L1 — `10 gas/zero B`, `40 gas/nonzero B`):
  $$\text{EIP-7623 Tx Floor} = 21{,}000 + 10t$$
- **EIP-7976 data floor & tx floor** (Glamsterdam proposal — `16 gas/zero B`, `64 gas/nonzero B`):
  $$\text{EIP-7976 Data Floor} = 16t, \qquad \text{EIP-7976 Tx Floor} = 21{,}000 + 16t$$
- **Effective L1 transaction gas**: $\max(21{,}000 + 4t + \text{ExecGas},\ \text{Tx Floor})$.

Calldata scope by row category:
- **ERC-4337 rows**: Full L1 bundler `EntryPoint.handleOps([op], beneficiary)` calldata (`op.signature.length` noted per row). Note that `Exec Gas` measures `HybridAgileValidator.validateUserOp` only (excluding EntryPoint outer loop and inner `account.execute()` gas).
- **Control-plane rows**: Complete direct EOA/relayer L1 transaction calldata `HybridAgileValidator.<action>(...)`.
- **EIP-8141 rows**: **VERIFY frame calldata only** (`validateFrame` 68 B; `ReferenceFrameAccount.verify` 100 B) — see Section 3 (item 3) for PROOF-frame calldata (`5,875 B`).

---

## 2. Measured Gas & Calldata Floor Table (Osaka / EIP-7951)

Exact verbatim output from `forge test --match-path test/bench/GasBenchmarks.t.sol -vv`:

| Operation | Exec Gas (cold) | Calldata (B) | Zero B | Nonzero B | Tokens ($t$) | EIP-7623 Floor (`21k+10t`) | EIP-7976 Data (`16t`) | EIP-7976 Tx Floor (`21k+16t`) | Notes |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---|
| 4337 `validateUserOp` (ECDSA + ML-DSA-44) | 779,828 | 24,708 | 6,774 | 17,934 | 78,510 | 806,100 | 1,256,160 | 1,277,160 | real ZKNox ML-DSA-44; `handleOps` calldata (`sig=23936 B`) |
| 4337 `validateUserOp` (P-256 + ML-DSA-44) | 792,094 | 24,676 | 6,743 | 17,933 | 78,475 | 805,750 | 1,255,600 | 1,276,600 | OZ `ERC7913P256Verifier` (EIP-7951 `0x100`) + ZKNox ML-DSA-44; `handleOps` calldata (`sig=23904 B`) |
| 4337 `validateUserOp` (ECDSA + SLH-DSA-128s) | 1,863,445 | 8,932 | 926 | 8,006 | 32,950 | 350,500 | 527,200 | 548,200 | real Skale SLH-DSA-128s; `handleOps` calldata (`sig=8160 B`) |
| 4337 `validateUserOp` (ML-DSA-44 + SLH-DSA-128s) | 2,641,448 | 32,484 | 6,785 | 25,699 | 109,581 | 1,116,810 | 1,753,296 | 1,774,296 | Q-Day bunker (real Skale + real ZKNox); `handleOps` calldata (`sig=31712 B`) |
| Control: `freeze` (SLH-DSA-128s emergency) | 1,964,076 | 8,036 | 179 | 7,857 | 31,607 | 337,070 | 505,712 | 526,712 | real Skale SLH-DSA-128s direct call |
| Control: `proposeSwap` (SLH-DSA-128s emergency) | 2,100,010 | 8,292 | 392 | 7,900 | 31,992 | 340,920 | 511,872 | 532,872 | real Skale SLH-DSA-128s direct call |
| Control: `executeSwap` (permissionless) | 237,818 | 36 | 12 | 24 | 108 | 22,080 | 1,728 | 22,728 | emergency swap path (writes `unconfirmed.previousSlot`) |
| Control: `confirmSwap` (ECDSA + SLH-DSA-128s) | 1,945,719 | 8,260 | 341 | 7,919 | 32,017 | 341,170 | 512,272 | 533,272 | real ECDSA + real Skale SLH-DSA-128s |
| Control: `cancelSwap` (ECDSA + ML-DSA-44) | 817,976 | 24,036 | 6,170 | 17,866 | 77,634 | 797,340 | 1,242,144 | 1,263,144 | real ECDSA + real ZKNox ML-DSA-44 |
| Control: `revertSwap` (ECDSA + ML-DSA-44) | 839,246 | 24,036 | 6,171 | 17,865 | 77,631 | 797,310 | 1,242,096 | 1,263,096 | real ECDSA + real ZKNox ML-DSA-44 |
| 8141 `HybridAgileValidator.validateFrame` (`0x81a1 + 0x81a3`)* | 50,471 | 68 | 63 | 5 | 83 | 21,830 | 1,328 | 22,328 | estimated under `MockFrameEnv`; VERIFY-frame calldata only (excludes 5,875 B PROOF-frame calldata and 3,000 + 21,200 gas native verifiers) |
| 8141 `ReferenceFrameAccount.verify` (`0x81a1 + 0x81a3`)* | 107,416 | 100 | 75 | 25 | 175 | 22,750 | 2,800 | 23,800 | estimated under `MockFrameEnv`; VERIFY-frame calldata only (excludes 5,875 B PROOF-frame calldata and 3,000 + 21,200 gas native verifiers) |

\* See Section 3 for mandatory qualifications on the two EIP-8141 rows. Note also that SLH-DSA-SHA2-128s execution gas varies naturally with the message digest (typically ~1.8M–2.1M gas) because WOTS+ hash-chain iteration counts depend on the signed digest bytes.

### Standalone ERC-7913 Adapter Reference (Unit-Test `gasleft()`)

Measured directly inside [`test/unit/ERC7913Adapters.t.sol`](../test/unit/ERC7913Adapters.t.sol) (`test_mlDsa44Adapter_validSignaturePassesThroughSignatureChecker` and `test_slhDsa128sAdapter_validSignaturePassesThroughSignatureChecker`):

| Adapter Call | Unit-Test `gasleft()` Delta | Notes |
|---|---:|---|
| `ERC7913MlDsa44Adapter.verify` | 750,010 | First call in test: includes cold account warming for `mlDsaAdapter` & `f1600Helper` + `keccak256(21,216 B)` commitment check + bounded 32 B assembly `staticcall` to `ZKNOX_dilithium` |
| `SignatureChecker.isValidSignatureNow` (ML-DSA-44) | 743,092 | Second call in same test (warm verifier & helper accounts) via OpenZeppelin `SignatureChecker` |
| `ERC7913SlhDsa128sAdapter.verify` | 1,849,822 | Bounded 32 B assembly `staticcall` to Skale `SLHDSAVerifier` (`IPQVerifier`, alg `0x0201`) |
| `SignatureChecker.isValidSignatureNow` (SLH-DSA-128s) | 1,850,530 | +708 gas OpenZeppelin `SignatureChecker` wrapper overhead (warm) |

---

## 3. Important Qualifications for the EIP-8141 Rows

Both EIP-8141 rows in Section 2 must be interpreted with three explicit qualifications:

1. **Execution Gas Is a Cold `MockFrameEnv` Upper-Bound Estimate (and Excludes Native Protocol Verifiers)**:
   - Under `MockFrameEnv`, every `TXPARAM`, `FRAMEPARAM`, and `HASCLAIM` executes an external `STATICCALL` plus cold EIP-2929 `SLOAD`s against mock storage, and `APPROVE` writes cold storage slots. On native Hegotá (`FrameEnvReal.yul`, 190 B runtime), `TXPARAM` (`0xb0`), `FRAMEPARAM` (`0xb3`), `HASCLAIM` (`0xb4`), and `APPROVE` (`0xaa`) are native protocol opcodes with zero `SLOAD`/`SSTORE` overhead; actual native Hegotá execution gas will therefore be materially lower than the `50,471` (`validateFrame`) and `107,416` (`ReferenceFrameAccount.verify`) `MockFrameEnv` figures (and remains to be benchmarked directly on a live Hegotá devnet client).
   - The `50,471` / `107,416` figures **exclude** EIP-8141's native PROOF-frame protocol verifiers (`3,000` gas for `SECP256K1_VERIFIER 0x81a1` + `21,200` gas for `LEANSPHINCS_VERIFIER 0x81a3` = **`24,200` gas** total), which execute in preceding PROOF frames rather than inside `verify()`.

2. **Public Mempool Caveats (`MAX_VERIFY_GAS` AND `tx.sender`-Only `SLOAD` Rule)**:
   - EIP-8141 public mempools enforce both a **`100,000` `MAX_VERIFY_GAS`** validation cap and a **`tx.sender`-only `SLOAD` trace rule** (`eip-8141.md@2a8d5a46622e:1053,1090`).
   - Even when native opcode execution brings VERIFY gas below `100,000`, external stateful ERC-8286 Type-11 validators such as `HybridAgileValidator` read per-account slots from the validator contract's own storage rather than `tx.sender`'s storage. Such transactions are **consensus-valid** under EIP-8141, but will be **rejected by strict EIP-8141 public mempool nodes** unless submitted via a relaxed/private mempool or L2 sequencer, or unless EIP-8141 adopts an ERC-7562-style associated-storage exemption (or policy storage is placed directly inside `tx.sender`).

3. **Calldata & Floor Columns Cover ONLY the VERIFY Frame**:
   - The `68 B` (`validateFrame`) and `100 B` (`ReferenceFrameAccount.verify`) calldata counts and their EIP-7623 / EIP-7976 floor figures reflect **only the VERIFY frame payload**.
   - They **exclude PROOF-frame signature calldata**: for a two-slot hybrid EIP-8141 transaction (`0x81a1` + `0x81a3`), the preceding PROOF frames contribute **129 B** (`SECP256K1_VERIFIER`) + **5,746 B** (`LEANSPHINCS_VERIFIER`) = **5,875 B** of signature calldata. At worst-case nonzero density (~23,500 tokens), those PROOF frames add ~`235,000` gas under EIP-7623 (`10t`) or ~`376,000` gas under EIP-7976 (`16t`) to the full frame transaction's data floor.

---

## 4. Deployable Contract Bytecode Sizes

Verified via `forge build --sizes` (and standalone `solc 0.8.30 --strict-assembly --evm-version osaka --optimize --bin` for `FrameEnvReal.yul`). Every deployable contract under `src/` sits safely below EIP-170 (`24,576 B` runtime) and EIP-3860 (`49,152 B` initcode) at `optimizer_runs = 1_000_000`:

| Contract | Runtime Size (B) | Initcode Size (B) | EIP-170 Margin (B) | EIP-3860 Margin (B) |
|---|---:|---:|---:|---:|
| `HybridAgileValidator` | 23,989 | 24,585 | 587 | 24,567 |
| `ReferenceFrameAccount` | 16,718 | 17,085 | 7,858 | 32,067 |
| `ERC7913MlDsa44Adapter` | 1,470 | 1,643 | 23,106 | 47,509 |
| `ERC7913SlhDsa128sAdapter` | 1,258 | 1,431 | 23,318 | 47,721 |
| `FrameEnvReal.yul` (`solc --strict-assembly`) | 190 | 206 | 24,386 | 48,946 |

---

## 5. Key Findings & L1 vs. L2 Cost Analysis

### 5.1 Passkey (P-256) Parity on Osaka EIP-7951

With Osaka's native EIP-7951 P-256 precompile (`0x100`), `P-256 + ML-DSA-44` costs **792,094** cold execution gas versus **779,828** gas for `ECDSA + ML-DSA-44` — a difference of only **+12,266 gas** (+1.57%) with 32 B smaller calldata (`24,676 B` vs. `24,708 B`). Hardware-backed passkeys / Secure Enclave signers are therefore virtually cost-equivalent to secp256k1 EOAs in hybrid PQ configurations.

### 5.2 EIP-7976 Calldata Floor Crossover on ZKNox Expanded ML-DSA-44 Keys

Because `ERC7913MlDsa44Adapter` commits to `keccak256(expandedPk)` (32 B stored on-chain) and passes ZKNox's flat `21,216 B` expanded public key inside each signature envelope (`24,708 B` total `handleOps` calldata, `78,510` tokens):

- **Under EIP-7623 (Pectra, active today)**: Even looking solely at `validateUserOp` execution + standard calldata (`21,000 + 4 * 78,510 + 779,828 = 1,114,868` gas), execution exceeds the EIP-7623 floor (`806,100` gas), so execution dominates.
- **Under EIP-7976 (64 gas/nonzero B)**:
  - **Direct control-plane transactions (complete L1 transactions)**: For `cancelSwap` (`817,976` exec gas, `77,634` tokens), the EIP-7976 tx floor (`1,263,144` gas) **strictly exceeds** total execution + standard calldata (`21,000 + 4 * 77,634 + 817,976 = 1,149,512` gas) by **+113,632 gas**; similarly, for `revertSwap`, the floor (`1,263,096` gas) exceeds execution + standard calldata (`1,170,770` gas) by **+92,326 gas**.
  - **ERC-4337 `handleOps` context**: Comparing `validateUserOp`-only execution + standard calldata (`1,114,868` gas for `ECDSA + ML-DSA-44`; `1,126,994` gas for `P-256 + ML-DSA-44`) against the EIP-7976 tx floor (`1,277,160` / `1,276,600` gas) leaves a **+162,292 gas** (resp. **+149,606 gas**) gap. In a real single-op L1 `EntryPoint.handleOps` transaction, EntryPoint outer-loop overhead plus inner `account.execute()` gas (~50k–150k+ gas depending on the inner call) adds directly to the execution side — meaning simple ETH transfers are still floor-bound under EIP-7976 while heavier DeFi inner calls cross back into execution-bound territory.
- **Architectural mitigations**:
  1. **L2 Rollups (EIP-4844 blobs)**: Rollups post compressed batches into blobs rather than paying L1 EIP-7623/EIP-7976 calldata floors.
  2. **EIP-8141 Native Verifiers**: Moving daily signing to enshrined PROOF-frame verifiers (`0x81a1` + `0x81a3`) reduces total signature payload to `5,875 B` and execution to tens of thousands of gas.
  3. **Key-storage tradeoffs (SSTORE2 vs. calldata)**: ZKNox documents in its own ADRs (ADR-007 / ADR-010) why passing `expandedPk` via calldata avoids multi-million-gas one-time code-deposit costs (~4.3M+ gas today, rising further under state-creation repricings such as EIP-8037). SSTORE2 key pointers only pay off on L1 for long-lived, high-frequency accounts whose amortized per-tx EIP-7976 floor savings outweigh the one-time deployment cost.

### 5.3 Q-Day Pure-PQ Bunker Viability

A zero-ECC pure post-quantum configuration (`ML-DSA-44 + SLH-DSA-128s`) consumes **2,641,448** cold `validateUserOp` execution gas and `32,484 B` `handleOps` calldata (`1,116,810` EIP-7623 / `1,774,296` EIP-7976 tx floor). While heavy for high-frequency L1 retail transactions, it fits well inside a single L1 block for treasury/vault operations and is inexpensive on L2s.

### 5.4 L1 vs. L2 Cost Context

Effective gas billed per transaction on L1 (`effectiveGas = max(21_000 + 4*t + execGas, txFloor)`) vs. typical blob-backed L2 rollups (every number derived directly from the Section 2 table):

| Workload | L1 Effective Gas (EIP-7623) | L1 Effective Gas (EIP-7976) | L1 ETH @ 1 gwei (7623 / 7976) | L1 ETH @ 10 gwei (7623 / 7976) | L2 Rollup Profile (OP-Stack / Arbitrum) |
|---|---:|---:|---:|---:|---|
| 4337 Daily: `ECDSA + ML-DSA-44` (`validateUserOp` only) | 1,114,868 | 1,277,160 | 0.00111 / 0.00128 ETH | 0.01115 / 0.01277 ETH | ~780k L2 exec gas (sub-0.01 gwei) + ~24.7 KB blob DA share |
| 4337 Daily: `P-256 + ML-DSA-44` (`validateUserOp` only) | 1,126,994 | 1,276,600 | 0.00113 / 0.00128 ETH | 0.01127 / 0.01277 ETH | ~792k L2 exec gas + ~24.7 KB blob DA share |
| 4337 Daily: `ECDSA + SLH-DSA-128s` (`validateUserOp` only) | 2,016,245 | 2,016,245 | 0.00202 / 0.00202 ETH | 0.02016 / 0.02016 ETH | ~1.86M L2 exec gas + ~8.9 KB blob DA share |
| 4337 Q-Day: `ML-DSA-44 + SLH-DSA-128s` (`validateUserOp` only) | 3,100,772 | 3,100,772 | 0.00310 / 0.00310 ETH | 0.03101 / 0.03101 ETH | ~2.64M L2 exec gas + ~32.5 KB blob DA share |
| Emergency `freeze` (SLH-DSA-128s, complete direct tx) | 2,111,504 | 2,111,504 | 0.00211 / 0.00211 ETH | 0.02112 / 0.02112 ETH | Rare incident action; ~1.96M L2 exec + ~8.0 KB blob DA |
| Emergency `proposeSwap` (SLH-DSA-128s, complete direct tx) | 2,248,978 | 2,248,978 | 0.00225 / 0.00225 ETH | 0.02249 / 0.02249 ETH | Rare incident action; ~2.10M L2 exec + ~8.3 KB blob DA |
| Control `cancelSwap` (`ECDSA + ML-DSA-44`, complete direct tx) | 1,149,512 | 1,263,144 | 0.00115 / 0.00126 ETH | 0.01150 / 0.01263 ETH | Rare recovery action; ~818k L2 exec + ~24.0 KB blob DA |
| Control `revertSwap` (`ECDSA + ML-DSA-44`, complete direct tx) | 1,170,770 | 1,263,096 | 0.00117 / 0.00126 ETH | 0.01171 / 0.01263 ETH | Rare recovery action; ~839k L2 exec + ~24.0 KB blob DA |

*Note:* 4337 L1 effective gas figures above reflect `validateUserOp` + full `handleOps` calldata floor and exclude `EntryPoint.handleOps` outer loop and inner `account.execute()` execution gas. Native Hegotá EIP-8141 full-transaction L1 gas is omitted from this exact table because `FrameEnvReal.yul` has not yet been benchmarked on a live Hegotá devnet client (for reference, `MockFrameEnv` `ReferenceFrameAccount.verify` is `107,416` gas, native PROOF verifiers add `24,200` gas, and the `5,875 B` PROOF-frame calldata adds up to ~`235k` / `376k` floor gas under EIP-7623 / EIP-7976).

---

## 6. Reproduction Commands

Run the full benchmark suite and print the Markdown table:

```bash
forge test --match-path test/bench/GasBenchmarks.t.sol -vv
```

Run an individual benchmark case (e.g., P-256 + ML-DSA-44 or EIP-8141 `verify`):

```bash
forge test --match-test test_bench_validateUserOp_p256_mldsa44 -vv
forge test --match-test test_bench_8141_referenceAccountVerify_2slots -vv
```

Check deployable contract sizes:

```bash
forge build --sizes
```
