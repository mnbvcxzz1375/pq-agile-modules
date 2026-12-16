// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Test, console2} from "forge-std/Test.sol";
import {Vm} from "forge-std/Vm.sol";
import {EntryPoint} from "account-abstraction/core/EntryPoint.sol";
import {PackedUserOperation as AAPackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {ERC4337Utils} from "@openzeppelin/contracts/account/utils/ERC4337Utils.sol";
import {
    ERC7579Utils,
    Mode,
    ModeSelector,
    ModePayload
} from "@openzeppelin/contracts/account/utils/draft-ERC7579Utils.sol";
import {PackedUserOperation} from "@openzeppelin/contracts/interfaces/IERC4337.sol";
import {
    IERC7579Execution,
    IERC7579Validator,
    MODULE_TYPE_VALIDATOR
} from "@openzeppelin/contracts/interfaces/draft-IERC7579.sol";
import {P256} from "@openzeppelin/contracts/utils/cryptography/P256.sol";
import {ERC7913P256Verifier} from "@openzeppelin/contracts/utils/cryptography/verifiers/ERC7913P256Verifier.sol";
import {ZKNOX_dilithium} from "ethdilithium/ZKNOX_dilithium.sol";
import {SLHDSAVerifier} from "slhdsa-solidity/SLHDSAVerifier.sol";

import {FrameConstants} from "../../src/frame/FrameConstants.sol";
import {IERC8286FrameAccount, IFrameValidator} from "../../src/interfaces/IERC8286FrameAccount.sol";
import {IHybridAgileValidator} from "../../src/interfaces/IHybridAgileValidator.sol";
import {HybridAgileValidator} from "../../src/modules/HybridAgileValidator.sol";
import {ReferenceFrameAccount} from "../../src/reference/ReferenceFrameAccount.sol";
import {ERC7913MlDsa44Adapter} from "../../src/verifiers/ERC7913MlDsa44Adapter.sol";
import {ERC7913SlhDsa128sAdapter} from "../../src/verifiers/ERC7913SlhDsa128sAdapter.sol";
import {PQFixtureHelper} from "../helpers/PQFixtureHelper.sol";
import {MockFrameEnv} from "../mocks/MockFrameEnv.sol";
import {MockTarget} from "../mocks/MockTarget.sol";

/// @dev Measures pure EVM execution gas inside a fresh isolated transaction (`isolate = true`) so BOTH `view`
///      (`STATICCALL`) and mutable (`CALL`) targets start with cold EIP-2929 access sets without double-counting the
///      21,000 base transaction gas, 4/16 calldata intrinsic gas, or 8–32 KB caller calldata-copy/memory-expansion
///      overhead inside `execGas`.
contract GasMeter {
    Vm private constant VM = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

    function measureCall(address caller, address target, bytes calldata callData)
        external
        returns (uint256 execGas, bool ok, bytes memory ret)
    {
        bytes memory data = callData;
        VM.prank(caller);
        uint256 g0 = gasleft();
        assembly ("memory-safe") {
            ok := call(gas(), target, 0, add(data, 32), mload(data), 0, 0)
        }
        execGas = g0 - gasleft();

        uint256 rlen;
        assembly ("memory-safe") {
            rlen := returndatasize()
        }
        ret = new bytes(rlen);
        assembly ("memory-safe") {
            returndatacopy(add(ret, 32), 0, rlen)
        }
    }

    function measureStaticCall(address caller, address target, bytes calldata callData)
        external
        returns (uint256 execGas, bool ok, bytes memory ret)
    {
        bytes memory data = callData;
        VM.prank(caller);
        uint256 g0 = gasleft();
        assembly ("memory-safe") {
            ok := staticcall(gas(), target, add(data, 32), mload(data), 0, 0)
        }
        execGas = g0 - gasleft();

        uint256 rlen;
        assembly ("memory-safe") {
            rlen := returndatasize()
        }
        ret = new bytes(rlen);
        assembly ("memory-safe") {
            returndatacopy(add(ret, 32), 0, rlen)
        }
    }
}

/// @title GasBenchmarksTest
/// @notice Reproducible gas and calldata-floor (EIP-7623 / EIP-7976) benchmark suite using REAL committed
///         NIST FIPS 204 ML-DSA-44 (`ZKNOX_dilithium`), REAL NIST FIPS 205 SLH-DSA-SHA2-128s (`SLHDSAVerifier`),
///         REAL P-256 (`ERC7913P256Verifier` on Osaka EIP-7951 `0x100`), REAL secp256k1 ECDSA, and EIP-8141
///         `MockFrameEnv` estimates with zero FFI (`ffi = false`).
/// @dev Reuses the exact `FIXED_DEPLOYER` deterministic `CREATE` address table from `Scenarios4337.t.sol`
///      and `scripts/gen_fixtures.py` (`chainId == 31337`).
contract GasBenchmarksTest is Test {
    // Deterministic CREATE deployer and expected addresses shared verbatim with `scripts/gen_fixtures.py`.
    address internal constant FIXED_DEPLOYER = 0x1111111111111111111111111111111111111111;
    address internal constant EXPECTED_ENTRY_POINT = 0x8F7a45eBDe059392E46A46DCc14AB24681A961Ea;
    address internal constant EXPECTED_FRAME_ENV = 0x15452EC016c4dc8c549E7fe6Ff4b26324Ea8b7A4;
    address internal constant EXPECTED_VALIDATOR = 0x39c2540Cc64C8562269200ee459DC2853aAB9d87;
    address internal constant EXPECTED_ACCOUNT = 0xb35b8b030a4BC592Ea8ccf3684512CE083f108dC;
    address internal constant EXPECTED_MLDSA_ADAPTER = 0xE52DD5d8BaB96cAcdE411Df0F1Fc4d5075eb563c;
    address internal constant EXPECTED_SLHDSA_ADAPTER = 0xa0BCB2140DcE5CF8DD708C6C2174248B8E4279c0;
    address internal constant EXPECTED_MOCK_TARGET = 0x6FF1019c622e4641f86F4Bb7232B7901B8D20DB6;

    // PackedUserOperation constants matching `scripts/gen_fixtures.py`.
    uint128 internal constant VERIFICATION_GAS_LIMIT = 8_000_000;
    uint128 internal constant CALL_GAS_LIMIT = 500_000;
    uint256 internal constant PRE_VERIFICATION_GAS = 100_000;
    uint128 internal constant MAX_PRIORITY_FEE_PER_GAS = 1 gwei;
    uint128 internal constant MAX_FEE_PER_GAS = 1 gwei;

    address payable internal constant BENEFICIARY = payable(address(0xBEEF));
    address internal constant RELAYER = address(0xAE1A7E4);

    uint256 internal constant OWNER_ECC_PK = 0xA11CE;
    uint256 internal constant OWNER_P256_PK = 0xA11CE256;

    // EIP-7623 / EIP-7976 constants.
    uint256 internal constant BASE_TX_GAS = 21_000;
    uint256 internal constant EIP7623_FLOOR_PER_TOKEN = 10; // 40 gas / nonzero B, 10 gas / zero B
    uint256 internal constant EIP7976_FLOOR_PER_TOKEN = 16; // 64 gas / nonzero B, 16 gas / zero B

    string internal constant NOTE_8141_ESTIMATE =
        "estimated under MockFrameEnv; VERIFY-frame calldata only (excludes 5,875 B PROOF-frame calldata and 3,000 + 21,200 gas native verifiers)";

    bytes32 internal immutable SINGLE_DEFAULT_MODE = Mode.unwrap(
        ERC7579Utils.encodeMode(
            ERC7579Utils.CALLTYPE_SINGLE,
            ERC7579Utils.EXECTYPE_DEFAULT,
            ModeSelector.wrap(bytes4(0)),
            ModePayload.wrap(bytes22(0))
        )
    );

    struct BenchResult {
        string label;
        uint256 execGas;
        uint256 calldataBytes;
        uint256 zeroBytes;
        uint256 nonzeroBytes;
        uint256 tokens;
        uint256 eip7623TxFloor;
        uint256 eip7976DataFloor;
        uint256 eip7976TxFloor;
        string note;
    }

    // Underlying verifiers & gas meter (deployed from test contract so FIXED_DEPLOYER nonces 0..6 stay pinned).
    GasMeter internal gasMeter;
    address internal f1600Helper;
    ZKNOX_dilithium internal dilithium;
    SLHDSAVerifier internal slhVerifier;
    ERC7913P256Verifier internal p256Verifier;

    // Deterministic CREATE-deployed core stack (FIXED_DEPLOYER nonces 0..6).
    EntryPoint internal entryPoint;
    MockFrameEnv internal frameEnv;
    HybridAgileValidator internal validator;
    ReferenceFrameAccount internal account;
    ERC7913MlDsa44Adapter internal mlDsaAdapter;
    ERC7913SlhDsa128sAdapter internal slhAdapter;
    MockTarget internal mockTarget;

    address internal ownerEccSigner;
    bytes32 internal ownerP256Qx;
    bytes32 internal ownerP256Qy;

    PQFixtureHelper.MlDsaKey internal mldsaKey1;
    bytes internal emergency1Pk;
    bytes internal slotHashPqPk;
    bytes internal attackerSlhPk;

    function setUp() public {
        assertEq(block.chainid, 31337, "GasBenchmarks requires chainId 31337");
        vm.warp(1_700_000_000);

        ownerEccSigner = vm.addr(OWNER_ECC_PK);
        (uint256 qx, uint256 qy) = vm.publicKeyP256(OWNER_P256_PK);
        ownerP256Qx = bytes32(qx);
        ownerP256Qy = bytes32(qy);

        mldsaKey1 = PQFixtureHelper.loadMlDsaKey("mldsaKey1");
        emergency1Pk = PQFixtureHelper.loadSlhDsaKey("emergency1");
        slotHashPqPk = PQFixtureHelper.loadSlhDsaKey("slotHashPQ");
        attackerSlhPk = PQFixtureHelper.loadSlhDsaKey("attackerSlh");

        // 1. Deploy gas meter & underlying verifiers from test contract first (leaves FIXED_DEPLOYER nonces untouched).
        gasMeter = new GasMeter();
        f1600Helper = PQFixtureHelper.deployF1600Helper();
        dilithium = new ZKNOX_dilithium(f1600Helper);
        slhVerifier = new SLHDSAVerifier();
        p256Verifier = new ERC7913P256Verifier();

        // 2. Deploy core stack deterministically from FIXED_DEPLOYER nonces 0..6.
        vm.setNonce(FIXED_DEPLOYER, 0);
        vm.startPrank(FIXED_DEPLOYER);
        entryPoint = new EntryPoint(); // nonce 0
        frameEnv = new MockFrameEnv(); // nonce 1
        validator = new HybridAgileValidator(address(frameEnv)); // nonce 2
        account = new ReferenceFrameAccount(address(frameEnv), false, address(entryPoint)); // nonce 3
        mlDsaAdapter = new ERC7913MlDsa44Adapter(address(dilithium)); // nonce 4
        slhAdapter = new ERC7913SlhDsa128sAdapter(address(slhVerifier)); // nonce 5
        mockTarget = new MockTarget(); // nonce 6

        assertEq(address(entryPoint), EXPECTED_ENTRY_POINT, "EntryPoint CREATE address mismatch");
        assertEq(address(frameEnv), EXPECTED_FRAME_ENV, "MockFrameEnv CREATE address mismatch");
        assertEq(address(validator), EXPECTED_VALIDATOR, "HybridAgileValidator CREATE address mismatch");
        assertEq(address(account), EXPECTED_ACCOUNT, "ReferenceFrameAccount CREATE address mismatch");
        assertEq(address(mlDsaAdapter), EXPECTED_MLDSA_ADAPTER, "ERC7913MlDsa44Adapter CREATE address mismatch");
        assertEq(address(slhAdapter), EXPECTED_SLHDSA_ADAPTER, "ERC7913SlhDsa128sAdapter CREATE address mismatch");
        assertEq(address(mockTarget), EXPECTED_MOCK_TARGET, "MockTarget CREATE address mismatch");
        vm.stopPrank();
    }

    // -------------------------------------------------------------------------
    // Individual Reproducible Benchmark Tests (isolated cold-verifier runs)
    // -------------------------------------------------------------------------

    function test_bench_validateUserOp_ecdsa_mldsa44() public {
        BenchResult memory r = _benchValidateUserOpEcdsaMlDsa44();
        _logSingleResult(r);
    }

    function test_bench_validateUserOp_p256_mldsa44() public {
        BenchResult memory r = _benchValidateUserOpP256MlDsa44();
        _logSingleResult(r);
    }

    function test_bench_validateUserOp_ecdsa_slhdsa128s() public {
        BenchResult memory r = _benchValidateUserOpEcdsaSlhDsa128s();
        _logSingleResult(r);
    }

    function test_bench_validateUserOp_mldsa44_slhdsa128s() public {
        BenchResult memory r = _benchValidateUserOpMlDsa44SlhDsa128s();
        _logSingleResult(r);
    }

    function test_bench_control_freeze_slhdsa128s() public {
        BenchResult memory r = _benchControlFreeze();
        _logSingleResult(r);
    }

    function test_bench_control_proposeSwap_slhdsa128s() public {
        BenchResult memory r = _benchControlProposeSwap();
        _logSingleResult(r);
    }

    function test_bench_control_executeSwap() public {
        BenchResult memory r = _benchControlExecuteSwap();
        _logSingleResult(r);
    }

    function test_bench_control_confirmSwap_ecdsa_slhdsa128s() public {
        BenchResult memory r = _benchControlConfirmSwap();
        _logSingleResult(r);
    }

    function test_bench_control_cancelSwap_ecdsa_mldsa44() public {
        BenchResult memory r = _benchControlCancelSwap();
        _logSingleResult(r);
    }

    function test_bench_control_revertSwap_ecdsa_mldsa44() public {
        BenchResult memory r = _benchControlRevertSwap();
        _logSingleResult(r);
    }

    function test_bench_8141_validateFrame_2slots() public {
        BenchResult memory r = _bench8141ValidateFrame();
        _logSingleResult(r);
    }

    function test_bench_8141_referenceAccountVerify_2slots() public {
        BenchResult memory r = _bench8141ReferenceAccountVerify();
        _logSingleResult(r);
    }

    /// @notice Runs all 12 benchmark cases from clean state snapshots and prints a verbatim Markdown table
    ///         ready for publication in `docs/gas-benchmarks.md`.
    function test_bench_printFullBenchmarkTable() public {
        uint256 baseSnap = vm.snapshotState();
        BenchResult[] memory rows = new BenchResult[](12);

        rows[0] = _benchValidateUserOpEcdsaMlDsa44();
        vm.revertToState(baseSnap);

        rows[1] = _benchValidateUserOpP256MlDsa44();
        vm.revertToState(baseSnap);

        rows[2] = _benchValidateUserOpEcdsaSlhDsa128s();
        vm.revertToState(baseSnap);

        rows[3] = _benchValidateUserOpMlDsa44SlhDsa128s();
        vm.revertToState(baseSnap);

        rows[4] = _benchControlFreeze();
        vm.revertToState(baseSnap);

        rows[5] = _benchControlProposeSwap();
        vm.revertToState(baseSnap);

        rows[6] = _benchControlExecuteSwap();
        vm.revertToState(baseSnap);

        rows[7] = _benchControlConfirmSwap();
        vm.revertToState(baseSnap);

        rows[8] = _benchControlCancelSwap();
        vm.revertToState(baseSnap);

        rows[9] = _benchControlRevertSwap();
        vm.revertToState(baseSnap);

        rows[10] = _bench8141ValidateFrame();
        vm.revertToState(baseSnap);

        rows[11] = _bench8141ReferenceAccountVerify();
        vm.revertToState(baseSnap);

        console2.log("");
        console2.log("=== pq-agile-modules Gas & Calldata Floor Benchmark Table (Osaka / EIP-7951) ===");
        console2.log(
            "| Operation | Exec Gas (cold) | Calldata (B) | Zero B | Nonzero B | Tokens | EIP-7623 Floor (21k+10t) | EIP-7976 Data (16t) | EIP-7976 Tx Floor (21k+16t) | Notes |"
        );
        console2.log("|---|---:|---:|---:|---:|---:|---:|---:|---:|---|");
        for (uint256 i = 0; i < rows.length; ++i) {
            BenchResult memory r = rows[i];
            console2.log(
                string.concat(
                    "| ",
                    r.label,
                    " | ",
                    vm.toString(r.execGas),
                    " | ",
                    vm.toString(r.calldataBytes),
                    " | ",
                    vm.toString(r.zeroBytes),
                    " | ",
                    vm.toString(r.nonzeroBytes),
                    " | ",
                    vm.toString(r.tokens),
                    " | ",
                    vm.toString(r.eip7623TxFloor),
                    " | ",
                    vm.toString(r.eip7976DataFloor),
                    " | ",
                    vm.toString(r.eip7976TxFloor),
                    " | ",
                    r.note,
                    " |"
                )
            );
        }
        console2.log("");
    }

    // -------------------------------------------------------------------------
    // Benchmark Case Implementations
    // -------------------------------------------------------------------------

    function _benchValidateUserOpEcdsaMlDsa44() internal returns (BenchResult memory) {
        _initAccount(_ecdsaMlDsaConfig());

        (PackedUserOperation memory op, AAPackedUserOperation memory aaOp, bytes32 userOpHash) = _buildUserOp(0, 202);
        bytes32 digest = validator.userOpDigest(address(account), userOpHash);
        bytes memory sig =
            _encodeTwoSigs(_signEcdsa(OWNER_ECC_PK, digest), _mlDsaEnvelope("s2_op_normal_mldsa1", digest));
        op.signature = sig;
        aaOp.signature = sig;

        bytes memory valCallData = abi.encodeCall(IERC7579Validator.validateUserOp, (op, userOpHash));
        (uint256 execGas, bool ok, bytes memory ret) =
            gasMeter.measureStaticCall(address(account), address(validator), valCallData);
        assertTrue(ok, "ECDSA+ML-DSA-44 validateUserOp reverted");
        assertEq(
            abi.decode(ret, (uint256)), ERC4337Utils.SIG_VALIDATION_SUCCESS, "ECDSA+ML-DSA-44 validateUserOp failed"
        );

        bytes memory txCalldata = _encodeHandleOpsCalldata(aaOp);
        return _buildResult(
            "4337 validateUserOp (ECDSA + ML-DSA-44)",
            execGas,
            txCalldata,
            string.concat("real ZKNox ML-DSA-44; handleOps calldata (sig=", vm.toString(sig.length), " B)")
        );
    }

    function _benchValidateUserOpP256MlDsa44() internal returns (BenchResult memory) {
        _initAccount(_p256MlDsaConfig());

        // Same deterministic UserOp at policyEpoch == 0 -> identical EIP-712 digest to `s2_op_normal_mldsa1`.
        (PackedUserOperation memory op, AAPackedUserOperation memory aaOp, bytes32 userOpHash) = _buildUserOp(0, 202);
        bytes32 digest = validator.userOpDigest(address(account), userOpHash);

        (bytes32 r, bytes32 s) = _signP256LowS(OWNER_P256_PK, digest);
        // Confirm Osaka EIP-7951 native P-256 precompile (0x100) is active rather than Solidity fallback.
        assertTrue(P256.verifyNative(digest, r, s, ownerP256Qx, ownerP256Qy), "EIP-7951 precompile 0x100 inactive");

        bytes memory sig = _encodeTwoSigs(abi.encodePacked(r, s), _mlDsaEnvelope("s2_op_normal_mldsa1", digest));
        op.signature = sig;
        aaOp.signature = sig;

        bytes memory valCallData = abi.encodeCall(IERC7579Validator.validateUserOp, (op, userOpHash));
        (uint256 execGas, bool ok, bytes memory ret) =
            gasMeter.measureStaticCall(address(account), address(validator), valCallData);
        assertTrue(ok, "P-256+ML-DSA-44 validateUserOp reverted");
        assertEq(
            abi.decode(ret, (uint256)), ERC4337Utils.SIG_VALIDATION_SUCCESS, "P-256+ML-DSA-44 validateUserOp failed"
        );

        bytes memory txCalldata = _encodeHandleOpsCalldata(aaOp);
        return _buildResult(
            "4337 validateUserOp (P-256 + ML-DSA-44)",
            execGas,
            txCalldata,
            string.concat(
                "OZ ERC7913P256Verifier (EIP-7951 0x100) + ZKNox ML-DSA-44; handleOps calldata (sig=",
                vm.toString(sig.length),
                " B)"
            )
        );
    }

    function _benchValidateUserOpEcdsaSlhDsa128s() internal returns (BenchResult memory) {
        // Initialize then uninstall/reinstall once to reach policyEpoch == 1 with cold SLH-DSA verifier.
        _initAccount(_ecdsaMlDsaConfig());
        _reinstallAtNextEpoch(_ecdsaSlhDsaConfig());
        assertEq(validator.getPolicy(address(account)).policyEpoch, 1);

        (PackedUserOperation memory op, AAPackedUserOperation memory aaOp, bytes32 userOpHash) = _buildUserOp(0, 101);
        bytes32 digest = validator.userOpDigest(address(account), userOpHash);
        bytes memory sig =
            _encodeTwoSigs(_signEcdsa(OWNER_ECC_PK, digest), _slhDsaSig("s1_op_postswap_slotHashPQ", digest));
        op.signature = sig;
        aaOp.signature = sig;

        bytes memory valCallData = abi.encodeCall(IERC7579Validator.validateUserOp, (op, userOpHash));
        (uint256 execGas, bool ok, bytes memory ret) =
            gasMeter.measureStaticCall(address(account), address(validator), valCallData);
        assertTrue(ok, "ECDSA+SLH-DSA-128s validateUserOp reverted");
        assertEq(
            abi.decode(ret, (uint256)), ERC4337Utils.SIG_VALIDATION_SUCCESS, "ECDSA+SLH-DSA-128s validateUserOp failed"
        );

        bytes memory txCalldata = _encodeHandleOpsCalldata(aaOp);
        return _buildResult(
            "4337 validateUserOp (ECDSA + SLH-DSA-128s)",
            execGas,
            txCalldata,
            string.concat("real Skale SLH-DSA-128s; handleOps calldata (sig=", vm.toString(sig.length), " B)")
        );
    }

    function _benchValidateUserOpMlDsa44SlhDsa128s() internal returns (BenchResult memory) {
        // Reach policyEpoch == 1 with Q-Day pure-PQ bunker [SLH-DSA-128s, ML-DSA-44] and cold verifiers.
        _initAccount(_ecdsaMlDsaConfig());
        _reinstallAtNextEpoch(_qDayBunkerConfig());
        assertEq(validator.getPolicy(address(account)).policyEpoch, 1);

        (PackedUserOperation memory op, AAPackedUserOperation memory aaOp, bytes32 userOpHash) = _buildUserOp(0, 505);
        bytes32 digest = validator.userOpDigest(address(account), userOpHash);
        bytes memory sig = _encodeTwoSigs(
            _slhDsaSig("s5_op_post_qday_slotHashPQ", digest), _mlDsaEnvelope("s5_op_post_qday_mldsa1", digest)
        );
        op.signature = sig;
        aaOp.signature = sig;

        bytes memory valCallData = abi.encodeCall(IERC7579Validator.validateUserOp, (op, userOpHash));
        (uint256 execGas, bool ok, bytes memory ret) =
            gasMeter.measureStaticCall(address(account), address(validator), valCallData);
        assertTrue(ok, "ML-DSA-44+SLH-DSA-128s validateUserOp reverted");
        assertEq(
            abi.decode(ret, (uint256)),
            ERC4337Utils.SIG_VALIDATION_SUCCESS,
            "ML-DSA-44+SLH-DSA-128s validateUserOp failed"
        );

        bytes memory txCalldata = _encodeHandleOpsCalldata(aaOp);
        return _buildResult(
            "4337 validateUserOp (ML-DSA-44 + SLH-DSA-128s)",
            execGas,
            txCalldata,
            string.concat(
                "Q-Day bunker (real Skale + real ZKNox); handleOps calldata (sig=", vm.toString(sig.length), " B)"
            )
        );
    }

    function _benchControlFreeze() internal returns (BenchResult memory) {
        _initAccount(_ecdsaMlDsaConfig());

        bytes32 digest = validator.controlDigest(
            address(account),
            IHybridAgileValidator.AuthKind.EMERGENCY,
            validator.actionHashFreeze(1, IHybridAgileValidator.AuthKind.EMERGENCY)
        );
        bytes memory sig = _slhDsaSig("s1_freeze1_emerg1", digest);
        bytes memory callData = abi.encodeCall(
            IHybridAgileValidator.freeze, (address(account), 1, IHybridAgileValidator.AuthKind.EMERGENCY, sig)
        );

        (uint256 execGas, bool ok,) = gasMeter.measureCall(RELAYER, address(validator), callData);
        assertTrue(ok, "freeze reverted");
        assertEq(uint8(validator.getSlot(address(account), 1).status), uint8(IHybridAgileValidator.SlotStatus.FROZEN));
        assertEq(validator.getPolicy(address(account)).emergencyNonce, 1);

        return _buildResult(
            "Control: freeze (SLH-DSA-128s emergency)", execGas, callData, "real Skale SLH-DSA-128s direct call"
        );
    }

    function _benchControlProposeSwap() internal returns (BenchResult memory) {
        _initAccount(_ecdsaMlDsaConfig());

        IHybridAgileValidator.SlotConfig memory targetSlot = _slhDsaSlot(attackerSlhPk);
        bytes32 digest = validator.controlDigest(
            address(account),
            IHybridAgileValidator.AuthKind.EMERGENCY,
            validator.actionHashProposeSwap(1, targetSlot, IHybridAgileValidator.AuthKind.EMERGENCY)
        );
        bytes memory sig = _slhDsaSig("s3_propose_attacker_emerg1", digest);
        bytes memory callData = abi.encodeCall(
            IHybridAgileValidator.proposeSwap,
            (address(account), 1, targetSlot, IHybridAgileValidator.AuthKind.EMERGENCY, sig)
        );

        (uint256 execGas, bool ok,) = gasMeter.measureCall(RELAYER, address(validator), callData);
        assertTrue(ok, "proposeSwap reverted");
        assertTrue(validator.getPolicy(address(account)).pendingSwap.active);
        assertEq(validator.getPolicy(address(account)).emergencyNonce, 1);

        return _buildResult(
            "Control: proposeSwap (SLH-DSA-128s emergency)", execGas, callData, "real Skale SLH-DSA-128s direct call"
        );
    }

    function _benchControlExecuteSwap() internal returns (BenchResult memory) {
        _initAccount(_ecdsaMlDsaConfig());

        IHybridAgileValidator.SlotConfig memory targetSlot = _slhDsaSlot(attackerSlhPk);
        bytes32 proposeDigest = validator.controlDigest(
            address(account),
            IHybridAgileValidator.AuthKind.EMERGENCY,
            validator.actionHashProposeSwap(1, targetSlot, IHybridAgileValidator.AuthKind.EMERGENCY)
        );
        vm.prank(RELAYER);
        validator.proposeSwap(
            address(account),
            1,
            targetSlot,
            IHybridAgileValidator.AuthKind.EMERGENCY,
            _slhDsaSig("s3_propose_attacker_emerg1", proposeDigest)
        );
        vm.warp(vm.getBlockTimestamp() + 48 hours);

        bytes memory callData = abi.encodeCall(IHybridAgileValidator.executeSwap, (address(account)));

        (uint256 execGas, bool ok,) = gasMeter.measureCall(RELAYER, address(validator), callData);
        assertTrue(ok, "executeSwap reverted");
        assertEq(validator.getPolicy(address(account)).policyEpoch, 1);
        assertFalse(validator.getPolicy(address(account)).pendingSwap.active);
        assertEq(
            uint8(validator.getSlot(address(account), 1).status), uint8(IHybridAgileValidator.SlotStatus.UNCONFIRMED)
        );

        return _buildResult(
            "Control: executeSwap (permissionless)",
            execGas,
            callData,
            "emergency swap path (writes unconfirmed.previousSlot)"
        );
    }

    function _benchControlConfirmSwap() internal returns (BenchResult memory) {
        _initAccount(_ecdsaMlDsaConfig());

        bytes32 freezeDigest = validator.controlDigest(
            address(account),
            IHybridAgileValidator.AuthKind.EMERGENCY,
            validator.actionHashFreeze(1, IHybridAgileValidator.AuthKind.EMERGENCY)
        );
        vm.prank(RELAYER);
        validator.freeze(
            address(account), 1, IHybridAgileValidator.AuthKind.EMERGENCY, _slhDsaSig("s1_freeze1_emerg1", freezeDigest)
        );

        IHybridAgileValidator.SlotConfig memory slhSlot = _slhDsaSlot(slotHashPqPk);
        bytes32 proposeDigest = validator.controlDigest(
            address(account),
            IHybridAgileValidator.AuthKind.EMERGENCY,
            validator.actionHashProposeSwap(1, slhSlot, IHybridAgileValidator.AuthKind.EMERGENCY)
        );
        vm.prank(RELAYER);
        validator.proposeSwap(
            address(account),
            1,
            slhSlot,
            IHybridAgileValidator.AuthKind.EMERGENCY,
            _slhDsaSig("s1_propose_slot1_slh_emerg1", proposeDigest)
        );

        vm.warp(vm.getBlockTimestamp() + 48 hours);
        validator.executeSwap(address(account));

        bytes32 confirmDigest = validator.controlDigest(
            address(account), IHybridAgileValidator.AuthKind.ALL_ORIGINAL, validator.actionHashConfirmSwap()
        );
        bytes memory sigs =
            _encodeTwoSigs(_signEcdsa(OWNER_ECC_PK, confirmDigest), _slhDsaSig("s1_confirm_slotHashPQ", confirmDigest));
        bytes memory callData = abi.encodeCall(IHybridAgileValidator.confirmSwap, (address(account), sigs));

        (uint256 execGas, bool ok,) = gasMeter.measureCall(RELAYER, address(validator), callData);
        assertTrue(ok, "confirmSwap reverted");
        assertEq(uint8(validator.getSlot(address(account), 1).status), uint8(IHybridAgileValidator.SlotStatus.ACTIVE));
        assertFalse(validator.getPolicy(address(account)).unconfirmed.active);

        return _buildResult(
            "Control: confirmSwap (ECDSA + SLH-DSA-128s)", execGas, callData, "real ECDSA + real Skale SLH-DSA-128s"
        );
    }

    function _benchControlCancelSwap() internal returns (BenchResult memory) {
        _initAccount(_ecdsaMlDsaConfig());

        bytes32 freezeDigest = validator.controlDigest(
            address(account),
            IHybridAgileValidator.AuthKind.EMERGENCY,
            validator.actionHashFreeze(1, IHybridAgileValidator.AuthKind.EMERGENCY)
        );
        vm.prank(RELAYER);
        validator.freeze(
            address(account), 1, IHybridAgileValidator.AuthKind.EMERGENCY, _slhDsaSig("s2_freeze1_emerg1", freezeDigest)
        );

        IHybridAgileValidator.SlotConfig memory attackerSlot = _slhDsaSlot(attackerSlhPk);
        bytes32 proposeDigest = validator.controlDigest(
            address(account),
            IHybridAgileValidator.AuthKind.EMERGENCY,
            validator.actionHashProposeSwap(1, attackerSlot, IHybridAgileValidator.AuthKind.EMERGENCY)
        );
        vm.prank(RELAYER);
        validator.proposeSwap(
            address(account),
            1,
            attackerSlot,
            IHybridAgileValidator.AuthKind.EMERGENCY,
            _slhDsaSig("s2_propose_attacker_emerg1", proposeDigest)
        );

        bytes32 cancelDigest = validator.controlDigest(
            address(account), IHybridAgileValidator.AuthKind.ALL_ORIGINAL, validator.actionHashCancelSwap()
        );
        bytes memory sigs =
            _encodeTwoSigs(_signEcdsa(OWNER_ECC_PK, cancelDigest), _mlDsaEnvelope("s2_cancel_mldsa1", cancelDigest));
        bytes memory callData = abi.encodeCall(IHybridAgileValidator.cancelSwap, (address(account), sigs));

        (uint256 execGas, bool ok,) = gasMeter.measureCall(RELAYER, address(validator), callData);
        assertTrue(ok, "cancelSwap reverted");
        assertFalse(validator.getPolicy(address(account)).pendingSwap.active);
        assertEq(validator.getPolicy(address(account)).ownerNonce, 1);
        assertEq(validator.getPolicy(address(account)).emergencyNonce, 2);

        return
            _buildResult(
                "Control: cancelSwap (ECDSA + ML-DSA-44)", execGas, callData, "real ECDSA + real ZKNox ML-DSA-44"
            );
    }

    function _benchControlRevertSwap() internal returns (BenchResult memory) {
        _initAccount(_ecdsaMlDsaConfig());

        IHybridAgileValidator.SlotConfig memory attackerSlot = _slhDsaSlot(attackerSlhPk);
        bytes32 proposeDigest = validator.controlDigest(
            address(account),
            IHybridAgileValidator.AuthKind.EMERGENCY,
            validator.actionHashProposeSwap(1, attackerSlot, IHybridAgileValidator.AuthKind.EMERGENCY)
        );
        vm.prank(RELAYER);
        validator.proposeSwap(
            address(account),
            1,
            attackerSlot,
            IHybridAgileValidator.AuthKind.EMERGENCY,
            _slhDsaSig("s3_propose_attacker_emerg1", proposeDigest)
        );

        vm.warp(vm.getBlockTimestamp() + 48 hours);
        validator.executeSwap(address(account));

        bytes32 revertDigest = validator.controlDigest(
            address(account), IHybridAgileValidator.AuthKind.ALL_ORIGINAL, validator.actionHashRevertSwap()
        );
        bytes memory sigs =
            _encodeTwoSigs(_signEcdsa(OWNER_ECC_PK, revertDigest), _mlDsaEnvelope("s3_revert_mldsa1", revertDigest));
        bytes memory callData = abi.encodeCall(IHybridAgileValidator.revertSwap, (address(account), sigs));

        (uint256 execGas, bool ok,) = gasMeter.measureCall(RELAYER, address(validator), callData);
        assertTrue(ok, "revertSwap reverted");
        assertEq(validator.getPolicy(address(account)).policyEpoch, 2);
        assertFalse(validator.getPolicy(address(account)).unconfirmed.active);
        assertEq(uint8(validator.getSlot(address(account), 1).status), uint8(IHybridAgileValidator.SlotStatus.ACTIVE));

        return
            _buildResult(
                "Control: revertSwap (ECDSA + ML-DSA-44)", execGas, callData, "real ECDSA + real ZKNox ML-DSA-44"
            );
    }

    function _bench8141ValidateFrame() internal returns (BenchResult memory) {
        bytes32 sigHash = keccak256("bench-8141-validateFrame");
        _setup8141TwoSlotAccountAndClaims(sigHash);

        bytes memory callData = abi.encodeCall(IFrameValidator.validateFrame, (""));

        (uint256 execGas, bool ok, bytes memory ret) =
            gasMeter.measureStaticCall(address(account), address(validator), callData);
        assertTrue(ok, "8141 validateFrame reverted");
        assertEq(abi.decode(ret, (uint8)), FrameConstants.APPROVE_EXECUTION_AND_PAYMENT, "8141 validateFrame != 0x3");

        return _buildResult(
            "8141 HybridAgileValidator.validateFrame (0x81a1 + 0x81a3)", execGas, callData, NOTE_8141_ESTIMATE
        );
    }

    function _bench8141ReferenceAccountVerify() internal returns (BenchResult memory) {
        bytes32 sigHash = keccak256("bench-8141-verify");
        _setup8141TwoSlotAccountAndClaims(sigHash);

        bytes memory verifyData = abi.encodePacked(address(validator));
        bytes memory callData = abi.encodeCall(IERC8286FrameAccount.verify, (verifyData));

        (uint256 execGas, bool ok, bytes memory ret) =
            gasMeter.measureCall(FrameConstants.ENTRY_POINT, address(account), callData);
        assertTrue(ok, "8141 account.verify reverted");
        assertEq(abi.decode(ret, (uint8)), FrameConstants.APPROVE_EXECUTION_AND_PAYMENT, "8141 account.verify != 0x3");
        assertTrue(frameEnv.senderApproved(), "8141 senderApproved not set");
        assertEq(frameEnv.payer(), address(account), "8141 payer not set");

        return
            _buildResult("8141 ReferenceFrameAccount.verify (0x81a1 + 0x81a3)", execGas, callData, NOTE_8141_ESTIMATE);
    }

    // -------------------------------------------------------------------------
    // Setup & Config Helpers
    // -------------------------------------------------------------------------

    function _initAccount(IHybridAgileValidator.InitConfig memory cfg) internal {
        vm.prank(FIXED_DEPLOYER);
        account.initialize(address(validator), abi.encode(cfg));
    }

    function _reinstallAtNextEpoch(IHybridAgileValidator.InitConfig memory cfg) internal {
        vm.startPrank(address(account));
        account.uninstallModule(FrameConstants.MODULE_TYPE_FRAME_VALIDATOR, address(validator), "");
        account.uninstallModule(MODULE_TYPE_VALIDATOR, address(validator), "");
        account.installModule(MODULE_TYPE_VALIDATOR, address(validator), abi.encode(cfg));
        account.installModule(FrameConstants.MODULE_TYPE_FRAME_VALIDATOR, address(validator), "");
        vm.stopPrank();
    }

    function _eccSlot() internal view returns (IHybridAgileValidator.SlotConfig memory) {
        return IHybridAgileValidator.SlotConfig({
            signer: abi.encodePacked(ownerEccSigner),
            frameVerifier: address(0),
            frameKey: bytes32(0),
            family: IHybridAgileValidator.AlgoFamily.CLASSICAL_ECC
        });
    }

    function _p256Slot() internal view returns (IHybridAgileValidator.SlotConfig memory) {
        return IHybridAgileValidator.SlotConfig({
            signer: abi.encodePacked(address(p256Verifier), ownerP256Qx, ownerP256Qy),
            frameVerifier: address(0),
            frameKey: bytes32(0),
            family: IHybridAgileValidator.AlgoFamily.CLASSICAL_ECC
        });
    }

    function _mlDsaSlot(bytes32 pkHash) internal view returns (IHybridAgileValidator.SlotConfig memory) {
        return IHybridAgileValidator.SlotConfig({
            signer: abi.encodePacked(address(mlDsaAdapter), pkHash),
            frameVerifier: address(0),
            frameKey: bytes32(0),
            family: IHybridAgileValidator.AlgoFamily.LATTICE_MLDSA
        });
    }

    function _slhDsaSlot(bytes memory pk) internal view returns (IHybridAgileValidator.SlotConfig memory) {
        return IHybridAgileValidator.SlotConfig({
            signer: abi.encodePacked(address(slhAdapter), pk),
            frameVerifier: address(0),
            frameKey: bytes32(0),
            family: IHybridAgileValidator.AlgoFamily.HASH_SLHDSA
        });
    }

    function _ecdsaMlDsaConfig() internal view returns (IHybridAgileValidator.InitConfig memory) {
        IHybridAgileValidator.SlotConfig[] memory slots = new IHybridAgileValidator.SlotConfig[](2);
        slots[0] = _eccSlot();
        slots[1] = _mlDsaSlot(mldsaKey1.pkHash);
        return IHybridAgileValidator.InitConfig({
            slots: slots,
            emergencySigner: abi.encodePacked(address(slhAdapter), emergency1Pk),
            emergencyFamily: IHybridAgileValidator.AlgoFamily.HASH_SLHDSA,
            timelockDelay: 48 hours
        });
    }

    function _p256MlDsaConfig() internal view returns (IHybridAgileValidator.InitConfig memory) {
        IHybridAgileValidator.SlotConfig[] memory slots = new IHybridAgileValidator.SlotConfig[](2);
        slots[0] = _p256Slot();
        slots[1] = _mlDsaSlot(mldsaKey1.pkHash);
        return IHybridAgileValidator.InitConfig({
            slots: slots,
            emergencySigner: abi.encodePacked(address(slhAdapter), emergency1Pk),
            emergencyFamily: IHybridAgileValidator.AlgoFamily.HASH_SLHDSA,
            timelockDelay: 48 hours
        });
    }

    function _ecdsaSlhDsaConfig() internal view returns (IHybridAgileValidator.InitConfig memory) {
        IHybridAgileValidator.SlotConfig[] memory slots = new IHybridAgileValidator.SlotConfig[](2);
        slots[0] = _eccSlot();
        slots[1] = _slhDsaSlot(slotHashPqPk);
        return IHybridAgileValidator.InitConfig({
            slots: slots,
            emergencySigner: abi.encodePacked(address(slhAdapter), emergency1Pk),
            emergencyFamily: IHybridAgileValidator.AlgoFamily.HASH_SLHDSA,
            timelockDelay: 48 hours
        });
    }

    function _qDayBunkerConfig() internal view returns (IHybridAgileValidator.InitConfig memory) {
        IHybridAgileValidator.SlotConfig[] memory slots = new IHybridAgileValidator.SlotConfig[](2);
        slots[0] = _slhDsaSlot(slotHashPqPk);
        slots[1] = _mlDsaSlot(mldsaKey1.pkHash);
        return IHybridAgileValidator.InitConfig({
            slots: slots,
            emergencySigner: abi.encodePacked(address(slhAdapter), emergency1Pk),
            emergencyFamily: IHybridAgileValidator.AlgoFamily.HASH_SLHDSA,
            timelockDelay: 48 hours
        });
    }

    function _setup8141TwoSlotAccountAndClaims(bytes32 sigHash) internal {
        bytes32 secpKey = bytes32(uint256(uint160(ownerEccSigner)));
        bytes32 leanSphincsKey = keccak256("leanSPHINCS-pk-bench");

        IHybridAgileValidator.SlotConfig[] memory slots = new IHybridAgileValidator.SlotConfig[](2);
        slots[0] = IHybridAgileValidator.SlotConfig({
            signer: abi.encodePacked(ownerEccSigner),
            frameVerifier: FrameConstants.SECP256K1_VERIFIER,
            frameKey: secpKey,
            family: IHybridAgileValidator.AlgoFamily.CLASSICAL_ECC
        });
        slots[1] = IHybridAgileValidator.SlotConfig({
            signer: abi.encodePacked(address(slhAdapter), slotHashPqPk),
            frameVerifier: FrameConstants.LEANSPHINCS_VERIFIER,
            frameKey: leanSphincsKey,
            family: IHybridAgileValidator.AlgoFamily.HASH_LEANSPHINCS
        });

        _initAccount(
            IHybridAgileValidator.InitConfig({
                slots: slots,
                emergencySigner: abi.encodePacked(address(slhAdapter), emergency1Pk),
                emergencyFamily: IHybridAgileValidator.AlgoFamily.HASH_SLHDSA,
                timelockDelay: 48 hours
            })
        );

        frameEnv.clearClaims();
        MockFrameEnv.FrameDesc[] memory frames = new MockFrameEnv.FrameDesc[](4);
        frames[0] = MockFrameEnv.FrameDesc({
            mode: FrameConstants.FRAME_MODE_PROOF,
            flags: 0,
            target: FrameConstants.SECP256K1_VERIFIER,
            value: 0,
            dataLength: 96,
            status: 1
        });
        frames[1] = MockFrameEnv.FrameDesc({
            mode: FrameConstants.FRAME_MODE_PROOF,
            flags: 0,
            target: FrameConstants.LEANSPHINCS_VERIFIER,
            value: 0,
            dataLength: 1024,
            status: 1
        });
        frames[2] = MockFrameEnv.FrameDesc({
            mode: FrameConstants.FRAME_MODE_VERIFY,
            flags: FrameConstants.APPROVE_EXECUTION_AND_PAYMENT,
            target: address(0),
            value: 0,
            dataLength: 20,
            status: 0
        });
        frames[3] = MockFrameEnv.FrameDesc({
            mode: FrameConstants.FRAME_MODE_SENDER, flags: 0, target: address(0), value: 0, dataLength: 128, status: 0
        });

        frameEnv.setFrames(frames);
        frameEnv.setTxContext(address(account), sigHash, 2);
        frameEnv.addClaim(FrameConstants.SECP256K1_VERIFIER, secpKey, sigHash);
        frameEnv.addClaim(FrameConstants.LEANSPHINCS_VERIFIER, leanSphincsKey, sigHash);
    }

    // -------------------------------------------------------------------------
    // Signing, UserOp & Calldata-Floor Calculation Helpers
    // -------------------------------------------------------------------------

    function _signEcdsa(uint256 pk, bytes32 digest) internal pure returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(pk, digest);
        return abi.encodePacked(r, s, v);
    }

    function _signP256LowS(uint256 pk, bytes32 digest) internal pure returns (bytes32 r, bytes32 s) {
        (r, s) = vm.signP256(pk, digest);
        if (uint256(s) > P256.N / 2) {
            s = bytes32(P256.N - uint256(s));
        }
    }

    function _mlDsaEnvelope(string memory vectorName, bytes32 expectedDigest) internal view returns (bytes memory) {
        PQFixtureHelper.MlDsaVector memory vec = PQFixtureHelper.loadMlDsaVector(vectorName);
        assertEq(vec.digest, expectedDigest, string.concat("ML-DSA digest mismatch: ", vectorName));
        return abi.encodePacked(vec.expandedPk, vec.signature);
    }

    function _slhDsaSig(string memory vectorName, bytes32 expectedDigest) internal view returns (bytes memory) {
        PQFixtureHelper.SlhDsaVector memory vec = PQFixtureHelper.loadSlhDsaVector(vectorName);
        assertEq(vec.digest, expectedDigest, string.concat("SLH-DSA digest mismatch: ", vectorName));
        return vec.signature;
    }

    function _encodeTwoSigs(bytes memory sig0, bytes memory sig1) internal pure returns (bytes memory) {
        bytes[] memory sigs = new bytes[](2);
        sigs[0] = sig0;
        sigs[1] = sig1;
        return abi.encode(sigs);
    }

    function _validatorNonce(uint64 seq) internal view returns (uint256) {
        return (uint256(uint160(address(validator))) << 96) | uint256(seq);
    }

    function _buildUserOp(uint64 seq, uint256 targetVal)
        internal
        view
        returns (PackedUserOperation memory op, AAPackedUserOperation memory aaOp, bytes32 userOpHash)
    {
        bytes memory execCalldata =
            abi.encodePacked(address(mockTarget), uint256(0), abi.encodeCall(MockTarget.setValue, (targetVal)));
        bytes memory callData = abi.encodeCall(IERC7579Execution.execute, (SINGLE_DEFAULT_MODE, execCalldata));
        uint256 nonce = _validatorNonce(seq);
        bytes32 accountGasLimits = bytes32((uint256(VERIFICATION_GAS_LIMIT) << 128) | uint256(CALL_GAS_LIMIT));
        bytes32 gasFees = bytes32((uint256(MAX_PRIORITY_FEE_PER_GAS) << 128) | uint256(MAX_FEE_PER_GAS));

        op = PackedUserOperation({
            sender: address(account),
            nonce: nonce,
            initCode: "",
            callData: callData,
            accountGasLimits: accountGasLimits,
            preVerificationGas: PRE_VERIFICATION_GAS,
            gasFees: gasFees,
            paymasterAndData: "",
            signature: ""
        });

        aaOp = AAPackedUserOperation({
            sender: address(account),
            nonce: nonce,
            initCode: "",
            callData: callData,
            accountGasLimits: accountGasLimits,
            preVerificationGas: PRE_VERIFICATION_GAS,
            gasFees: gasFees,
            paymasterAndData: "",
            signature: ""
        });

        userOpHash = entryPoint.getUserOpHash(aaOp);
    }

    function _encodeHandleOpsCalldata(AAPackedUserOperation memory aaOp) internal pure returns (bytes memory) {
        AAPackedUserOperation[] memory ops = new AAPackedUserOperation[](1);
        ops[0] = aaOp;
        return abi.encodeCall(EntryPoint.handleOps, (ops, BENEFICIARY));
    }

    function _countCalldataBytes(bytes memory data) internal pure returns (uint256 zeroBytes, uint256 nonzeroBytes) {
        uint256 len = data.length;
        for (uint256 i = 0; i < len; ++i) {
            if (data[i] == 0x00) {
                unchecked {
                    ++zeroBytes;
                }
            } else {
                unchecked {
                    ++nonzeroBytes;
                }
            }
        }
    }

    function _buildResult(string memory label, uint256 execGas, bytes memory callData, string memory note)
        internal
        pure
        returns (BenchResult memory r)
    {
        (uint256 z, uint256 nz) = _countCalldataBytes(callData);
        uint256 tokens = z + 4 * nz;
        r = BenchResult({
            label: label,
            execGas: execGas,
            calldataBytes: callData.length,
            zeroBytes: z,
            nonzeroBytes: nz,
            tokens: tokens,
            eip7623TxFloor: BASE_TX_GAS + EIP7623_FLOOR_PER_TOKEN * tokens,
            eip7976DataFloor: EIP7976_FLOOR_PER_TOKEN * tokens,
            eip7976TxFloor: BASE_TX_GAS + EIP7976_FLOOR_PER_TOKEN * tokens,
            note: note
        });
    }

    function _logSingleResult(BenchResult memory r) internal pure {
        console2.log("Benchmark:", r.label);
        console2.log("  execGas:         ", r.execGas);
        console2.log("  calldataBytes:   ", r.calldataBytes);
        console2.log("  zeroBytes:       ", r.zeroBytes);
        console2.log("  nonzeroBytes:    ", r.nonzeroBytes);
        console2.log("  tokens:          ", r.tokens);
        console2.log("  EIP-7623 (21k+10t):", r.eip7623TxFloor);
        console2.log("  EIP-7976 (16t):    ", r.eip7976DataFloor);
        console2.log("  EIP-7976 (21k+16t):", r.eip7976TxFloor);
        console2.log("  note:            ", r.note);
    }
}
