// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Test, console2} from "forge-std/Test.sol";
import {EntryPoint} from "account-abstraction/core/EntryPoint.sol";
import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {
    ERC7579Utils,
    Mode,
    ModeSelector,
    ModePayload
} from "@openzeppelin/contracts/account/utils/draft-ERC7579Utils.sol";
import {IERC1271} from "@openzeppelin/contracts/interfaces/IERC1271.sol";
import {IERC7579Execution, MODULE_TYPE_VALIDATOR} from "@openzeppelin/contracts/interfaces/draft-IERC7579.sol";
import {ZKNOX_dilithium} from "ethdilithium/ZKNOX_dilithium.sol";
import {SLHDSAVerifier} from "slhdsa-solidity/SLHDSAVerifier.sol";

import {FrameConstants} from "../../src/frame/FrameConstants.sol";
import {IHybridAgileValidator} from "../../src/interfaces/IHybridAgileValidator.sol";
import {HybridAgileValidator} from "../../src/modules/HybridAgileValidator.sol";
import {ReferenceFrameAccount} from "../../src/reference/ReferenceFrameAccount.sol";
import {ERC7913MlDsa44Adapter} from "../../src/verifiers/ERC7913MlDsa44Adapter.sol";
import {ERC7913SlhDsa128sAdapter} from "../../src/verifiers/ERC7913SlhDsa128sAdapter.sol";
import {PQFixtureHelper} from "../helpers/PQFixtureHelper.sol";
import {MockFrameEnv} from "../mocks/MockFrameEnv.sol";
import {MockTarget} from "../mocks/MockTarget.sol";

/// @title Scenarios4337Test
/// @notice End-to-end ERC-4337 (real EntryPoint v0.9) threat-model Scenarios 1-5 using REAL committed
///         NIST FIPS 204 ML-DSA-44 (`ZKNOX_dilithium`) and NIST FIPS 205 SLH-DSA-SHA2-128s (`SLHDSAVerifier`)
///         signatures with zero FFI (`ffi = false`).
contract Scenarios4337Test is Test {
    bytes4 internal constant ERC1271_MAGIC = IERC1271.isValidSignature.selector;
    bytes4 internal constant ERC1271_INVALID = bytes4(0xffffffff);

    // Deterministic CREATE deployer and expected addresses shared verbatim with `scripts/gen_fixtures.py` (chainId=31337).
    address internal constant FIXED_DEPLOYER = 0x1111111111111111111111111111111111111111;
    address internal constant EXPECTED_ENTRY_POINT = 0x8F7a45eBDe059392E46A46DCc14AB24681A961Ea;
    address internal constant EXPECTED_FRAME_ENV = 0x15452EC016c4dc8c549E7fe6Ff4b26324Ea8b7A4;
    address internal constant EXPECTED_VALIDATOR = 0x39c2540Cc64C8562269200ee459DC2853aAB9d87;
    address internal constant EXPECTED_ACCOUNT = 0xb35b8b030a4BC592Ea8ccf3684512CE083f108dC;
    address internal constant EXPECTED_MLDSA_ADAPTER = 0xE52DD5d8BaB96cAcdE411Df0F1Fc4d5075eb563c;
    address internal constant EXPECTED_SLHDSA_ADAPTER = 0xa0BCB2140DcE5CF8DD708C6C2174248B8E4279c0;
    address internal constant EXPECTED_MOCK_TARGET = 0x6FF1019c622e4641f86F4Bb7232B7901B8D20DB6;

    // Shared Scenario constants matching `scripts/gen_fixtures.py`.
    address internal constant DAPP_SENDER = 0x2222222222222222222222222222222222222222;
    bytes32 internal constant ERC1271_MSG_HASH = keccak256("pq-agile-scenario1-erc1271-order");

    // High verificationGasLimit for real ML-DSA-44 + SLH-DSA-128s inside EntryPoint.handleOps.
    uint128 internal constant VERIFICATION_GAS_LIMIT = 8_000_000;
    uint128 internal constant CALL_GAS_LIMIT = 500_000;
    uint256 internal constant PRE_VERIFICATION_GAS = 100_000;
    uint128 internal constant MAX_PRIORITY_FEE_PER_GAS = 1 gwei;
    uint128 internal constant MAX_FEE_PER_GAS = 1 gwei;

    address internal constant BUNDLER = address(0xB01D1E4);
    address payable internal constant BENEFICIARY = payable(address(0xBEEF));
    address internal constant RELAYER = address(0xAE1A7E4);

    uint256 internal constant OWNER_ECC_PK = 0xA11CE;
    uint256 internal constant ATTACKER_ECC_PK = 0xBAD01;

    bytes32 internal immutable SINGLE_DEFAULT_MODE = Mode.unwrap(
        ERC7579Utils.encodeMode(
            ERC7579Utils.CALLTYPE_SINGLE,
            ERC7579Utils.EXECTYPE_DEFAULT,
            ModeSelector.wrap(bytes4(0)),
            ModePayload.wrap(bytes22(0))
        )
    );

    // Underlying PQ verifiers (deployed from test contract first so FIXED_DEPLOYER nonces stay pinned).
    address internal f1600Helper;
    ZKNOX_dilithium internal dilithium;
    SLHDSAVerifier internal slhVerifier;

    // Deterministic CREATE-deployed core contracts (FIXED_DEPLOYER nonces 0..6).
    EntryPoint internal entryPoint;
    MockFrameEnv internal frameEnv;
    HybridAgileValidator internal validator;
    ReferenceFrameAccount internal account;
    ERC7913MlDsa44Adapter internal mlDsaAdapter;
    ERC7913SlhDsa128sAdapter internal slhAdapter;
    MockTarget internal mockTarget;

    address internal ownerEccSigner;

    // Loaded real NIST PQ keys from committed fixtures.
    PQFixtureHelper.MlDsaKey internal mldsaKey1;
    PQFixtureHelper.MlDsaKey internal mldsaKey2;
    bytes internal emergency1Pk;
    bytes internal emergency2Pk;
    bytes internal slotHashPqPk;
    bytes internal attackerSlhPk;

    function setUp() public {
        assertEq(block.chainid, 31337, "Scenarios4337 requires chainId 31337");
        vm.warp(1_700_000_000);

        ownerEccSigner = vm.addr(OWNER_ECC_PK);

        // Load real NIST PQ keys from committed JSON fixtures (zero FFI).
        mldsaKey1 = PQFixtureHelper.loadMlDsaKey("mldsaKey1");
        mldsaKey2 = PQFixtureHelper.loadMlDsaKey("mldsaKey2");
        emergency1Pk = PQFixtureHelper.loadSlhDsaKey("emergency1");
        emergency2Pk = PQFixtureHelper.loadSlhDsaKey("emergency2");
        slotHashPqPk = PQFixtureHelper.loadSlhDsaKey("slotHashPQ");
        attackerSlhPk = PQFixtureHelper.loadSlhDsaKey("attackerSlh");

        // 1. Deploy underlying PQ verifiers from test contract first (does not touch FIXED_DEPLOYER nonces).
        f1600Helper = PQFixtureHelper.deployF1600Helper();
        dilithium = new ZKNOX_dilithium(f1600Helper);
        slhVerifier = new SLHDSAVerifier();

        // 2. Deploy core stack deterministically from FIXED_DEPLOYER at nonces 0..6.
        vm.setNonce(FIXED_DEPLOYER, 0);
        vm.startPrank(FIXED_DEPLOYER);
        entryPoint = new EntryPoint(); // nonce 0
        frameEnv = new MockFrameEnv(); // nonce 1
        validator = new HybridAgileValidator(address(frameEnv)); // nonce 2
        account = new ReferenceFrameAccount(address(frameEnv), false, address(entryPoint)); // nonce 3
        mlDsaAdapter = new ERC7913MlDsa44Adapter(address(dilithium)); // nonce 4
        slhAdapter = new ERC7913SlhDsa128sAdapter(address(slhVerifier)); // nonce 5
        mockTarget = new MockTarget(); // nonce 6

        // Assert all 7 deterministic CREATE addresses match `scripts/gen_fixtures.py` verbatim.
        assertEq(address(entryPoint), EXPECTED_ENTRY_POINT, "EntryPoint CREATE address mismatch");
        assertEq(address(frameEnv), EXPECTED_FRAME_ENV, "MockFrameEnv CREATE address mismatch");
        assertEq(address(validator), EXPECTED_VALIDATOR, "HybridAgileValidator CREATE address mismatch");
        assertEq(address(account), EXPECTED_ACCOUNT, "ReferenceFrameAccount CREATE address mismatch");
        assertEq(address(mlDsaAdapter), EXPECTED_MLDSA_ADAPTER, "ERC7913MlDsa44Adapter CREATE address mismatch");
        assertEq(address(slhAdapter), EXPECTED_SLHDSA_ADAPTER, "ERC7913SlhDsa128sAdapter CREATE address mismatch");
        assertEq(address(mockTarget), EXPECTED_MOCK_TARGET, "MockTarget CREATE address mismatch");

        // FIXED_DEPLOYER is `_DEPLOYER` of `account`, authorized to call one-time `initialize`.
        account.initialize(address(validator), abi.encode(_initialConfig()));
        vm.stopPrank();

        vm.deal(address(account), 10 ether);
    }

    // -------------------------------------------------------------------------
    // Helpers
    // -------------------------------------------------------------------------

    function _eccSlot() internal view returns (IHybridAgileValidator.SlotConfig memory) {
        return IHybridAgileValidator.SlotConfig({
            signer: abi.encodePacked(ownerEccSigner),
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

    function _initialConfig() internal view returns (IHybridAgileValidator.InitConfig memory) {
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

    function _signEcdsa(uint256 pk, bytes32 digest) internal pure returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(pk, digest);
        return abi.encodePacked(r, s, v);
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

    function _buildUserOp(uint64 seq, uint256 targetVal) internal view returns (PackedUserOperation memory op) {
        bytes memory execCalldata =
            abi.encodePacked(address(mockTarget), uint256(0), abi.encodeCall(MockTarget.setValue, (targetVal)));
        bytes memory callData = abi.encodeCall(IERC7579Execution.execute, (SINGLE_DEFAULT_MODE, execCalldata));

        op = PackedUserOperation({
            sender: address(account),
            nonce: _validatorNonce(seq),
            initCode: "",
            callData: callData,
            accountGasLimits: bytes32((uint256(VERIFICATION_GAS_LIMIT) << 128) | uint256(CALL_GAS_LIMIT)),
            preVerificationGas: PRE_VERIFICATION_GAS,
            gasFees: bytes32((uint256(MAX_PRIORITY_FEE_PER_GAS) << 128) | uint256(MAX_FEE_PER_GAS)),
            paymasterAndData: "",
            signature: ""
        });
    }

    function _handleSingleOp(PackedUserOperation memory op) internal {
        PackedUserOperation[] memory ops = new PackedUserOperation[](1);
        ops[0] = op;
        vm.prank(BUNDLER, BUNDLER);
        entryPoint.handleOps(ops, BENEFICIARY);
    }

    function _expectHandleOpAA24(PackedUserOperation memory op) internal {
        PackedUserOperation[] memory ops = new PackedUserOperation[](1);
        ops[0] = op;
        vm.prank(BUNDLER, BUNDLER);
        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA24 signature error"));
        entryPoint.handleOps(ops, BENEFICIARY);
    }

    // -------------------------------------------------------------------------
    // Scenario 1: Lattice Compromised -> Freeze, Swap to SLH-DSA, Confirm, Old 1271 Invalidated
    // -------------------------------------------------------------------------

    function test_scenario1_latticeCompromised_freezeSwapConfirmAndOld1271Invalidated() public {
        // 0. Capture a valid pre-swap ERC-1271 signature at policyEpoch == 0 (ECDSA + real ML-DSA-44).
        bytes32 erc1271Digest0 = validator.erc1271Digest(address(account), DAPP_SENDER, ERC1271_MSG_HASH);
        bytes memory preSwap1271Sig = abi.encodePacked(
            address(validator),
            _encodeTwoSigs(
                _signEcdsa(OWNER_ECC_PK, erc1271Digest0), _mlDsaEnvelope("s1_erc1271_epoch0_mldsa1", erc1271Digest0)
            )
        );
        vm.prank(DAPP_SENDER);
        assertEq(account.isValidSignature(ERC1271_MSG_HASH, preSwap1271Sig), ERC1271_MAGIC);

        // 1. Compromised-lattice attacker attempts real EntryPoint.handleOps with real ML-DSA-44 + bogus ECDSA -> AA24!
        PackedUserOperation memory attackerOp = _buildUserOp(0, 999);
        bytes32 attackerDigest = validator.userOpDigest(address(account), entryPoint.getUserOpHash(attackerOp));
        attackerOp.signature = _encodeTwoSigs(
            _signEcdsa(ATTACKER_ECC_PK, attackerDigest), _mlDsaEnvelope("s1_op_attacker_mldsa1", attackerDigest)
        );
        _expectHandleOpAA24(attackerOp);
        assertEq(mockTarget.value(), 0);

        // 2. Owner uses real SLH-DSA-128s emergency key to freeze Slot 1 immediately.
        bytes32 freezeDigest = validator.controlDigest(
            address(account),
            IHybridAgileValidator.AuthKind.EMERGENCY,
            validator.actionHashFreeze(1, IHybridAgileValidator.AuthKind.EMERGENCY)
        );
        vm.prank(RELAYER);
        validator.freeze(
            address(account), 1, IHybridAgileValidator.AuthKind.EMERGENCY, _slhDsaSig("s1_freeze1_emerg1", freezeDigest)
        );
        assertEq(uint8(validator.getSlot(address(account), 1).status), uint8(IHybridAgileValidator.SlotStatus.FROZEN));

        // Even the valid pre-swap ERC-1271 signature is halted immediately while Slot 1 is FROZEN (S1).
        vm.prank(DAPP_SENDER);
        assertEq(account.isValidSignature(ERC1271_MSG_HASH, preSwap1271Sig), ERC1271_INVALID);

        // 3. Owner uses real SLH-DSA-128s emergency key to proposeSwap(1, slhDsaSlot) (cross-family HASH replacement).
        IHybridAgileValidator.SlotConfig memory slhDsaSlot = _slhDsaSlot(slotHashPqPk);
        bytes32 proposeDigest = validator.controlDigest(
            address(account),
            IHybridAgileValidator.AuthKind.EMERGENCY,
            validator.actionHashProposeSwap(1, slhDsaSlot, IHybridAgileValidator.AuthKind.EMERGENCY)
        );
        vm.prank(RELAYER);
        validator.proposeSwap(
            address(account),
            1,
            slhDsaSlot,
            IHybridAgileValidator.AuthKind.EMERGENCY,
            _slhDsaSig("s1_propose_slot1_slh_emerg1", proposeDigest)
        );

        // 4. Warp 48 hours and permissionlessly executeSwap -> policyEpoch increments to 1, Slot 1 becomes UNCONFIRMED.
        vm.warp(block.timestamp + 48 hours);
        validator.executeSwap(address(account));
        assertEq(validator.getPolicy(address(account)).policyEpoch, 1);
        assertEq(
            uint8(validator.getSlot(address(account), 1).status), uint8(IHybridAgileValidator.SlotStatus.UNCONFIRMED)
        );

        // 5. Owner confirms swap with ECDSA + new real SLH-DSA-128s (slotHashPQ) -> Slot 1 becomes ACTIVE.
        bytes32 confirmDigest = validator.controlDigest(
            address(account), IHybridAgileValidator.AuthKind.ALL_ORIGINAL, validator.actionHashConfirmSwap()
        );
        vm.prank(RELAYER);
        validator.confirmSwap(
            address(account),
            _encodeTwoSigs(_signEcdsa(OWNER_ECC_PK, confirmDigest), _slhDsaSig("s1_confirm_slotHashPQ", confirmDigest))
        );
        assertEq(uint8(validator.getSlot(address(account), 1).status), uint8(IHybridAgileValidator.SlotStatus.ACTIVE));
        assertFalse(validator.getPolicy(address(account)).classicalRetired);

        // 6. Post-swap real EntryPoint.handleOps succeeds with real ECDSA + real SLH-DSA-128s and mutates MockTarget!
        PackedUserOperation memory postSwapOp = _buildUserOp(0, 101);
        bytes32 postSwapDigest = validator.userOpDigest(address(account), entryPoint.getUserOpHash(postSwapOp));
        postSwapOp.signature = _encodeTwoSigs(
            _signEcdsa(OWNER_ECC_PK, postSwapDigest), _slhDsaSig("s1_op_postswap_slotHashPQ", postSwapDigest)
        );
        _handleSingleOp(postSwapOp);
        assertEq(mockTarget.value(), 101);
        assertEq(mockTarget.lastCaller(), address(account));

        // 7. Pre-swap ERC-1271 signature (signed at policyEpoch == 0) is permanently invalidated (S4),
        //    while a fresh policyEpoch == 1 ERC-1271 signature with ECDSA + SLH-DSA-128s succeeds!
        vm.prank(DAPP_SENDER);
        assertEq(account.isValidSignature(ERC1271_MSG_HASH, preSwap1271Sig), ERC1271_INVALID);

        bytes32 erc1271Digest1 = validator.erc1271Digest(address(account), DAPP_SENDER, ERC1271_MSG_HASH);
        bytes memory postSwap1271Sig = abi.encodePacked(
            address(validator),
            _encodeTwoSigs(
                _signEcdsa(OWNER_ECC_PK, erc1271Digest1), _slhDsaSig("s1_erc1271_epoch1_slotHashPQ", erc1271Digest1)
            )
        );
        vm.prank(DAPP_SENDER);
        assertEq(account.isValidSignature(ERC1271_MSG_HASH, postSwap1271Sig), ERC1271_MAGIC);
    }

    // -------------------------------------------------------------------------
    // Scenario 2: Stolen Emergency Key -> Owner Responds Within Timelock
    // -------------------------------------------------------------------------

    function test_scenario2_stolenEmergencyKey_ownerRespondsInTime() public {
        // 1. Stolen real SLH-DSA-128s emergency key freezes Slot 1 and proposes swapping Slot 1 to attacker's key.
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

        // 2. Owner responds in time with ALL original slots (ECDSA + real ML-DSA-44):
        //    cancelSwap -> unfreeze(1) -> rotateEmergencyKey(emergency2).
        bytes32 cancelDigest = validator.controlDigest(
            address(account), IHybridAgileValidator.AuthKind.ALL_ORIGINAL, validator.actionHashCancelSwap()
        );
        vm.prank(RELAYER);
        validator.cancelSwap(
            address(account),
            _encodeTwoSigs(_signEcdsa(OWNER_ECC_PK, cancelDigest), _mlDsaEnvelope("s2_cancel_mldsa1", cancelDigest))
        );
        assertFalse(validator.getPolicy(address(account)).pendingSwap.active);

        bytes32 unfreezeDigest = validator.controlDigest(
            address(account), IHybridAgileValidator.AuthKind.ALL_ORIGINAL, validator.actionHashUnfreeze(1)
        );
        vm.prank(RELAYER);
        validator.unfreeze(
            address(account),
            1,
            _encodeTwoSigs(
                _signEcdsa(OWNER_ECC_PK, unfreezeDigest), _mlDsaEnvelope("s2_unfreeze1_mldsa1", unfreezeDigest)
            )
        );
        assertEq(uint8(validator.getSlot(address(account), 1).status), uint8(IHybridAgileValidator.SlotStatus.ACTIVE));

        bytes memory emerg2Signer = abi.encodePacked(address(slhAdapter), emergency2Pk);
        bytes32 rotateDigest = validator.controlDigest(
            address(account),
            IHybridAgileValidator.AuthKind.ALL_ORIGINAL,
            validator.actionHashRotateEmergencyKey(emerg2Signer, IHybridAgileValidator.AlgoFamily.HASH_SLHDSA)
        );
        vm.prank(RELAYER);
        validator.rotateEmergencyKey(
            address(account),
            emerg2Signer,
            IHybridAgileValidator.AlgoFamily.HASH_SLHDSA,
            _encodeTwoSigs(
                _signEcdsa(OWNER_ECC_PK, rotateDigest), _mlDsaEnvelope("s2_rotate_emerg2_mldsa1", rotateDigest)
            )
        );
        assertEq(keccak256(validator.getPolicy(address(account)).emergencySigner), keccak256(emerg2Signer));

        // 3. Old compromised emergency key (`emergency1`) is now rejected even with a fresh emergencyNonce-2 real SLH-DSA sig!
        bytes32 rejectedFreezeDigest = validator.controlDigest(
            address(account),
            IHybridAgileValidator.AuthKind.EMERGENCY,
            validator.actionHashFreeze(1, IHybridAgileValidator.AuthKind.EMERGENCY)
        );
        vm.prank(RELAYER);
        vm.expectRevert(IHybridAgileValidator.UnauthorizedControlAction.selector);
        validator.freeze(
            address(account),
            1,
            IHybridAgileValidator.AuthKind.EMERGENCY,
            _slhDsaSig("s2_old_emerg1_freeze_rejected", rejectedFreezeDigest)
        );

        // 4. Normal EntryPoint.handleOps succeeds with ECDSA + real ML-DSA-44.
        PackedUserOperation memory normalOp = _buildUserOp(0, 202);
        bytes32 normalDigest = validator.userOpDigest(address(account), entryPoint.getUserOpHash(normalOp));
        normalOp.signature =
            _encodeTwoSigs(_signEcdsa(OWNER_ECC_PK, normalDigest), _mlDsaEnvelope("s2_op_normal_mldsa1", normalDigest));
        _handleSingleOp(normalOp);
        assertEq(mockTarget.value(), 202);
        assertEq(mockTarget.lastCaller(), address(account));
    }

    // -------------------------------------------------------------------------
    // Scenario 3: Stolen Emergency Key + Owner Misses Timelock -> Owner Reverts Swap (S3)
    // -------------------------------------------------------------------------

    function test_scenario3_stolenEmergencyKey_ownerMissesTimelock_revertsSwap() public {
        // 1. Stolen real SLH-DSA-128s emergency key proposes swapping Slot 1 to attacker's real SLH-DSA key.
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

        // 2. Owner misses the 48h timelock -> attacker executes swap; Slot 1 enters UNCONFIRMED at policyEpoch == 1.
        vm.warp(block.timestamp + 48 hours);
        validator.executeSwap(address(account));
        assertEq(validator.getPolicy(address(account)).policyEpoch, 1);
        assertEq(
            uint8(validator.getSlot(address(account), 1).status), uint8(IHybridAgileValidator.SlotStatus.UNCONFIRMED)
        );

        // 3. Attacker's EntryPoint.handleOps fails (AA24): lacks ECDSA AND Slot 1 is UNCONFIRMED (S1).
        PackedUserOperation memory attackerOp = _buildUserOp(0, 999);
        bytes32 attackerDigest = validator.userOpDigest(address(account), entryPoint.getUserOpHash(attackerOp));
        attackerOp.signature = _encodeTwoSigs(
            _signEcdsa(ATTACKER_ECC_PK, attackerDigest), _slhDsaSig("s3_op_attacker_slh", attackerDigest)
        );
        _expectHandleOpAA24(attackerOp);
        assertEq(mockTarget.value(), 0);

        // 4. Attacker's 2nd proposeSwap (attempting to take over Slot 0) reverts UnconfirmedSwapExists() (S3)!
        IHybridAgileValidator.SlotConfig memory attackerSlot0 = _mlDsaSlot(mldsaKey2.pkHash);
        bytes32 secondProposeDigest = validator.controlDigest(
            address(account),
            IHybridAgileValidator.AuthKind.EMERGENCY,
            validator.actionHashProposeSwap(0, attackerSlot0, IHybridAgileValidator.AuthKind.EMERGENCY)
        );
        vm.prank(RELAYER);
        vm.expectRevert(IHybridAgileValidator.UnconfirmedSwapExists.selector);
        validator.proposeSwap(
            address(account),
            0,
            attackerSlot0,
            IHybridAgileValidator.AuthKind.EMERGENCY,
            _slhDsaSig("s3_second_propose_emerg1", secondProposeDigest)
        );

        // 5. Owner returns and reverts swap using ECDSA + original real ML-DSA-44 (`mldsaKey1`), then rotates emergency key.
        bytes32 revertDigest = validator.controlDigest(
            address(account), IHybridAgileValidator.AuthKind.ALL_ORIGINAL, validator.actionHashRevertSwap()
        );
        vm.prank(RELAYER);
        validator.revertSwap(
            address(account),
            _encodeTwoSigs(_signEcdsa(OWNER_ECC_PK, revertDigest), _mlDsaEnvelope("s3_revert_mldsa1", revertDigest))
        );
        assertEq(validator.getPolicy(address(account)).policyEpoch, 2);
        assertFalse(validator.getPolicy(address(account)).unconfirmed.active);
        assertEq(uint8(validator.getSlot(address(account), 1).status), uint8(IHybridAgileValidator.SlotStatus.ACTIVE));
        assertEq(
            keccak256(validator.getSlot(address(account), 1).config.signer),
            keccak256(abi.encodePacked(address(mlDsaAdapter), mldsaKey1.pkHash))
        );

        bytes memory emerg2Signer = abi.encodePacked(address(slhAdapter), emergency2Pk);
        bytes32 rotateDigest = validator.controlDigest(
            address(account),
            IHybridAgileValidator.AuthKind.ALL_ORIGINAL,
            validator.actionHashRotateEmergencyKey(emerg2Signer, IHybridAgileValidator.AlgoFamily.HASH_SLHDSA)
        );
        vm.prank(RELAYER);
        validator.rotateEmergencyKey(
            address(account),
            emerg2Signer,
            IHybridAgileValidator.AlgoFamily.HASH_SLHDSA,
            _encodeTwoSigs(
                _signEcdsa(OWNER_ECC_PK, rotateDigest), _mlDsaEnvelope("s3_rotate_emerg2_mldsa1", rotateDigest)
            )
        );
        assertEq(keccak256(validator.getPolicy(address(account)).emergencySigner), keccak256(emerg2Signer));

        // 5b. Old stolen emergency key (`emergency1`) is immediately rejected post-rotation!
        bytes32 rejectedFreezeDigest = validator.controlDigest(
            address(account),
            IHybridAgileValidator.AuthKind.EMERGENCY,
            validator.actionHashFreeze(1, IHybridAgileValidator.AuthKind.EMERGENCY)
        );
        vm.prank(RELAYER);
        vm.expectRevert(IHybridAgileValidator.UnauthorizedControlAction.selector);
        validator.freeze(
            address(account),
            1,
            IHybridAgileValidator.AuthKind.EMERGENCY,
            _slhDsaSig("s3_old_emerg1_freeze_rejected", rejectedFreezeDigest)
        );

        // 6. Normal EntryPoint.handleOps succeeds at policyEpoch == 2 with ECDSA + original real ML-DSA-44!
        PackedUserOperation memory normalOp = _buildUserOp(0, 303);
        bytes32 normalDigest = validator.userOpDigest(address(account), entryPoint.getUserOpHash(normalOp));
        normalOp.signature =
            _encodeTwoSigs(_signEcdsa(OWNER_ECC_PK, normalDigest), _mlDsaEnvelope("s3_op_normal_mldsa1", normalDigest));
        _handleSingleOp(normalOp);
        assertEq(mockTarget.value(), 303);
        assertEq(mockTarget.lastCaller(), address(account));
    }

    // -------------------------------------------------------------------------
    // Scenario 4: Compromised Lattice Attacker Cannot Cancel Legitimate Swap (S5)
    // -------------------------------------------------------------------------

    function test_scenario4_compromisedLatticeAttackerCannotCancelLegitimateSwap() public {
        // 1. Owner uses real SLH-DSA-128s emergency key to freeze Slot 1 and propose swapping Slot 1 -> SLH-DSA.
        bytes32 freezeDigest = validator.controlDigest(
            address(account),
            IHybridAgileValidator.AuthKind.EMERGENCY,
            validator.actionHashFreeze(1, IHybridAgileValidator.AuthKind.EMERGENCY)
        );
        vm.prank(RELAYER);
        validator.freeze(
            address(account), 1, IHybridAgileValidator.AuthKind.EMERGENCY, _slhDsaSig("s4_freeze1_emerg1", freezeDigest)
        );

        IHybridAgileValidator.SlotConfig memory slhDsaSlot = _slhDsaSlot(slotHashPqPk);
        bytes32 proposeDigest = validator.controlDigest(
            address(account),
            IHybridAgileValidator.AuthKind.EMERGENCY,
            validator.actionHashProposeSwap(1, slhDsaSlot, IHybridAgileValidator.AuthKind.EMERGENCY)
        );
        vm.prank(RELAYER);
        validator.proposeSwap(
            address(account),
            1,
            slhDsaSlot,
            IHybridAgileValidator.AuthKind.EMERGENCY,
            _slhDsaSig("s4_propose_slot1_slh_emerg1", proposeDigest)
        );

        // 2. Compromised-lattice attacker tries cancelSwap with real valid ML-DSA-44 sig + bogus ECDSA sig -> reverts (S5)!
        bytes32 cancelDigest = validator.controlDigest(
            address(account), IHybridAgileValidator.AuthKind.ALL_ORIGINAL, validator.actionHashCancelSwap()
        );
        vm.prank(RELAYER);
        vm.expectRevert(IHybridAgileValidator.UnauthorizedControlAction.selector);
        validator.cancelSwap(
            address(account),
            _encodeTwoSigs(
                _signEcdsa(ATTACKER_ECC_PK, cancelDigest), _mlDsaEnvelope("s4_attacker_cancel_mldsa1", cancelDigest)
            )
        );

        // 3. Compromised-lattice attacker also cannot unfreeze Slot 1 without ECDSA (S5).
        bytes32 unfreezeDigest = validator.controlDigest(
            address(account), IHybridAgileValidator.AuthKind.ALL_ORIGINAL, validator.actionHashUnfreeze(1)
        );
        vm.prank(RELAYER);
        vm.expectRevert(IHybridAgileValidator.UnauthorizedControlAction.selector);
        validator.unfreeze(
            address(account),
            1,
            _encodeTwoSigs(
                _signEcdsa(ATTACKER_ECC_PK, unfreezeDigest),
                _mlDsaEnvelope("s4_attacker_unfreeze_mldsa1", unfreezeDigest)
            )
        );

        assertTrue(validator.getPolicy(address(account)).pendingSwap.active);
        assertEq(uint8(validator.getSlot(address(account), 1).status), uint8(IHybridAgileValidator.SlotStatus.FROZEN));
        assertEq(validator.getPolicy(address(account)).emergencyNonce, 2);
        assertEq(validator.getPolicy(address(account)).ownerNonce, 0);
    }

    // -------------------------------------------------------------------------
    // Scenario 5: Q-Day Retire Classical -> [ML-DSA-44, SLH-DSA-128s] Bunker & S6 Immutability
    // -------------------------------------------------------------------------

    function test_scenario5_qDayRetireClassical_blocksReAddingEccEvenAfterUninstall() public {
        // 1. Owner proposes replacing Slot 0 (ECDSA) with real SLH-DSA-128s (`slotHashPQ`) using ECDSA + real ML-DSA-44.
        IHybridAgileValidator.SlotConfig memory slhDsaSlot = _slhDsaSlot(slotHashPqPk);
        bytes32 proposeDigest = validator.controlDigest(
            address(account),
            IHybridAgileValidator.AuthKind.ALL_ORIGINAL,
            validator.actionHashProposeSwap(0, slhDsaSlot, IHybridAgileValidator.AuthKind.ALL_ORIGINAL)
        );
        vm.prank(RELAYER);
        validator.proposeSwap(
            address(account),
            0,
            slhDsaSlot,
            IHybridAgileValidator.AuthKind.ALL_ORIGINAL,
            _encodeTwoSigs(
                _signEcdsa(OWNER_ECC_PK, proposeDigest), _mlDsaEnvelope("s5_propose_retire_ecc_mldsa1", proposeDigest)
            )
        );

        // 2. Warp 48 hours and executeSwap -> owner swap keeps Slot 0 ACTIVE and permanently latches classicalRetired = true!
        vm.warp(block.timestamp + 48 hours);
        validator.executeSwap(address(account));

        IHybridAgileValidator.PolicyView memory policy = validator.getPolicy(address(account));
        assertTrue(policy.classicalRetired);
        assertEq(policy.policyEpoch, 1);
        assertFalse(policy.unconfirmed.active);
        assertEq(uint8(validator.getSlot(address(account), 0).status), uint8(IHybridAgileValidator.SlotStatus.ACTIVE));
        assertEq(uint8(validator.getSlot(address(account), 1).status), uint8(IHybridAgileValidator.SlotStatus.ACTIVE));

        // 3. Real EntryPoint.handleOps succeeds with BOTH real NIST PQ schemes: SLH-DSA-128s (Slot 0) + ML-DSA-44 (Slot 1)!
        PackedUserOperation memory pqBunkerOp = _buildUserOp(0, 505);
        bytes32 pqBunkerDigest = validator.userOpDigest(address(account), entryPoint.getUserOpHash(pqBunkerOp));
        pqBunkerOp.signature = _encodeTwoSigs(
            _slhDsaSig("s5_op_post_qday_slotHashPQ", pqBunkerDigest),
            _mlDsaEnvelope("s5_op_post_qday_mldsa1", pqBunkerDigest)
        );

        uint256 gStart = gasleft();
        _handleSingleOp(pqBunkerOp);
        uint256 bunkerGas = gStart - gasleft();
        console2.log("Scenario 5 Post-Q-Day handleOps gas (SLH-DSA-128s + ML-DSA-44):", bunkerGas);

        assertEq(mockTarget.value(), 505);
        assertEq(mockTarget.lastCaller(), address(account));

        // 4. Attempting to swap back to ECDSA reverts ClassicalRetired() (S6).
        IHybridAgileValidator.SlotConfig memory eccSlot = _eccSlot();
        vm.prank(address(account));
        vm.expectRevert(IHybridAgileValidator.ClassicalRetired.selector);
        validator.proposeSwap(address(account), 0, eccSlot, IHybridAgileValidator.AuthKind.ALL_ORIGINAL, "");

        // 5. Uninstalling BOTH Type 11 and Type 1 and trying to reinstall with ECDSA STILL reverts ClassicalRetired() (S6)!
        vm.startPrank(address(account));
        account.uninstallModule(FrameConstants.MODULE_TYPE_FRAME_VALIDATOR, address(validator), "");
        account.uninstallModule(MODULE_TYPE_VALIDATOR, address(validator), "");
        assertFalse(validator.isInitialized(address(account)));
        assertTrue(validator.getPolicy(address(account)).classicalRetired);
        assertEq(validator.getPolicy(address(account)).policyEpoch, 2);

        vm.expectRevert(IHybridAgileValidator.ClassicalRetired.selector);
        account.installModule(MODULE_TYPE_VALIDATOR, address(validator), abi.encode(_initialConfig()));

        // Reinstalling with pure-PQ [SLH-DSA-128s, ML-DSA-44] succeeds and preserves tombstones.
        IHybridAgileValidator.SlotConfig[] memory purePqSlots = new IHybridAgileValidator.SlotConfig[](2);
        purePqSlots[0] = slhDsaSlot;
        purePqSlots[1] = _mlDsaSlot(mldsaKey1.pkHash);
        IHybridAgileValidator.InitConfig memory purePqCfg = IHybridAgileValidator.InitConfig({
            slots: purePqSlots,
            emergencySigner: abi.encodePacked(address(slhAdapter), emergency1Pk),
            emergencyFamily: IHybridAgileValidator.AlgoFamily.HASH_SLHDSA,
            timelockDelay: 48 hours
        });
        account.installModule(MODULE_TYPE_VALIDATOR, address(validator), abi.encode(purePqCfg));
        vm.stopPrank();

        assertTrue(validator.isInitialized(address(account)));
        assertTrue(validator.getPolicy(address(account)).classicalRetired);
        assertEq(validator.getPolicy(address(account)).policyEpoch, 2);
    }
}
