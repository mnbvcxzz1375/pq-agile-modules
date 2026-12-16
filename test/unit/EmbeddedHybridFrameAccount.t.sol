// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Test} from "forge-std/Test.sol";
import {EntryPoint} from "account-abstraction/core/EntryPoint.sol";
import {PackedUserOperation as AAPackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {ERC4337Utils} from "@openzeppelin/contracts/account/utils/ERC4337Utils.sol";
import {
    ERC7579Utils,
    ExecType,
    Mode,
    ModeSelector,
    ModePayload
} from "@openzeppelin/contracts/account/utils/draft-ERC7579Utils.sol";
import {Execution} from "@openzeppelin/contracts/interfaces/draft-IERC7579.sol";
import {PackedUserOperation} from "@openzeppelin/contracts/interfaces/IERC4337.sol";
import {IERC1271} from "@openzeppelin/contracts/interfaces/IERC1271.sol";

import {FrameConstants} from "../../src/frame/FrameConstants.sol";
import {IFrameEnv} from "../../src/interfaces/IFrameEnv.sol";
import {IHybridAgileValidator} from "../../src/interfaces/IHybridAgileValidator.sol";
import {EmbeddedHybridFrameAccount} from "../../src/reference/EmbeddedHybridFrameAccount.sol";
import {VerifierFamilyRegistry} from "../../src/verifiers/VerifierFamilyRegistry.sol";
import {MockFrameEnv} from "../mocks/MockFrameEnv.sol";
import {MockERC7913Verifier} from "../mocks/MockERC7913Verifier.sol";
import {MockTarget} from "../mocks/MockTarget.sol";

contract RevertingERC7913 {
    function verify(bytes calldata, bytes32, bytes calldata) external pure returns (bytes4) {
        revert("verifier reverted");
    }
}

contract SstoreRegistryEmbedded {
    uint256 public sstoreProbe;

    function verifierFamily(address) external returns (IHybridAgileValidator.AlgoFamily) {
        ++sstoreProbe;
        return IHybridAgileValidator.AlgoFamily.HASH_LEANSPHINCS;
    }
}

contract NoBatchAtomicEmbeddedAccount is EmbeddedHybridFrameAccount {
    constructor(address frameEnv_, bool useDelegateApprove_, address entryPoint_)
        EmbeddedHybridFrameAccount(frameEnv_, useDelegateApprove_, entryPoint_)
    {}

    function _checkFrameModes() internal view virtual override returns (bool) {
        return true;
    }

    function _supportsFrameMode(bytes32 mode) internal view virtual override returns (bool) {
        return mode != FrameConstants.FRAME_MODE_BATCH_ATOMIC;
    }
}

contract NoSingleAtomicEmbeddedAccount is EmbeddedHybridFrameAccount {
    constructor(address frameEnv_, bool useDelegateApprove_, address entryPoint_)
        EmbeddedHybridFrameAccount(frameEnv_, useDelegateApprove_, entryPoint_)
    {}

    function _checkFrameModes() internal view virtual override returns (bool) {
        return true;
    }

    function _supportsFrameMode(bytes32 mode) internal view virtual override returns (bool) {
        return mode != FrameConstants.FRAME_MODE_SINGLE_ATOMIC;
    }
}

contract MockDelegateFrameEnvEmbedded is IFrameEnv {
    IFrameEnv public immutable BACKING;

    event DelegateApproveExecuted(address indexed targetContext, uint8 scope);

    constructor(address backing_) {
        BACKING = IFrameEnv(backing_);
    }

    function txParam(uint256 param) external view override returns (uint256) {
        return BACKING.txParam(param);
    }

    function frameParam(uint256 frameIndex, uint256 param) external view override returns (uint256) {
        return BACKING.frameParam(frameIndex, param);
    }

    function hasClaim(address verifier, bytes32 key, bytes32 msgHash) external view override returns (bool) {
        return BACKING.hasClaim(verifier, key, msgHash);
    }

    function approve(uint8 scope) external override {
        emit DelegateApproveExecuted(address(this), scope);
    }
}

contract EmbeddedHybridFrameAccountTest is Test {
    bytes4 internal constant ERC1271_MAGIC = IERC1271.isValidSignature.selector;
    bytes4 internal constant ERC1271_INVALID = 0xffffffff;

    bytes32 internal immutable SINGLE_DEFAULT_MODE = Mode.unwrap(
        ERC7579Utils.encodeMode(
            ERC7579Utils.CALLTYPE_SINGLE,
            ERC7579Utils.EXECTYPE_DEFAULT,
            ModeSelector.wrap(bytes4(0)),
            ModePayload.wrap(bytes22(0))
        )
    );
    bytes32 internal immutable BATCH_DEFAULT_MODE = Mode.unwrap(
        ERC7579Utils.encodeMode(
            ERC7579Utils.CALLTYPE_BATCH,
            ERC7579Utils.EXECTYPE_DEFAULT,
            ModeSelector.wrap(bytes4(0)),
            ModePayload.wrap(bytes22(0))
        )
    );
    bytes32 internal immutable BATCH_TRY_MODE = Mode.unwrap(
        ERC7579Utils.encodeMode(
            ERC7579Utils.CALLTYPE_BATCH,
            ERC7579Utils.EXECTYPE_TRY,
            ModeSelector.wrap(bytes4(0)),
            ModePayload.wrap(bytes22(0))
        )
    );
    bytes32 internal immutable DELEGATE_MODE = Mode.unwrap(
        ERC7579Utils.encodeMode(
            ERC7579Utils.CALLTYPE_DELEGATECALL,
            ERC7579Utils.EXECTYPE_DEFAULT,
            ModeSelector.wrap(bytes4(0)),
            ModePayload.wrap(bytes22(0))
        )
    );

    MockFrameEnv internal frameEnv;
    MockERC7913Verifier internal mlDsaVerifier;
    MockERC7913Verifier internal slhDsaVerifier;
    MockERC7913Verifier internal classicalVerifier;
    MockTarget internal target;
    VerifierFamilyRegistry internal registry;
    EmbeddedHybridFrameAccount internal account;

    address internal mockEntryPoint = makeAddr("mockEntryPoint");
    address internal governance = makeAddr("governance");
    address internal outsider = makeAddr("outsider");
    address internal dappA = makeAddr("dappA");
    address internal dappB = makeAddr("dappB");

    uint256 internal constant ECC_PK = 0xA11CE;
    uint256 internal constant SPHINCS_PK = 0xB0B1;
    uint256 internal constant MLDSA_PK = 0xC0C1;
    uint256 internal constant EMERG_PK = 0xE0E1;
    uint256 internal constant EMERG2_PK = 0xE0E2;

    address internal eccSigner;
    address internal sphincsSigner;
    address internal mldsaSigner;
    address internal emergSigner;
    address internal emerg2Signer;

    bytes32 internal secpFrameKey;
    bytes32 internal constant SPHINCS_FRAME_KEY = keccak256("embedded-leanSPHINCS-pk-1");

    function setUp() public {
        vm.warp(1_700_000_000);

        frameEnv = new MockFrameEnv();
        mlDsaVerifier = new MockERC7913Verifier();
        slhDsaVerifier = new MockERC7913Verifier();
        classicalVerifier = new MockERC7913Verifier();
        target = new MockTarget();

        eccSigner = vm.addr(ECC_PK);
        sphincsSigner = vm.addr(SPHINCS_PK);
        mldsaSigner = vm.addr(MLDSA_PK);
        emergSigner = vm.addr(EMERG_PK);
        emerg2Signer = vm.addr(EMERG2_PK);
        secpFrameKey = bytes32(uint256(uint160(eccSigner)));

        address[] memory verifiers = new address[](3);
        IHybridAgileValidator.AlgoFamily[] memory families = new IHybridAgileValidator.AlgoFamily[](3);
        verifiers[0] = address(mlDsaVerifier);
        families[0] = IHybridAgileValidator.AlgoFamily.LATTICE_MLDSA;
        verifiers[1] = address(slhDsaVerifier);
        families[1] = IHybridAgileValidator.AlgoFamily.HASH_LEANSPHINCS;
        verifiers[2] = address(classicalVerifier);
        families[2] = IHybridAgileValidator.AlgoFamily.CLASSICAL_ECC;
        registry = new VerifierFamilyRegistry(governance, verifiers, families);

        account = new EmbeddedHybridFrameAccount(address(frameEnv), false, mockEntryPoint);
        account.initialize(_defaultInitConfig(), address(0));
        vm.deal(address(account), 10 ether);
    }

    // -------------------------------------------------------------------------
    // Helpers
    // -------------------------------------------------------------------------

    function _erc7913Signer(address verifier, address keySigner, bytes12 tag) internal pure returns (bytes memory) {
        return abi.encodePacked(verifier, keySigner, tag);
    }

    function _defaultInitConfig() internal view returns (IHybridAgileValidator.InitConfig memory) {
        IHybridAgileValidator.SlotConfig[] memory slots = new IHybridAgileValidator.SlotConfig[](2);
        slots[0] = IHybridAgileValidator.SlotConfig({
            signer: abi.encodePacked(eccSigner),
            frameVerifier: FrameConstants.SECP256K1_VERIFIER,
            frameKey: secpFrameKey,
            family: IHybridAgileValidator.AlgoFamily.CLASSICAL_ECC
        });
        slots[1] = IHybridAgileValidator.SlotConfig({
            signer: _erc7913Signer(address(slhDsaVerifier), sphincsSigner, bytes12("sphincs-0001")),
            frameVerifier: FrameConstants.LEANSPHINCS_VERIFIER,
            frameKey: SPHINCS_FRAME_KEY,
            family: IHybridAgileValidator.AlgoFamily.HASH_LEANSPHINCS
        });
        return IHybridAgileValidator.InitConfig({
            slots: slots,
            emergencySigner: _erc7913Signer(address(slhDsaVerifier), emergSigner, bytes12("slh-emerg-01")),
            emergencyFamily: IHybridAgileValidator.AlgoFamily.HASH_SLHDSA,
            timelockDelay: 48 hours
        });
    }

    function _signRaw(uint256 pk, bytes32 digest) internal pure returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(pk, digest);
        return abi.encodePacked(r, s, v);
    }

    function _signPair(bytes32 digest, uint256 pk0, uint256 pk1) internal pure returns (bytes memory) {
        bytes[] memory sigs = new bytes[](2);
        sigs[0] = _signRaw(pk0, digest);
        sigs[1] = _signRaw(pk1, digest);
        return abi.encode(sigs);
    }

    function _setupVerifyFrame(bytes32 sigHash, address senderTarget, uint8 allowedScope) internal {
        frameEnv.clearClaims();
        frameEnv.setTxContext(address(account), sigHash, 0);
        MockFrameEnv.FrameDesc[] memory frames = new MockFrameEnv.FrameDesc[](2);
        frames[0] = MockFrameEnv.FrameDesc({
            mode: FrameConstants.FRAME_MODE_VERIFY,
            flags: allowedScope,
            target: address(account),
            value: 0,
            dataLength: 0,
            status: 0
        });
        frames[1] = MockFrameEnv.FrameDesc({
            mode: FrameConstants.FRAME_MODE_SENDER, flags: 0, target: senderTarget, value: 0, dataLength: 0, status: 0
        });
        frameEnv.setFrames(frames);
    }

    function _makeUserOp(address sender, bytes memory sig) internal pure returns (PackedUserOperation memory) {
        return PackedUserOperation({
            sender: sender,
            nonce: 0,
            initCode: "",
            callData: "",
            accountGasLimits: bytes32(0),
            preVerificationGas: 0,
            gasFees: bytes32(0),
            paymasterAndData: "",
            signature: sig
        });
    }

    // -------------------------------------------------------------------------
    // Storage Slot, Constructor & Initialization Guards
    // -------------------------------------------------------------------------

    function test_storageLocationMatchesErc7201Formula() public pure {
        bytes32 expected = keccak256(abi.encode(uint256(keccak256("pq.agile.storage.EmbeddedHybridFrameAccount")) - 1))
            & ~bytes32(uint256(0xff));
        assertEq(expected, 0x8bf1db4f69389469de727a8a286bc2765b16318f05d526a7abedf71e6af9ed00);
    }

    function test_constructorAndInitializeGuards() public {
        // Zero / EOA / EIP-7702 frameEnv reverts.
        vm.expectRevert(abi.encodeWithSelector(IHybridAgileValidator.InvalidFrameEnv.selector, address(0)));
        new EmbeddedHybridFrameAccount(address(0), false, address(0));

        vm.expectRevert(abi.encodeWithSelector(IHybridAgileValidator.InvalidFrameEnv.selector, outsider));
        new EmbeddedHybridFrameAccount(outsider, false, address(0));

        address delegatedEnv = makeAddr("delegatedEnv");
        vm.etch(delegatedEnv, abi.encodePacked(bytes3(0xef0100), address(frameEnv)));
        vm.expectRevert(abi.encodeWithSelector(IHybridAgileValidator.InvalidFrameEnv.selector, delegatedEnv));
        new EmbeddedHybridFrameAccount(delegatedEnv, false, address(0));

        // S7: EntryPoint 0xaa reverts.
        vm.expectRevert(
            abi.encodeWithSelector(EmbeddedHybridFrameAccount.InvalidEntryPoint.selector, FrameConstants.ENTRY_POINT)
        );
        new EmbeddedHybridFrameAccount(address(frameEnv), false, FrameConstants.ENTRY_POINT);

        // Fresh account: outsider cannot initialize.
        EmbeddedHybridFrameAccount fresh = new EmbeddedHybridFrameAccount(address(frameEnv), false, mockEntryPoint);
        IHybridAgileValidator.InitConfig memory cfg = _defaultInitConfig();
        vm.prank(outsider);
        vm.expectRevert(abi.encodeWithSelector(EmbeddedHybridFrameAccount.AccountUnauthorized.selector, outsider));
        fresh.initialize(cfg, address(0));

        // Double initialize reverts.
        vm.expectRevert(EmbeddedHybridFrameAccount.AlreadyInitialized.selector);
        account.initialize(cfg, address(0));

        // Initialize with registry rejects unattested emergency verifier (slhDsaVerifier attested as HASH_LEANSPHINCS, not HASH_SLHDSA).
        vm.expectRevert(
            abi.encodeWithSelector(
                IHybridAgileValidator.VerifierFamilyNotAttested.selector,
                address(slhDsaVerifier),
                IHybridAgileValidator.AlgoFamily.HASH_SLHDSA,
                IHybridAgileValidator.AlgoFamily.HASH_LEANSPHINCS
            )
        );
        fresh.initialize(cfg, address(registry));

        // Deploy a separate emergency SLH-DSA verifier attested as HASH_SLHDSA -> initialize succeeds!
        MockERC7913Verifier emergSlhVerifier = new MockERC7913Verifier();
        vm.prank(governance);
        registry.registerVerifier(address(emergSlhVerifier), IHybridAgileValidator.AlgoFamily.HASH_SLHDSA);

        cfg.emergencySigner = _erc7913Signer(address(emergSlhVerifier), emergSigner, bytes12("slh-emerg-01"));
        fresh.initialize(cfg, address(registry));
        assertTrue(fresh.isInitialized());
        assertEq(fresh.verifierRegistry(), address(registry));
    }

    // -------------------------------------------------------------------------
    // EIP-8141 Verify & Execution (S1, S7, ERC-8286)
    // -------------------------------------------------------------------------

    function test_verify_hybridClaimsApproveAndExecuteSingleAndBatch() public {
        bytes32 sigHash = keccak256("frame-tx-1");
        _setupVerifyFrame(sigHash, address(account), FrameConstants.APPROVE_EXECUTION_AND_PAYMENT);
        frameEnv.addClaim(FrameConstants.SECP256K1_VERIFIER, secpFrameKey, sigHash);
        frameEnv.addClaim(FrameConstants.LEANSPHINCS_VERIFIER, SPHINCS_FRAME_KEY, sigHash);

        vm.prank(FrameConstants.ENTRY_POINT);
        uint8 mode = account.verify("");
        assertEq(mode, FrameConstants.APPROVE_EXECUTION_AND_PAYMENT);
        assertEq(frameEnv.lastApprovedScope(), FrameConstants.APPROVE_EXECUTION_AND_PAYMENT);

        // S7: 0xaa caller is rejected on execute!
        bytes memory execData = abi.encodePacked(address(target), uint256(0), abi.encodeCall(MockTarget.setValue, (77)));
        vm.prank(FrameConstants.ENTRY_POINT);
        vm.expectRevert(
            abi.encodeWithSelector(EmbeddedHybridFrameAccount.AccountUnauthorized.selector, FrameConstants.ENTRY_POINT)
        );
        account.execute(SINGLE_DEFAULT_MODE, execData);

        // Protocol SENDER frame calls account with caller == address(account) -> succeeds!
        vm.prank(address(account));
        account.execute(SINGLE_DEFAULT_MODE, execData);
        assertEq(target.value(), 77);

        // Batch DEFAULT and Batch TRY both work; DELEGATECALL reverts.
        Execution[] memory batch = new Execution[](2);
        batch[0] = Execution({target: address(target), value: 0, callData: abi.encodeCall(MockTarget.setValue, (88))});
        batch[1] = Execution({target: address(target), value: 0, callData: abi.encodeCall(MockTarget.setValue, (99))});
        vm.prank(address(account));
        account.execute(BATCH_DEFAULT_MODE, abi.encode(batch));
        assertEq(target.value(), 99);

        batch[0] = Execution({target: address(target), value: 0, callData: abi.encodeCall(MockTarget.alwaysRevert, ())});
        batch[1] = Execution({target: address(target), value: 0, callData: abi.encodeCall(MockTarget.setValue, (123))});
        vm.prank(address(account));
        account.execute(BATCH_TRY_MODE, abi.encode(batch));
        assertEq(target.value(), 123);

        vm.prank(address(account));
        vm.expectRevert(
            abi.encodeWithSelector(ERC7579Utils.ERC7579UnsupportedCallType.selector, ERC7579Utils.CALLTYPE_DELEGATECALL)
        );
        account.execute(DELEGATE_MODE, abi.encodePacked(address(target), bytes("")));
    }

    function test_verify_negativeCasesMissingClaimNarrowingAndNonSelfSender() public {
        bytes32 sigHash = keccak256("frame-tx-neg");
        _setupVerifyFrame(sigHash, address(account), FrameConstants.APPROVE_EXECUTION_AND_PAYMENT);

        // Only 1 of 2 claims present -> reverts VerificationFailed without calling APPROVE.
        frameEnv.addClaim(FrameConstants.SECP256K1_VERIFIER, secpFrameKey, sigHash);
        vm.expectRevert(abi.encodeWithSelector(EmbeddedHybridFrameAccount.VerificationFailed.selector, 0));
        account.verify("");
        assertEq(frameEnv.lastApprovedScope(), 0);
        assertFalse(frameEnv.senderApproved());

        // Add 2nd claim, test 1-byte narrowing scope `0x01` (payment only; requires prior senderApproved per EIP-8141).
        frameEnv.addClaim(FrameConstants.LEANSPHINCS_VERIFIER, SPHINCS_FRAME_KEY, sigHash);
        frameEnv.setSenderApproved(true);
        uint8 narrowMode = account.verify(hex"01");
        assertEq(narrowMode, FrameConstants.APPROVE_PAYMENT);

        // Data length > 1 reverts.
        vm.expectRevert(abi.encodeWithSelector(EmbeddedHybridFrameAccount.InvalidVerifyDataLength.selector, 2));
        account.verify(hex"0102");

        // Non-self SENDER target strips APPROVE_EXECUTION, leaving only APPROVE_PAYMENT (0x01).
        _setupVerifyFrame(sigHash, address(target), FrameConstants.APPROVE_EXECUTION_AND_PAYMENT);
        frameEnv.addClaim(FrameConstants.SECP256K1_VERIFIER, secpFrameKey, sigHash);
        frameEnv.addClaim(FrameConstants.LEANSPHINCS_VERIFIER, SPHINCS_FRAME_KEY, sigHash);
        frameEnv.setSenderApproved(true);
        uint8 strippedMode = account.verify("");
        assertEq(strippedMode, FrameConstants.APPROVE_PAYMENT);

        // Non-self SENDER target when allowedScope was execution-only (0x02) -> reverts VerificationFailed(0).
        _setupVerifyFrame(sigHash, address(target), FrameConstants.APPROVE_EXECUTION);
        frameEnv.addClaim(FrameConstants.SECP256K1_VERIFIER, secpFrameKey, sigHash);
        frameEnv.addClaim(FrameConstants.LEANSPHINCS_VERIFIER, SPHINCS_FRAME_KEY, sigHash);
        vm.expectRevert(abi.encodeWithSelector(EmbeddedHybridFrameAccount.VerificationFailed.selector, 0));
        account.verify("");
    }

    // -------------------------------------------------------------------------
    // ERC-4337 & ERC-1271 Validation (S1, S8, S9, S10)
    // -------------------------------------------------------------------------

    function test_erc4337AndErc1271_validInvalidNonRevertingAndPrefund() public {
        bytes32 uoHash = keccak256("userOp-1");
        bytes32 digest = account.userOpDigest(uoHash);
        bytes memory sig = _signPair(digest, ECC_PK, SPHINCS_PK);
        PackedUserOperation memory uo = _makeUserOp(address(account), sig);

        // Non-EntryPoint caller reverts.
        vm.prank(outsider);
        vm.expectRevert(abi.encodeWithSelector(EmbeddedHybridFrameAccount.AccountUnauthorized.selector, outsider));
        account.validateUserOp(uo, uoHash, 0);

        // EntryPoint validates and receives prefund.
        uint256 epBalBefore = mockEntryPoint.balance;
        vm.prank(mockEntryPoint);
        uint256 res = account.validateUserOp(uo, uoHash, 0.05 ether);
        assertEq(res, ERC4337Utils.SIG_VALIDATION_SUCCESS);
        assertEq(mockEntryPoint.balance, epBalBefore + 0.05 ether);

        // Malformed / wrong-sender / truncated sig returns SIG_VALIDATION_FAILED without reverting (S9).
        uo.signature = hex"deadbeef";
        vm.prank(mockEntryPoint);
        assertEq(account.validateUserOp(uo, uoHash, 0), ERC4337Utils.SIG_VALIDATION_FAILED);

        uo.sender = outsider;
        uo.signature = sig;
        vm.prank(mockEntryPoint);
        assertEq(account.validateUserOp(uo, uoHash, 0), ERC4337Utils.SIG_VALIDATION_FAILED);

        // ERC-1271 binds msg.sender (S8).
        bytes32 msgHash = keccak256("permit-order");
        bytes32 d1271 = account.erc1271Digest(dappA, msgHash);
        bytes memory sig1271 = _signPair(d1271, ECC_PK, SPHINCS_PK);

        vm.prank(dappA);
        assertEq(account.isValidSignature(msgHash, sig1271), ERC1271_MAGIC);

        vm.prank(dappB);
        assertEq(account.isValidSignature(msgHash, sig1271), ERC1271_INVALID);

        // Reverting ERC-7913 verifier inside a slot never reverts validateUserOp or isValidSignature (S9).
        EmbeddedHybridFrameAccount badAcct = new EmbeddedHybridFrameAccount(address(frameEnv), false, mockEntryPoint);
        RevertingERC7913 revVerifier = new RevertingERC7913();
        IHybridAgileValidator.InitConfig memory badCfg = _defaultInitConfig();
        badCfg.slots[1].signer = _erc7913Signer(address(revVerifier), sphincsSigner, bytes12("rev-slot-001"));
        badAcct.initialize(badCfg, address(0));

        vm.prank(dappA);
        assertEq(badAcct.isValidSignature(msgHash, sig1271), ERC1271_INVALID);
    }

    // -------------------------------------------------------------------------
    // Control Plane S1–S6 & Strict Registry Mode
    // -------------------------------------------------------------------------

    function test_controlPlane_freezeUnfreezeEmergencySwapRevertConfirmAndRetire() public {
        // 1. Emergency freeze slot 0 -> halts daily 4337, 1271, and 8141 (S1).
        bytes32 freezeDigest = account.controlDigest(
            IHybridAgileValidator.AuthKind.EMERGENCY,
            account.actionHashFreeze(0, IHybridAgileValidator.AuthKind.EMERGENCY)
        );
        account.freeze(0, IHybridAgileValidator.AuthKind.EMERGENCY, _signRaw(EMERG_PK, freezeDigest));
        assertEq(uint8(account.getSlot(0).status), uint8(IHybridAgileValidator.SlotStatus.FROZEN));
        assertEq(account.getPolicy().emergencyNonce, 1);
        assertEq(account.getPolicy().ownerNonce, 0);

        bytes32 sigHash = keccak256("frozen-frame");
        _setupVerifyFrame(sigHash, address(account), FrameConstants.APPROVE_EXECUTION_AND_PAYMENT);
        frameEnv.addClaim(FrameConstants.SECP256K1_VERIFIER, secpFrameKey, sigHash);
        frameEnv.addClaim(FrameConstants.LEANSPHINCS_VERIFIER, SPHINCS_FRAME_KEY, sigHash);
        vm.expectRevert(abi.encodeWithSelector(EmbeddedHybridFrameAccount.VerificationFailed.selector, 0));
        account.verify("");

        // Self-call cannot unfreeze (S5).
        vm.prank(address(account));
        vm.expectRevert(IHybridAgileValidator.SelfCallNotAllowed.selector);
        account.unfreeze(0, "");

        // Explicit all-original signatures unfreeze (consumes ownerNonce).
        bytes32 unfreezeDigest =
            account.controlDigest(IHybridAgileValidator.AuthKind.ALL_ORIGINAL, account.actionHashUnfreeze(0));
        account.unfreeze(0, _signPair(unfreezeDigest, ECC_PK, SPHINCS_PK));
        assertEq(uint8(account.getSlot(0).status), uint8(IHybridAgileValidator.SlotStatus.ACTIVE));
        assertEq(account.getPolicy().ownerNonce, 1);

        // 2. Emergency proposes swap replacing classical slot 0 with ML-DSA -> execute -> UNCONFIRMED (S3).
        IHybridAgileValidator.SlotConfig memory mldsaSlot = IHybridAgileValidator.SlotConfig({
            signer: _erc7913Signer(address(mlDsaVerifier), mldsaSigner, bytes12("mldsa-000001")),
            frameVerifier: address(0),
            frameKey: bytes32(0),
            family: IHybridAgileValidator.AlgoFamily.LATTICE_MLDSA
        });
        bytes32 propDigest = account.controlDigest(
            IHybridAgileValidator.AuthKind.EMERGENCY,
            account.actionHashProposeSwap(0, mldsaSlot, IHybridAgileValidator.AuthKind.EMERGENCY)
        );
        account.proposeSwap(0, mldsaSlot, IHybridAgileValidator.AuthKind.EMERGENCY, _signRaw(EMERG_PK, propDigest));

        // Timelock enforced (S4).
        vm.expectRevert(
            abi.encodeWithSelector(
                IHybridAgileValidator.TimelockNotExpired.selector,
                uint64(vm.getBlockTimestamp() + 48 hours),
                uint64(vm.getBlockTimestamp())
            )
        );
        account.executeSwap();

        vm.warp(vm.getBlockTimestamp() + 48 hours);
        account.executeSwap();

        assertEq(uint8(account.getSlot(0).status), uint8(IHybridAgileValidator.SlotStatus.UNCONFIRMED));
        assertFalse(account.getPolicy().classicalRetired); // Deferred until confirmSwap!
        assertEq(account.getPolicy().policyEpoch, 1);

        // 3. Revert swap restores classical slot 0 and advances policyEpoch (S3).
        bytes32 revDigest =
            account.controlDigest(IHybridAgileValidator.AuthKind.ALL_ORIGINAL, account.actionHashRevertSwap());
        account.revertSwap(_signPair(revDigest, ECC_PK, SPHINCS_PK));
        assertEq(uint8(account.getSlot(0).config.family), uint8(IHybridAgileValidator.AlgoFamily.CLASSICAL_ECC));
        assertEq(uint8(account.getSlot(0).status), uint8(IHybridAgileValidator.SlotStatus.ACTIVE));
        assertEq(account.getPolicy().policyEpoch, 2);

        // 4. Re-propose, execute, and confirm -> permanently latches classicalRetired = true (S6)!
        propDigest = account.controlDigest(
            IHybridAgileValidator.AuthKind.EMERGENCY,
            account.actionHashProposeSwap(0, mldsaSlot, IHybridAgileValidator.AuthKind.EMERGENCY)
        );
        account.proposeSwap(0, mldsaSlot, IHybridAgileValidator.AuthKind.EMERGENCY, _signRaw(EMERG_PK, propDigest));
        vm.warp(vm.getBlockTimestamp() + 48 hours);
        account.executeSwap();

        bytes32 confDigest =
            account.controlDigest(IHybridAgileValidator.AuthKind.ALL_ORIGINAL, account.actionHashConfirmSwap());
        account.confirmSwap(_signPair(confDigest, MLDSA_PK, SPHINCS_PK));
        assertTrue(account.getPolicy().classicalRetired);
        assertEq(uint8(account.getSlot(0).status), uint8(IHybridAgileValidator.SlotStatus.ACTIVE));

        // Attempt to re-introduce CLASSICAL_ECC reverts ClassicalRetired (S6).
        IHybridAgileValidator.SlotConfig memory backToEcc = IHybridAgileValidator.SlotConfig({
            signer: abi.encodePacked(eccSigner),
            frameVerifier: FrameConstants.SECP256K1_VERIFIER,
            frameKey: secpFrameKey,
            family: IHybridAgileValidator.AlgoFamily.CLASSICAL_ECC
        });
        vm.prank(address(account));
        vm.expectRevert(IHybridAgileValidator.ClassicalRetired.selector);
        account.proposeSwap(0, backToEcc, IHybridAgileValidator.AuthKind.ALL_ORIGINAL, "");
    }

    function test_controlPlane_timelockDelayRotateEmergencyAndStrictRegistry() public {
        // Lengthen applies immediately; shorten queues.
        vm.prank(address(account));
        account.setTimelockDelay(72 hours, "");
        assertEq(account.getPolicy().timelockDelay, 72 hours);

        vm.prank(address(account));
        account.setTimelockDelay(24 hours, "");
        assertEq(account.getPolicy().timelockDelay, 72 hours);
        assertTrue(account.getPolicy().pendingDelay.active);

        vm.warp(vm.getBlockTimestamp() + 72 hours);
        account.executeTimelockDelay();
        assertEq(account.getPolicy().timelockDelay, 24 hours);

        // Register a dedicated SLH-DSA verifier and rotate emergency key, then opt into strict registry.
        MockERC7913Verifier emergSlhVerifier = new MockERC7913Verifier();
        vm.prank(governance);
        registry.registerVerifier(address(emergSlhVerifier), IHybridAgileValidator.AlgoFamily.HASH_SLHDSA);

        bytes memory newEmerg = _erc7913Signer(address(emergSlhVerifier), emerg2Signer, bytes12("slh-emerg-02"));
        vm.prank(address(account));
        account.rotateEmergencyKey(newEmerg, IHybridAgileValidator.AlgoFamily.HASH_SLHDSA, "");

        vm.prank(address(account));
        account.setVerifierRegistry(address(registry), "");
        assertEq(account.verifierRegistry(), address(registry));

        // Strict mode blocks mislabeled classical verifier claimed as LATTICE_MLDSA.
        IHybridAgileValidator.SlotConfig memory badSlot = IHybridAgileValidator.SlotConfig({
            signer: _erc7913Signer(address(classicalVerifier), mldsaSigner, bytes12("fake-mldsa01")),
            frameVerifier: address(0),
            frameKey: bytes32(0),
            family: IHybridAgileValidator.AlgoFamily.LATTICE_MLDSA
        });
        vm.prank(address(account));
        vm.expectRevert(
            abi.encodeWithSelector(
                IHybridAgileValidator.VerifierFamilyNotAttested.selector,
                address(classicalVerifier),
                IHybridAgileValidator.AlgoFamily.LATTICE_MLDSA,
                IHybridAgileValidator.AlgoFamily.CLASSICAL_ECC
            )
        );
        account.proposeSwap(0, badSlot, IHybridAgileValidator.AuthKind.ALL_ORIGINAL, "");
    }

    function test_metadataSupportsModeUninitializedAndSelfPurePqInit() public {
        // Default entryPoint_ == address(0) resolves to canonical ENTRYPOINT_V09.
        EmbeddedHybridFrameAccount fresh = new EmbeddedHybridFrameAccount(address(frameEnv), false, address(0));
        assertEq(address(fresh.entryPoint()), address(ERC4337Utils.ENTRYPOINT_V09));
        assertEq(fresh.accountId(), "pq-agile-modules.embedded-hybrid-frame-account.v0.1.0");
        assertEq(fresh.executionRoute(), FrameConstants.EXECUTION_ROUTE_CONTRACT);

        // Approval & execution mode support.
        assertFalse(fresh.supportsApprovalMode(0x00));
        assertTrue(fresh.supportsApprovalMode(0x01));
        assertTrue(fresh.supportsApprovalMode(0x02));
        assertTrue(fresh.supportsApprovalMode(0x03));
        assertFalse(fresh.supportsApprovalMode(0x04));

        assertTrue(fresh.supportsExecutionMode(FrameConstants.FRAME_MODE_SINGLE));
        assertTrue(fresh.supportsExecutionMode(FrameConstants.FRAME_MODE_SINGLE_ATOMIC));
        assertTrue(fresh.supportsExecutionMode(FrameConstants.FRAME_MODE_BATCH));
        assertTrue(fresh.supportsExecutionMode(FrameConstants.FRAME_MODE_BATCH_ATOMIC));
        assertTrue(fresh.supportsExecutionMode(SINGLE_DEFAULT_MODE));
        assertTrue(fresh.supportsExecutionMode(BATCH_DEFAULT_MODE));
        assertTrue(fresh.supportsExecutionMode(BATCH_TRY_MODE));
        assertFalse(fresh.supportsExecutionMode(DELEGATE_MODE));

        ExecType badExecType = ExecType.wrap(bytes1(0x02));
        bytes32 badExecBatchMode = Mode.unwrap(
            ERC7579Utils.encodeMode(
                ERC7579Utils.CALLTYPE_BATCH, badExecType, ModeSelector.wrap(bytes4(0)), ModePayload.wrap(bytes22(0))
            )
        );
        assertFalse(fresh.supportsExecutionMode(badExecBatchMode));

        // A-m05: execute() rejects unsupported execType upfront even on an empty batch!
        Execution[] memory emptyBatch = new Execution[](0);
        vm.prank(address(account));
        vm.expectRevert(abi.encodeWithSelector(ERC7579Utils.ERC7579UnsupportedExecType.selector, badExecType));
        account.execute(badExecBatchMode, abi.encode(emptyBatch));

        // Uninitialized account fails verify, validateUserOp, isValidSignature, and ALL 11 control-plane functions.
        bytes32 sigHash = keccak256("uninit-frame");
        frameEnv.clearClaims();
        frameEnv.setTxContext(address(fresh), sigHash, 0);
        MockFrameEnv.FrameDesc[] memory frames = new MockFrameEnv.FrameDesc[](1);
        frames[0] = MockFrameEnv.FrameDesc({
            mode: FrameConstants.FRAME_MODE_VERIFY,
            flags: FrameConstants.APPROVE_EXECUTION_AND_PAYMENT,
            target: address(fresh),
            value: 0,
            dataLength: 0,
            status: 0
        });
        frameEnv.setFrames(frames);
        vm.expectRevert(abi.encodeWithSelector(EmbeddedHybridFrameAccount.VerificationFailed.selector, 0));
        fresh.verify("");

        vm.prank(address(ERC4337Utils.ENTRYPOINT_V09));
        assertEq(
            fresh.validateUserOp(_makeUserOp(address(fresh), ""), keccak256("uo"), 0),
            ERC4337Utils.SIG_VALIDATION_FAILED
        );
        assertEq(fresh.isValidSignature(keccak256("m"), ""), ERC1271_INVALID);

        IHybridAgileValidator.SlotConfig memory dummySlot = _defaultInitConfig().slots[0];
        bytes memory dummyEmerg = _defaultInitConfig().emergencySigner;

        vm.expectRevert(abi.encodeWithSelector(IHybridAgileValidator.NotInitialized.selector, address(fresh)));
        fresh.freeze(0, IHybridAgileValidator.AuthKind.EMERGENCY, "");
        vm.expectRevert(abi.encodeWithSelector(IHybridAgileValidator.NotInitialized.selector, address(fresh)));
        fresh.unfreeze(0, "");
        vm.expectRevert(abi.encodeWithSelector(IHybridAgileValidator.NotInitialized.selector, address(fresh)));
        fresh.proposeSwap(0, dummySlot, IHybridAgileValidator.AuthKind.EMERGENCY, "");
        vm.expectRevert(abi.encodeWithSelector(IHybridAgileValidator.NotInitialized.selector, address(fresh)));
        fresh.cancelSwap("");
        vm.expectRevert(abi.encodeWithSelector(IHybridAgileValidator.NotInitialized.selector, address(fresh)));
        fresh.executeSwap();
        vm.expectRevert(abi.encodeWithSelector(IHybridAgileValidator.NotInitialized.selector, address(fresh)));
        fresh.confirmSwap("");
        vm.expectRevert(abi.encodeWithSelector(IHybridAgileValidator.NotInitialized.selector, address(fresh)));
        fresh.revertSwap("");
        vm.expectRevert(abi.encodeWithSelector(IHybridAgileValidator.NotInitialized.selector, address(fresh)));
        fresh.rotateEmergencyKey(dummyEmerg, IHybridAgileValidator.AlgoFamily.HASH_SLHDSA, "");
        vm.expectRevert(abi.encodeWithSelector(IHybridAgileValidator.NotInitialized.selector, address(fresh)));
        fresh.setTimelockDelay(48 hours, "");
        vm.expectRevert(abi.encodeWithSelector(IHybridAgileValidator.NotInitialized.selector, address(fresh)));
        fresh.executeTimelockDelay();
        vm.expectRevert(abi.encodeWithSelector(IHybridAgileValidator.NotInitialized.selector, address(fresh)));
        fresh.setVerifierRegistry(address(0), "");

        // Self-call initialize with pure-PQ slots succeeds and immediately latches classicalRetired = true (S6).
        IHybridAgileValidator.SlotConfig[] memory pqSlots = new IHybridAgileValidator.SlotConfig[](2);
        pqSlots[0] = IHybridAgileValidator.SlotConfig({
            signer: _erc7913Signer(address(mlDsaVerifier), mldsaSigner, bytes12("pure-mldsa01")),
            frameVerifier: address(0),
            frameKey: bytes32(0),
            family: IHybridAgileValidator.AlgoFamily.LATTICE_MLDSA
        });
        pqSlots[1] = IHybridAgileValidator.SlotConfig({
            signer: _erc7913Signer(address(slhDsaVerifier), sphincsSigner, bytes12("pure-slh-001")),
            frameVerifier: FrameConstants.LEANSPHINCS_VERIFIER,
            frameKey: SPHINCS_FRAME_KEY,
            family: IHybridAgileValidator.AlgoFamily.HASH_LEANSPHINCS
        });
        IHybridAgileValidator.InitConfig memory purePqCfg = IHybridAgileValidator.InitConfig({
            slots: pqSlots,
            emergencySigner: _erc7913Signer(address(slhDsaVerifier), emergSigner, bytes12("pure-emerg01")),
            emergencyFamily: IHybridAgileValidator.AlgoFamily.HASH_SLHDSA,
            timelockDelay: 48 hours
        });
        vm.prank(address(fresh));
        fresh.initialize(purePqCfg, address(0));
        assertTrue(fresh.isInitialized());
        assertTrue(fresh.getPolicy().classicalRetired);
    }

    function test_realEntryPointV09_handleOps_endToEnd() public {
        EntryPoint ep = new EntryPoint();
        EmbeddedHybridFrameAccount epAcct = new EmbeddedHybridFrameAccount(address(frameEnv), false, address(ep));
        epAcct.initialize(_defaultInitConfig(), address(0));
        vm.deal(address(epAcct), 5 ether);

        bytes memory execData =
            abi.encodePacked(address(target), uint256(0), abi.encodeCall(MockTarget.setValue, (4337)));
        bytes memory callData = abi.encodeCall(EmbeddedHybridFrameAccount.execute, (SINGLE_DEFAULT_MODE, execData));

        AAPackedUserOperation memory op = AAPackedUserOperation({
            sender: address(epAcct),
            nonce: ep.getNonce(address(epAcct), 0),
            initCode: "",
            callData: callData,
            accountGasLimits: bytes32((uint256(500_000) << 128) | uint256(300_000)),
            preVerificationGas: 50_000,
            gasFees: bytes32((uint256(1 gwei) << 128) | uint256(1 gwei)),
            paymasterAndData: "",
            signature: ""
        });
        bytes32 uoHash = ep.getUserOpHash(op);
        op.signature = _signPair(epAcct.userOpDigest(uoHash), ECC_PK, SPHINCS_PK);

        AAPackedUserOperation[] memory ops = new AAPackedUserOperation[](1);
        ops[0] = op;
        address payable beneficiary = payable(makeAddr("beneficiary4337"));
        address bundler = makeAddr("bundler4337");
        vm.prank(bundler, bundler);
        ep.handleOps(ops, beneficiary);

        assertEq(target.value(), 4337);
        assertEq(target.lastCaller(), address(epAcct));
        assertGt(beneficiary.balance, 0);
    }

    function test_verify_erc8286EdgeCasesAtomicModesAndDelegateApprove() public {
        bytes32 sigHash = keccak256("edge-verify");

        // 1. NotVerifyFrame (DEFAULT frame, even when called by 0xaa).
        frameEnv.clearClaims();
        frameEnv.setTxContext(address(account), sigHash, 0);
        MockFrameEnv.FrameDesc[] memory frames = new MockFrameEnv.FrameDesc[](1);
        frames[0] = MockFrameEnv.FrameDesc({
            mode: FrameConstants.FRAME_MODE_DEFAULT,
            flags: FrameConstants.APPROVE_EXECUTION_AND_PAYMENT,
            target: address(account),
            value: 0,
            dataLength: 0,
            status: 0
        });
        frameEnv.setFrames(frames);
        vm.prank(FrameConstants.ENTRY_POINT);
        vm.expectRevert(
            abi.encodeWithSelector(
                EmbeddedHybridFrameAccount.NotVerifyFrame.selector, FrameConstants.FRAME_MODE_DEFAULT
            )
        );
        account.verify("");

        // 2. InvalidVerifyTarget (resolvedTarget != account).
        frames[0].mode = FrameConstants.FRAME_MODE_VERIFY;
        frames[0].target = outsider;
        frameEnv.setFrames(frames);
        vm.expectRevert(
            abi.encodeWithSelector(EmbeddedHybridFrameAccount.InvalidVerifyTarget.selector, outsider, address(account))
        );
        account.verify("");

        // 3. InvalidVerifySender (txSender != account, resolvedTarget == account).
        frameEnv.setTxContext(outsider, sigHash, 0);
        frames[0].target = address(account);
        frameEnv.setFrames(frames);
        vm.expectRevert(
            abi.encodeWithSelector(EmbeddedHybridFrameAccount.InvalidVerifySender.selector, outsider, address(account))
        );
        account.verify("");

        // 4. Invalid 1-byte narrowing masks 0x00 and 0x04 revert VerificationFailed(0).
        _setupVerifyFrame(sigHash, address(account), FrameConstants.APPROVE_EXECUTION_AND_PAYMENT);
        frameEnv.addClaim(FrameConstants.SECP256K1_VERIFIER, secpFrameKey, sigHash);
        frameEnv.addClaim(FrameConstants.LEANSPHINCS_VERIFIER, SPHINCS_FRAME_KEY, sigHash);

        vm.expectRevert(abi.encodeWithSelector(EmbeddedHybridFrameAccount.VerificationFailed.selector, 0));
        account.verify(hex"00");
        vm.expectRevert(abi.encodeWithSelector(EmbeddedHybridFrameAccount.VerificationFailed.selector, 0));
        account.verify(hex"04");

        // 5. Slot without frameVerifier cannot approve EIP-8141 verify.
        EmbeddedHybridFrameAccount noFrameAcct =
            new EmbeddedHybridFrameAccount(address(frameEnv), false, mockEntryPoint);
        IHybridAgileValidator.InitConfig memory noFrameCfg = _defaultInitConfig();
        noFrameCfg.slots[1].frameVerifier = address(0);
        noFrameCfg.slots[1].frameKey = bytes32(0);
        noFrameAcct.initialize(noFrameCfg, address(0));

        frameEnv.clearClaims();
        frameEnv.setTxContext(address(noFrameAcct), sigHash, 0);
        frames[0].target = address(noFrameAcct);
        frameEnv.setFrames(frames);
        frameEnv.addClaim(FrameConstants.SECP256K1_VERIFIER, secpFrameKey, sigHash);
        vm.expectRevert(abi.encodeWithSelector(EmbeddedHybridFrameAccount.VerificationFailed.selector, 0));
        noFrameAcct.verify("");

        // 6. UNCONFIRMED slot blocks verify(), validateUserOp(), and isValidSignature() (S1).
        IHybridAgileValidator.SlotConfig memory mldsaSlot = IHybridAgileValidator.SlotConfig({
            signer: _erc7913Signer(address(mlDsaVerifier), mldsaSigner, bytes12("mldsa-unconf")),
            frameVerifier: FrameConstants.LEANSPHINCS_VERIFIER,
            frameKey: SPHINCS_FRAME_KEY,
            family: IHybridAgileValidator.AlgoFamily.HASH_LEANSPHINCS
        });
        bytes32 propDigest = account.controlDigest(
            IHybridAgileValidator.AuthKind.EMERGENCY,
            account.actionHashProposeSwap(1, mldsaSlot, IHybridAgileValidator.AuthKind.EMERGENCY)
        );
        account.proposeSwap(1, mldsaSlot, IHybridAgileValidator.AuthKind.EMERGENCY, _signRaw(EMERG_PK, propDigest));
        vm.warp(vm.getBlockTimestamp() + 48 hours);
        account.executeSwap();

        _setupVerifyFrame(sigHash, address(account), FrameConstants.APPROVE_EXECUTION_AND_PAYMENT);
        frameEnv.addClaim(FrameConstants.SECP256K1_VERIFIER, secpFrameKey, sigHash);
        frameEnv.addClaim(FrameConstants.LEANSPHINCS_VERIFIER, SPHINCS_FRAME_KEY, sigHash);
        vm.expectRevert(abi.encodeWithSelector(EmbeddedHybridFrameAccount.VerificationFailed.selector, 0));
        account.verify("");

        bytes32 uoHash = keccak256("unconf-uo");
        bytes memory uoSig = _signPair(account.userOpDigest(uoHash), ECC_PK, MLDSA_PK);
        vm.prank(mockEntryPoint);
        assertEq(
            account.validateUserOp(_makeUserOp(address(account), uoSig), uoHash, 0), ERC4337Utils.SIG_VALIDATION_FAILED
        );

        bytes32 msgHash = keccak256("unconf-1271");
        vm.prank(dappA);
        assertEq(
            account.isValidSignature(msgHash, _signPair(account.erc1271Digest(dappA, msgHash), ECC_PK, MLDSA_PK)),
            ERC1271_INVALID
        );

        // 7. Subclasses overriding _checkFrameModes() -> true enforce atomic-batch modes incl. predecessor i - 1.
        NoBatchAtomicEmbeddedAccount noBatchAcct =
            new NoBatchAtomicEmbeddedAccount(address(frameEnv), false, mockEntryPoint);
        noBatchAcct.initialize(_defaultInitConfig(), address(0));
        assertFalse(noBatchAcct.supportsExecutionMode(FrameConstants.FRAME_MODE_BATCH_ATOMIC));

        frameEnv.clearClaims();
        frameEnv.setTxContext(address(noBatchAcct), sigHash, 0);
        MockFrameEnv.FrameDesc[] memory batchAtomicFrames = new MockFrameEnv.FrameDesc[](3);
        batchAtomicFrames[0] = MockFrameEnv.FrameDesc({
            mode: FrameConstants.FRAME_MODE_VERIFY,
            flags: FrameConstants.APPROVE_EXECUTION_AND_PAYMENT,
            target: address(noBatchAcct),
            value: 0,
            dataLength: 0,
            status: 0
        });
        batchAtomicFrames[1] = MockFrameEnv.FrameDesc({
            mode: FrameConstants.FRAME_MODE_SENDER,
            flags: 0x04, // bit 2 = ATOMIC_BATCH
            target: address(noBatchAcct),
            value: 0,
            dataLength: 0,
            status: 0
        });
        batchAtomicFrames[2] = MockFrameEnv.FrameDesc({
            mode: FrameConstants.FRAME_MODE_SENDER,
            flags: 0x00, // final frame of atomic batch detected via predecessor i - 1
            target: address(noBatchAcct),
            value: 0,
            dataLength: 0,
            status: 0
        });
        frameEnv.setFrames(batchAtomicFrames);
        frameEnv.addClaim(FrameConstants.SECP256K1_VERIFIER, secpFrameKey, sigHash);
        frameEnv.addClaim(FrameConstants.LEANSPHINCS_VERIFIER, SPHINCS_FRAME_KEY, sigHash);
        frameEnv.setSenderApproved(true);
        // Execution bit stripped -> only APPROVE_PAYMENT (0x01) remains.
        assertEq(noBatchAcct.verify(""), FrameConstants.APPROVE_PAYMENT);

        NoSingleAtomicEmbeddedAccount noSingleAcct =
            new NoSingleAtomicEmbeddedAccount(address(frameEnv), false, mockEntryPoint);
        noSingleAcct.initialize(_defaultInitConfig(), address(0));
        frameEnv.clearClaims();
        frameEnv.setTxContext(address(noSingleAcct), sigHash, 0);
        MockFrameEnv.FrameDesc[] memory predAtomicFrames = new MockFrameEnv.FrameDesc[](3);
        predAtomicFrames[0] = MockFrameEnv.FrameDesc({
            mode: FrameConstants.FRAME_MODE_VERIFY,
            flags: FrameConstants.APPROVE_EXECUTION,
            target: address(noSingleAcct),
            value: 0,
            dataLength: 0,
            status: 0
        });
        predAtomicFrames[1] = MockFrameEnv.FrameDesc({
            mode: FrameConstants.FRAME_MODE_DEFAULT,
            flags: 0x04, // predecessor DEFAULT frame has ATOMIC_BATCH set
            target: address(target),
            value: 0,
            dataLength: 0,
            status: 0
        });
        predAtomicFrames[2] = MockFrameEnv.FrameDesc({
            mode: FrameConstants.FRAME_MODE_SENDER,
            flags: 0x00,
            target: address(noSingleAcct),
            value: 0,
            dataLength: 0,
            status: 0
        });
        frameEnv.setFrames(predAtomicFrames);
        frameEnv.addClaim(FrameConstants.SECP256K1_VERIFIER, secpFrameKey, sigHash);
        frameEnv.addClaim(FrameConstants.LEANSPHINCS_VERIFIER, SPHINCS_FRAME_KEY, sigHash);
        vm.expectRevert(abi.encodeWithSelector(EmbeddedHybridFrameAccount.VerificationFailed.selector, 0));
        noSingleAcct.verify("");

        // 8. USE_DELEGATE_APPROVE == true runs APPROVE via DELEGATECALL inside account context.
        MockDelegateFrameEnvEmbedded delEnv = new MockDelegateFrameEnvEmbedded(address(frameEnv));
        EmbeddedHybridFrameAccount delAcct = new EmbeddedHybridFrameAccount(address(delEnv), true, mockEntryPoint);
        delAcct.initialize(_defaultInitConfig(), address(0));

        frameEnv.clearClaims();
        frameEnv.setTxContext(address(delAcct), sigHash, 0);
        frames[0].target = address(delAcct);
        frames[0].flags = FrameConstants.APPROVE_EXECUTION_AND_PAYMENT;
        frameEnv.setFrames(frames);
        frameEnv.addClaim(FrameConstants.SECP256K1_VERIFIER, secpFrameKey, sigHash);
        frameEnv.addClaim(FrameConstants.LEANSPHINCS_VERIFIER, SPHINCS_FRAME_KEY, sigHash);

        vm.expectEmit(true, true, true, true, address(delAcct));
        emit MockDelegateFrameEnvEmbedded.DelegateApproveExecuted(
            address(delAcct), FrameConstants.APPROVE_EXECUTION_AND_PAYMENT
        );
        assertEq(delAcct.verify(""), FrameConstants.APPROVE_EXECUTION_AND_PAYMENT);
    }

    function test_controlPlane_ownerSwapCancelPrivilegesNoncesAndS9S10() public {
        IHybridAgileValidator.SlotConfig memory mldsaSlot = IHybridAgileValidator.SlotConfig({
            signer: _erc7913Signer(address(mlDsaVerifier), mldsaSigner, bytes12("mldsa-owner1")),
            frameVerifier: address(0),
            frameKey: bytes32(0),
            family: IHybridAgileValidator.AlgoFamily.LATTICE_MLDSA
        });

        // 1. Owner proposes swap via self-call, then cancels it (self-call cancel rejected; explicit sigs succeed).
        vm.prank(address(account));
        account.proposeSwap(0, mldsaSlot, IHybridAgileValidator.AuthKind.ALL_ORIGINAL, "");
        assertTrue(account.getPolicy().pendingSwap.active);

        vm.prank(address(account));
        vm.expectRevert(IHybridAgileValidator.SelfCallNotAllowed.selector);
        account.cancelSwap("");

        // Independent ownerNonce vs emergencyNonce: pre-sign cancelSwap BEFORE attacker spams emergency freeze!
        bytes32 preSignedCancel =
            account.controlDigest(IHybridAgileValidator.AuthKind.ALL_ORIGINAL, account.actionHashCancelSwap());
        bytes memory cancelSigs = _signPair(preSignedCancel, ECC_PK, SPHINCS_PK);

        bytes32 emergFreezeDigest = account.controlDigest(
            IHybridAgileValidator.AuthKind.EMERGENCY,
            account.actionHashFreeze(0, IHybridAgileValidator.AuthKind.EMERGENCY)
        );
        account.freeze(0, IHybridAgileValidator.AuthKind.EMERGENCY, _signRaw(EMERG_PK, emergFreezeDigest));
        assertEq(account.getPolicy().emergencyNonce, 1);

        // Pre-signed owner cancelSwap STILL succeeds despite emergencyNonce advancing!
        account.cancelSwap(cancelSigs);
        assertFalse(account.getPolicy().pendingSwap.active);

        // 2. Owner swap while slot 0 is FROZEN preserves FROZEN status and latches classicalRetired immediately!
        bytes32 ownerPropDigest = account.controlDigest(
            IHybridAgileValidator.AuthKind.ALL_ORIGINAL,
            account.actionHashProposeSwap(0, mldsaSlot, IHybridAgileValidator.AuthKind.ALL_ORIGINAL)
        );
        account.proposeSwap(
            0, mldsaSlot, IHybridAgileValidator.AuthKind.ALL_ORIGINAL, _signPair(ownerPropDigest, ECC_PK, SPHINCS_PK)
        );
        vm.warp(vm.getBlockTimestamp() + 48 hours);
        account.executeSwap();
        assertTrue(account.getPolicy().classicalRetired);
        assertEq(uint8(account.getSlot(0).status), uint8(IHybridAgileValidator.SlotStatus.FROZEN));

        // Unfreeze slot 0 with new keys [MLDSA, SPHINCS].
        bytes32 unfreezeDigest =
            account.controlDigest(IHybridAgileValidator.AuthKind.ALL_ORIGINAL, account.actionHashUnfreeze(0));
        account.unfreeze(0, _signPair(unfreezeDigest, MLDSA_PK, SPHINCS_PK));
        assertEq(uint8(account.getSlot(0).status), uint8(IHybridAgileValidator.SlotStatus.ACTIVE));

        // 3. Emergency privilege escalation rejected across all non-emergency control actions.
        bytes memory emergSig = _signRaw(
            EMERG_PK,
            account.controlDigest(
                IHybridAgileValidator.AuthKind.EMERGENCY, account.actionHashSetTimelockDelay(72 hours)
            )
        );
        vm.expectRevert(IHybridAgileValidator.UnauthorizedControlAction.selector);
        account.setTimelockDelay(72 hours, emergSig);

        bytes memory candidateEmerg = _erc7913Signer(address(slhDsaVerifier), emerg2Signer, bytes12("slh-emerg-99"));
        bytes memory emergRotSig = _signRaw(
            EMERG_PK,
            account.controlDigest(
                IHybridAgileValidator.AuthKind.EMERGENCY,
                account.actionHashRotateEmergencyKey(candidateEmerg, IHybridAgileValidator.AlgoFamily.HASH_SLHDSA)
            )
        );
        vm.expectRevert(IHybridAgileValidator.UnauthorizedControlAction.selector);
        account.rotateEmergencyKey(candidateEmerg, IHybridAgileValidator.AlgoFamily.HASH_SLHDSA, emergRotSig);

        // 4. S3 second-swap cap: execute an emergency swap -> second emergency proposeSwap reverts UnconfirmedSwapExists.
        IHybridAgileValidator.SlotConfig memory mldsaSlot2 = IHybridAgileValidator.SlotConfig({
            signer: _erc7913Signer(address(mlDsaVerifier), eccSigner, bytes12("mldsa-em-002")),
            frameVerifier: address(0),
            frameKey: bytes32(0),
            family: IHybridAgileValidator.AlgoFamily.LATTICE_MLDSA
        });
        bytes32 ep1 = account.controlDigest(
            IHybridAgileValidator.AuthKind.EMERGENCY,
            account.actionHashProposeSwap(0, mldsaSlot2, IHybridAgileValidator.AuthKind.EMERGENCY)
        );
        account.proposeSwap(0, mldsaSlot2, IHybridAgileValidator.AuthKind.EMERGENCY, _signRaw(EMERG_PK, ep1));
        vm.warp(vm.getBlockTimestamp() + 48 hours);
        account.executeSwap();

        bytes32 ep2 = account.controlDigest(
            IHybridAgileValidator.AuthKind.EMERGENCY,
            account.actionHashProposeSwap(1, mldsaSlot2, IHybridAgileValidator.AuthKind.EMERGENCY)
        );
        vm.expectRevert(IHybridAgileValidator.UnconfirmedSwapExists.selector);
        account.proposeSwap(1, mldsaSlot2, IHybridAgileValidator.AuthKind.EMERGENCY, _signRaw(EMERG_PK, ep2));

        // Revert so slots are ACTIVE again, then verify S9 reverting verifier & S10 STATICCALL on validateUserOp.
        bytes32 revDigest =
            account.controlDigest(IHybridAgileValidator.AuthKind.ALL_ORIGINAL, account.actionHashRevertSwap());
        account.revertSwap(_signPair(revDigest, MLDSA_PK, SPHINCS_PK));

        bytes32 uoHash = keccak256("s9-s10-uo");
        bytes memory sig = _signPair(account.userOpDigest(uoHash), MLDSA_PK, SPHINCS_PK);

        slhDsaVerifier.setShouldRevert(true);
        vm.prank(mockEntryPoint);
        assertEq(
            account.validateUserOp(_makeUserOp(address(account), sig), uoHash, 0), ERC4337Utils.SIG_VALIDATION_FAILED
        );
        slhDsaVerifier.setShouldRevert(false);

        slhDsaVerifier.setTrySstore(true);
        vm.prank(mockEntryPoint);
        assertEq(
            account.validateUserOp(_makeUserOp(address(account), sig), uoHash, 0), ERC4337Utils.SIG_VALIDATION_FAILED
        );
        assertEq(slhDsaVerifier.sstoreProbe(), 0);
        slhDsaVerifier.setTrySstore(false);
    }

    function test_strictRegistry_allNegativePathsMidTimelockRevocationAndEvents() public {
        address delegatedReg = makeAddr("delegatedReg7702");
        vm.etch(delegatedReg, abi.encodePacked(bytes3(0xef0100), address(registry)));

        // EOA and EIP-7702 delegated registry rejected in initialize() and setVerifierRegistry().
        EmbeddedHybridFrameAccount fresh = new EmbeddedHybridFrameAccount(address(frameEnv), false, mockEntryPoint);
        vm.expectRevert(abi.encodeWithSelector(IHybridAgileValidator.InvalidVerifierRegistry.selector, outsider));
        fresh.initialize(_defaultInitConfig(), outsider);

        vm.expectRevert(abi.encodeWithSelector(IHybridAgileValidator.InvalidVerifierRegistry.selector, delegatedReg));
        fresh.initialize(_defaultInitConfig(), delegatedReg);

        vm.prank(address(account));
        vm.expectRevert(abi.encodeWithSelector(IHybridAgileValidator.InvalidVerifierRegistry.selector, outsider));
        account.setVerifierRegistry(outsider, "");

        vm.prank(address(account));
        vm.expectRevert(abi.encodeWithSelector(IHybridAgileValidator.InvalidVerifierRegistry.selector, delegatedReg));
        account.setVerifierRegistry(delegatedReg, "");

        // SstoreRegistry rejected via STATICCALL (S10) with sstoreProbe == 0.
        SstoreRegistryEmbedded sstoreReg = new SstoreRegistryEmbedded();
        vm.prank(address(account));
        vm.expectRevert(
            abi.encodeWithSelector(
                IHybridAgileValidator.VerifierFamilyNotAttested.selector,
                address(slhDsaVerifier),
                IHybridAgileValidator.AlgoFamily.HASH_LEANSPHINCS,
                IHybridAgileValidator.AlgoFamily.NONE
            )
        );
        account.setVerifierRegistry(address(sstoreReg), "");
        assertEq(sstoreReg.sstoreProbe(), 0);

        // Register dedicated emergency verifier and enable strict registry with event assertion.
        MockERC7913Verifier emergSlhVerifier = new MockERC7913Verifier();
        vm.prank(governance);
        registry.registerVerifier(address(emergSlhVerifier), IHybridAgileValidator.AlgoFamily.HASH_SLHDSA);

        vm.prank(address(account));
        account.rotateEmergencyKey(
            _erc7913Signer(address(emergSlhVerifier), emerg2Signer, bytes12("slh-em-reg01")),
            IHybridAgileValidator.AlgoFamily.HASH_SLHDSA,
            ""
        );

        // Unauthorized & emergency callers rejected on setVerifierRegistry.
        vm.prank(outsider);
        vm.expectRevert(IHybridAgileValidator.UnauthorizedControlAction.selector);
        account.setVerifierRegistry(address(registry), "");

        bytes32 emergSetRegDigest = account.controlDigest(
            IHybridAgileValidator.AuthKind.EMERGENCY, account.actionHashSetVerifierRegistry(address(registry))
        );
        vm.expectRevert(IHybridAgileValidator.UnauthorizedControlAction.selector);
        account.setVerifierRegistry(address(registry), _signRaw(EMERG2_PK, emergSetRegDigest));

        // Frozen slot blocks self-call setVerifierRegistry (S5), then unfreeze and enable with event assertion.
        bytes32 frzDigest = account.controlDigest(
            IHybridAgileValidator.AuthKind.EMERGENCY,
            account.actionHashFreeze(0, IHybridAgileValidator.AuthKind.EMERGENCY)
        );
        account.freeze(0, IHybridAgileValidator.AuthKind.EMERGENCY, _signRaw(EMERG2_PK, frzDigest));

        vm.prank(address(account));
        vm.expectRevert(IHybridAgileValidator.SelfCallNotAllowed.selector);
        account.setVerifierRegistry(address(registry), "");

        bytes32 unfrzDigest =
            account.controlDigest(IHybridAgileValidator.AuthKind.ALL_ORIGINAL, account.actionHashUnfreeze(0));
        account.unfreeze(0, _signPair(unfrzDigest, ECC_PK, SPHINCS_PK));

        vm.prank(address(account));
        vm.expectEmit(true, true, true, true, address(account));
        emit EmbeddedHybridFrameAccount.VerifierRegistryUpdated(address(account), address(0), address(registry));
        account.setVerifierRegistry(address(registry), "");

        // rotateEmergencyKey rejects mislabeled verifier under strict mode & codeless/7702 signers.
        vm.prank(address(account));
        vm.expectRevert(
            abi.encodeWithSelector(
                IHybridAgileValidator.VerifierFamilyNotAttested.selector,
                address(mlDsaVerifier),
                IHybridAgileValidator.AlgoFamily.HASH_SLHDSA,
                IHybridAgileValidator.AlgoFamily.LATTICE_MLDSA
            )
        );
        account.rotateEmergencyKey(
            _erc7913Signer(address(mlDsaVerifier), emergSigner, bytes12("bad-em-reg01")),
            IHybridAgileValidator.AlgoFamily.HASH_SLHDSA,
            ""
        );

        vm.prank(address(account));
        vm.expectRevert(IHybridAgileValidator.PostQuantumEOASignerNotAllowed.selector);
        account.rotateEmergencyKey(
            _erc7913Signer(outsider, emergSigner, bytes12("eoa-em-reg01")),
            IHybridAgileValidator.AlgoFamily.HASH_SLHDSA,
            ""
        );

        // Mid-timelock revocation blocks executeSwap!
        IHybridAgileValidator.SlotConfig memory mlSlot = IHybridAgileValidator.SlotConfig({
            signer: _erc7913Signer(address(mlDsaVerifier), mldsaSigner, bytes12("mldsa-revok1")),
            frameVerifier: address(0),
            frameKey: bytes32(0),
            family: IHybridAgileValidator.AlgoFamily.LATTICE_MLDSA
        });
        vm.prank(address(account));
        account.proposeSwap(0, mlSlot, IHybridAgileValidator.AuthKind.ALL_ORIGINAL, "");

        vm.prank(governance);
        registry.revokeVerifier(address(mlDsaVerifier));

        vm.warp(vm.getBlockTimestamp() + 48 hours);
        vm.expectRevert(
            abi.encodeWithSelector(
                IHybridAgileValidator.VerifierFamilyNotAttested.selector,
                address(mlDsaVerifier),
                IHybridAgileValidator.AlgoFamily.LATTICE_MLDSA,
                IHybridAgileValidator.AlgoFamily.NONE
            )
        );
        account.executeSwap();

        // Clearing registry back to address(0) emits event and allows executeSwap again.
        vm.prank(address(account));
        vm.expectEmit(true, true, true, true, address(account));
        emit EmbeddedHybridFrameAccount.VerifierRegistryUpdated(address(account), address(registry), address(0));
        account.setVerifierRegistry(address(0), "");
        assertEq(account.verifierRegistry(), address(0));

        account.executeSwap();
        assertEq(uint8(account.getSlot(0).config.family), uint8(IHybridAgileValidator.AlgoFamily.LATTICE_MLDSA));

        // UnconfirmedSwapExists blocks setVerifierRegistry.
        IHybridAgileValidator.SlotConfig memory emergMlSlot = IHybridAgileValidator.SlotConfig({
            signer: _erc7913Signer(address(mlDsaVerifier), eccSigner, bytes12("mldsa-unconf")),
            frameVerifier: address(0),
            frameKey: bytes32(0),
            family: IHybridAgileValidator.AlgoFamily.LATTICE_MLDSA
        });
        bytes32 emPropDigest = account.controlDigest(
            IHybridAgileValidator.AuthKind.EMERGENCY,
            account.actionHashProposeSwap(0, emergMlSlot, IHybridAgileValidator.AuthKind.EMERGENCY)
        );
        account.proposeSwap(0, emergMlSlot, IHybridAgileValidator.AuthKind.EMERGENCY, _signRaw(EMERG2_PK, emPropDigest));
        vm.warp(vm.getBlockTimestamp() + 48 hours);
        account.executeSwap();

        vm.expectRevert(IHybridAgileValidator.UnconfirmedSwapExists.selector);
        account.setVerifierRegistry(address(0), "");
    }
}
