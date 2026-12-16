// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Test} from "forge-std/Test.sol";
import {Account as OZAccount} from "@openzeppelin/contracts/account/Account.sol";
import {ERC4337Utils} from "@openzeppelin/contracts/account/utils/ERC4337Utils.sol";
import {
    ERC7579Utils,
    Mode,
    ModeSelector,
    ModePayload
} from "@openzeppelin/contracts/account/utils/draft-ERC7579Utils.sol";
import {
    IERC7579Hook,
    IERC7579Module,
    MODULE_TYPE_VALIDATOR,
    MODULE_TYPE_EXECUTOR,
    MODULE_TYPE_FALLBACK,
    MODULE_TYPE_HOOK
} from "@openzeppelin/contracts/interfaces/draft-IERC7579.sol";
import {IERC1271} from "@openzeppelin/contracts/interfaces/IERC1271.sol";

import {FrameConstants} from "../../src/frame/FrameConstants.sol";
import {IFrameEnv} from "../../src/interfaces/IFrameEnv.sol";
import {IHybridAgileValidator} from "../../src/interfaces/IHybridAgileValidator.sol";
import {HybridAgileValidator} from "../../src/modules/HybridAgileValidator.sol";
import {ReferenceFrameAccount} from "../../src/reference/ReferenceFrameAccount.sol";
import {MockFrameEnv} from "../mocks/MockFrameEnv.sol";
import {MockERC7913Verifier} from "../mocks/MockERC7913Verifier.sol";
import {MockTarget} from "../mocks/MockTarget.sol";

/// @dev Test subclass rejecting `FRAME_MODE_BATCH_ATOMIC` (0x0300) to verify Review Focus #4.
contract NoBatchAtomicFrameAccount is ReferenceFrameAccount {
    constructor(address frameEnv_, bool useDelegateApprove_, address entryPoint_)
        ReferenceFrameAccount(frameEnv_, useDelegateApprove_, entryPoint_)
    {}

    function _supportsFrameMode(bytes32 mode) internal view virtual override returns (bool) {
        return mode != FrameConstants.FRAME_MODE_BATCH_ATOMIC;
    }
}

/// @dev Test subclass rejecting `FRAME_MODE_SINGLE_ATOMIC` (0x0200) to verify predecessor-flag atomic detection.
contract NoSingleAtomicFrameAccount is ReferenceFrameAccount {
    constructor(address frameEnv_, bool useDelegateApprove_, address entryPoint_)
        ReferenceFrameAccount(frameEnv_, useDelegateApprove_, entryPoint_)
    {}

    function _supportsFrameMode(bytes32 mode) internal view virtual override returns (bool) {
        return mode != FrameConstants.FRAME_MODE_SINGLE_ATOMIC;
    }
}

/// @dev Malicious Type-11 module attempting an `SSTORE` during `validateFrame` to prove S10 (`STATICCALL`).
contract MockStatefulFrameValidator {
    uint256 public sstoreProbe;

    function onInstall(bytes calldata) external {}

    function onUninstall(bytes calldata) external {}

    function isModuleType(uint256 moduleTypeId) external pure returns (bool) {
        return moduleTypeId == FrameConstants.MODULE_TYPE_FRAME_VALIDATOR;
    }

    function validateFrame(bytes calldata) external returns (uint8) {
        ++sstoreProbe;
        return FrameConstants.APPROVE_EXECUTION_AND_PAYMENT;
    }
}

/// @dev Minimal non-Type-11 module for testing `ERC7579MismatchedModuleTypeId`.
contract MockNonFrameValidator is IERC7579Module {
    function onInstall(bytes calldata) external override {}

    function onUninstall(bytes calldata) external override {}

    function isModuleType(uint256 moduleTypeId) external pure override returns (bool) {
        return moduleTypeId == MODULE_TYPE_VALIDATOR;
    }
}

/// @dev Type-4 ERC-7579 hook tracking `preCheck`/`postCheck` invocations and supporting revert injection.
contract MockTrackingHook is IERC7579Hook {
    error HookBlocked();

    uint256 public preCheckCount;
    uint256 public postCheckCount;
    bool public shouldRevert;

    function setShouldRevert(bool value) external {
        shouldRevert = value;
    }

    function onInstall(bytes calldata) external override {}

    function onUninstall(bytes calldata) external override {}

    function isModuleType(uint256 moduleTypeId) external pure override returns (bool) {
        return moduleTypeId == MODULE_TYPE_HOOK;
    }

    function preCheck(address, uint256, bytes calldata) external override returns (bytes memory) {
        if (shouldRevert) revert HookBlocked();
        ++preCheckCount;
        return abi.encode(preCheckCount);
    }

    function postCheck(bytes calldata hookData) external override {
        if (shouldRevert) revert HookBlocked();
        require(abi.decode(hookData, (uint256)) == preCheckCount, "hookData mismatch");
        ++postCheckCount;
    }
}

/// @dev Mock `IFrameEnv` forwarding reads to a backing `MockFrameEnv` while recording `DELEGATECALL` approve.
contract MockDelegateFrameEnv is IFrameEnv {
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

contract ReferenceFrameAccountTest is Test {
    bytes4 internal constant ERC1271_MAGIC = IERC1271.isValidSignature.selector;

    MockFrameEnv internal frameEnv;
    MockERC7913Verifier internal mockVerifier;
    HybridAgileValidator internal validator;
    ReferenceFrameAccount internal account;
    MockTarget internal mockTarget;

    uint256 internal eccPk = 0xA11CE;
    address internal eccSigner;

    uint256 internal pqPk = 0xB0B;
    address internal pqSigner;

    uint256 internal swapPqPk = 0xC0C;
    address internal swapPqSigner;

    uint256 internal emergencyPk = 0xE0E;
    address internal emergencySignerAddr;

    bytes32 internal secpFrameKey;
    bytes32 internal sphincsFrameKey = keccak256("leanSPHINCS-pk-slot-1");
    bytes32 internal swapSphincsFrameKey = keccak256("leanSPHINCS-pk-slot-1-new");
    bytes32 internal sigHash = keccak256("eip8141-canonical-tx-sig-hash");

    function setUp() public {
        frameEnv = new MockFrameEnv();
        mockVerifier = new MockERC7913Verifier();
        validator = new HybridAgileValidator(address(frameEnv));
        mockTarget = new MockTarget();

        eccSigner = vm.addr(eccPk);
        pqSigner = vm.addr(pqPk);
        swapPqSigner = vm.addr(swapPqPk);
        emergencySignerAddr = vm.addr(emergencyPk);
        secpFrameKey = bytes32(uint256(uint160(eccSigner)));

        account = new ReferenceFrameAccount(address(frameEnv), false, address(0));
        account.initialize(address(validator), abi.encode(_frameInitConfig()));
        vm.deal(address(account), 10 ether);
    }

    // -------------------------------------------------------------------------
    // Helpers
    // -------------------------------------------------------------------------

    function _erc7913Signer(address verifier, address keySigner, bytes12 tag) internal pure returns (bytes memory) {
        return abi.encodePacked(verifier, keySigner, tag);
    }

    function _frameInitConfig() internal view returns (IHybridAgileValidator.InitConfig memory) {
        IHybridAgileValidator.SlotConfig[] memory slots = new IHybridAgileValidator.SlotConfig[](2);
        slots[0] = IHybridAgileValidator.SlotConfig({
            signer: abi.encodePacked(eccSigner),
            frameVerifier: FrameConstants.SECP256K1_VERIFIER,
            frameKey: secpFrameKey,
            family: IHybridAgileValidator.AlgoFamily.CLASSICAL_ECC
        });
        slots[1] = IHybridAgileValidator.SlotConfig({
            signer: _erc7913Signer(address(mockVerifier), pqSigner, bytes12("sphincs-0001")),
            frameVerifier: FrameConstants.LEANSPHINCS_VERIFIER,
            frameKey: sphincsFrameKey,
            family: IHybridAgileValidator.AlgoFamily.HASH_LEANSPHINCS
        });

        return IHybridAgileValidator.InitConfig({
            slots: slots,
            emergencySigner: _erc7913Signer(address(mockVerifier), emergencySignerAddr, bytes12("slh-emerg-01")),
            emergencyFamily: IHybridAgileValidator.AlgoFamily.HASH_SLHDSA,
            timelockDelay: 48 hours
        });
    }

    function _mixed4337OnlySlotInitConfig() internal view returns (IHybridAgileValidator.InitConfig memory) {
        IHybridAgileValidator.SlotConfig[] memory slots = new IHybridAgileValidator.SlotConfig[](2);
        slots[0] = IHybridAgileValidator.SlotConfig({
            signer: abi.encodePacked(eccSigner),
            frameVerifier: FrameConstants.SECP256K1_VERIFIER,
            frameKey: secpFrameKey,
            family: IHybridAgileValidator.AlgoFamily.CLASSICAL_ECC
        });
        slots[1] = IHybridAgileValidator.SlotConfig({
            signer: _erc7913Signer(address(mockVerifier), pqSigner, bytes12("mldsa-4337-1")),
            frameVerifier: address(0),
            frameKey: bytes32(0),
            family: IHybridAgileValidator.AlgoFamily.LATTICE_MLDSA
        });

        return IHybridAgileValidator.InitConfig({
            slots: slots,
            emergencySigner: _erc7913Signer(address(mockVerifier), emergencySignerAddr, bytes12("slh-emerg-01")),
            emergencyFamily: IHybridAgileValidator.AlgoFamily.HASH_SLHDSA,
            timelockDelay: 48 hours
        });
    }

    function _signRaw(uint256 pk, bytes32 digest) internal pure returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(pk, digest);
        return abi.encodePacked(r, s, v);
    }

    function _singleExecMode() internal pure returns (bytes32) {
        return Mode.unwrap(
            ERC7579Utils.encodeMode(
                ERC7579Utils.CALLTYPE_SINGLE,
                ERC7579Utils.EXECTYPE_DEFAULT,
                ModeSelector.wrap(bytes4(0)),
                ModePayload.wrap(bytes22(0))
            )
        );
    }

    function _setupStandardFrameTx(address txSender, uint8 verifyAllowedScope, address senderTarget) internal {
        MockFrameEnv.FrameDesc[] memory frames = new MockFrameEnv.FrameDesc[](4);
        frames[0] = MockFrameEnv.FrameDesc({
            mode: FrameConstants.FRAME_MODE_PROOF,
            flags: 0,
            target: FrameConstants.SECP256K1_VERIFIER,
            value: 0,
            dataLength: 129,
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
            flags: verifyAllowedScope,
            target: address(0),
            value: 0,
            dataLength: 20,
            status: 0
        });
        frames[3] = MockFrameEnv.FrameDesc({
            mode: FrameConstants.FRAME_MODE_SENDER, flags: 0, target: senderTarget, value: 0, dataLength: 128, status: 0
        });

        frameEnv.setTxContext(txSender, sigHash, 2);
        frameEnv.setFrames(frames);
    }

    function _addBothClaims() internal {
        frameEnv.clearClaims();
        frameEnv.addClaim(FrameConstants.SECP256K1_VERIFIER, secpFrameKey, sigHash);
        frameEnv.addClaim(FrameConstants.LEANSPHINCS_VERIFIER, sphincsFrameKey, sigHash);
    }

    // -------------------------------------------------------------------------
    // 1. Happy Path: Execution & Payment Approval + SENDER Self-Call Execute
    // -------------------------------------------------------------------------

    function test_verify_approvesExecutionAndPayment_whenBothClaimsHold() public {
        _setupStandardFrameTx(address(account), FrameConstants.APPROVE_EXECUTION_AND_PAYMENT, address(0));
        _addBothClaims();

        // Metadata & ERC-8286 capability checks
        assertEq(account.executionRoute(), FrameConstants.EXECUTION_ROUTE_CONTRACT);
        assertEq(account.accountId(), "pq-agile-modules.reference-frame-account.v0.1.0");
        assertEq(address(account.entryPoint()), address(ERC4337Utils.ENTRYPOINT_V09));
        assertFalse(account.supportsApprovalMode(FrameConstants.APPROVE_NONE));
        assertTrue(account.supportsApprovalMode(FrameConstants.APPROVE_PAYMENT));
        assertTrue(account.supportsApprovalMode(FrameConstants.APPROVE_EXECUTION));
        assertTrue(account.supportsApprovalMode(FrameConstants.APPROVE_EXECUTION_AND_PAYMENT));
        assertFalse(account.supportsApprovalMode(0x04));

        assertTrue(account.supportsExecutionMode(FrameConstants.FRAME_MODE_SINGLE));
        assertTrue(account.supportsExecutionMode(FrameConstants.FRAME_MODE_SINGLE_ATOMIC));
        assertTrue(account.supportsExecutionMode(FrameConstants.FRAME_MODE_BATCH));
        assertTrue(account.supportsExecutionMode(FrameConstants.FRAME_MODE_BATCH_ATOMIC));
        assertTrue(account.supportsExecutionMode(_singleExecMode()));

        // VERIFY frame
        vm.prank(FrameConstants.ENTRY_POINT);
        uint8 mode = account.verify(abi.encodePacked(address(validator)));
        assertEq(mode, FrameConstants.APPROVE_EXECUTION_AND_PAYMENT);
        assertTrue(frameEnv.senderApproved());
        assertEq(frameEnv.payer(), address(account));
        assertEq(frameEnv.lastApprovedScope(), FrameConstants.APPROVE_EXECUTION_AND_PAYMENT);

        // Subsequent simulated SENDER frame: caller == tx.sender == address(account)
        bytes memory innerCall = abi.encodeCall(MockTarget.setValue, (42));
        bytes memory execCalldata = abi.encodePacked(address(mockTarget), uint256(0.25 ether), innerCall);

        vm.prank(address(account));
        account.execute(_singleExecMode(), execCalldata);

        assertEq(mockTarget.value(), 42);
        assertEq(mockTarget.lastCaller(), address(account));
        assertEq(mockTarget.lastEthValue(), 0.25 ether);
        assertEq(address(mockTarget).balance, 0.25 ether);
    }

    // -------------------------------------------------------------------------
    // 2. Allowed Scope Masking & Paymaster Mode (Execution-Only)
    // -------------------------------------------------------------------------

    function test_verify_respectsAllowedScopeAndPaymasterMode() public {
        _setupStandardFrameTx(address(account), FrameConstants.APPROVE_EXECUTION, address(account));
        _addBothClaims();

        vm.prank(FrameConstants.ENTRY_POINT);
        uint8 mode = account.verify(abi.encodePacked(address(validator)));
        assertEq(mode, FrameConstants.APPROVE_EXECUTION);
        assertTrue(frameEnv.senderApproved());
        assertEq(frameEnv.payer(), address(0));
        assertEq(frameEnv.lastApprovedScope(), FrameConstants.APPROVE_EXECUTION);

        // Optional 1-byte requested scope narrows allowedScope == 0x3 down to 0x2 (execution only)
        _setupStandardFrameTx(address(account), FrameConstants.APPROVE_EXECUTION_AND_PAYMENT, address(account));
        vm.prank(FrameConstants.ENTRY_POINT);
        uint8 narrowed = account.verify(abi.encodePacked(address(validator), FrameConstants.APPROVE_EXECUTION));
        assertEq(narrowed, FrameConstants.APPROVE_EXECUTION);
        assertTrue(frameEnv.senderApproved());
        assertEq(frameEnv.payer(), address(0));
        assertEq(frameEnv.lastApprovedScope(), FrameConstants.APPROVE_EXECUTION);

        // Invalid 1-byte narrowing scopes (0x00, 0x04, 0xff) cause validateFrame -> 0 -> verify reverts without APPROVE
        _setupStandardFrameTx(address(account), FrameConstants.APPROVE_EXECUTION_AND_PAYMENT, address(account));
        vm.prank(address(account));
        assertEq(validator.validateFrame(hex"00"), FrameConstants.APPROVE_NONE);
        vm.prank(address(account));
        assertEq(validator.validateFrame(hex"04"), FrameConstants.APPROVE_NONE);
        vm.prank(address(account));
        assertEq(validator.validateFrame(hex"ff"), FrameConstants.APPROVE_NONE);

        vm.prank(FrameConstants.ENTRY_POINT);
        vm.expectRevert(abi.encodeWithSelector(ReferenceFrameAccount.VerificationFailed.selector, uint8(0)));
        account.verify(abi.encodePacked(address(validator), hex"ff"));
        assertFalse(frameEnv.senderApproved());
        assertEq(frameEnv.lastApprovedScope(), 0);

        // Extra trailing validator data (> 1 byte) causes validateFrame -> 0 -> verify reverts without APPROVE
        _setupStandardFrameTx(address(account), FrameConstants.APPROVE_EXECUTION_AND_PAYMENT, address(account));
        vm.prank(FrameConstants.ENTRY_POINT);
        vm.expectRevert(abi.encodeWithSelector(ReferenceFrameAccount.VerificationFailed.selector, uint8(0)));
        account.verify(abi.encodePacked(address(validator), hex"0301"));
        assertFalse(frameEnv.senderApproved());
        assertEq(frameEnv.payer(), address(0));
        assertEq(frameEnv.lastApprovedScope(), 0);
    }

    // -------------------------------------------------------------------------
    // 3. Missing Claim, Exact sigHash Match, Frozen Slot & Unconfirmed Swap (S1)
    // -------------------------------------------------------------------------

    function test_verify_revertsIfEitherClaimMissingOrSlotFrozen() public {
        _setupStandardFrameTx(address(account), FrameConstants.APPROVE_EXECUTION_AND_PAYMENT, address(account));

        // 3a. Missing leanSPHINCS claim (only secp256k1 present)
        frameEnv.clearClaims();
        frameEnv.addClaim(FrameConstants.SECP256K1_VERIFIER, secpFrameKey, sigHash);
        vm.prank(FrameConstants.ENTRY_POINT);
        vm.expectRevert(abi.encodeWithSelector(ReferenceFrameAccount.VerificationFailed.selector, uint8(0)));
        account.verify(abi.encodePacked(address(validator)));
        assertFalse(frameEnv.senderApproved());
        assertEq(frameEnv.lastApprovedScope(), 0);

        // 3b. Missing secp256k1 claim (only leanSPHINCS present)
        frameEnv.clearClaims();
        frameEnv.addClaim(FrameConstants.LEANSPHINCS_VERIFIER, sphincsFrameKey, sigHash);
        vm.prank(FrameConstants.ENTRY_POINT);
        vm.expectRevert(abi.encodeWithSelector(ReferenceFrameAccount.VerificationFailed.selector, uint8(0)));
        account.verify(abi.encodePacked(address(validator)));
        assertFalse(frameEnv.senderApproved());
        assertEq(frameEnv.lastApprovedScope(), 0);

        // 3c. Claims present for bytes32(0) instead of exact sigHash (EIP-8141 HASCLAIM exact match)
        frameEnv.clearClaims();
        frameEnv.addClaim(FrameConstants.SECP256K1_VERIFIER, secpFrameKey, bytes32(0));
        frameEnv.addClaim(FrameConstants.LEANSPHINCS_VERIFIER, sphincsFrameKey, bytes32(0));
        vm.prank(FrameConstants.ENTRY_POINT);
        vm.expectRevert(abi.encodeWithSelector(ReferenceFrameAccount.VerificationFailed.selector, uint8(0)));
        account.verify(abi.encodePacked(address(validator)));
        assertFalse(frameEnv.senderApproved());
        assertEq(frameEnv.lastApprovedScope(), 0);

        // 3d. Both claims valid, but Slot 1 is FROZEN (S1)
        _addBothClaims();
        bytes32 freezeDigest = validator.controlDigest(
            address(account),
            IHybridAgileValidator.AuthKind.EMERGENCY,
            validator.actionHashFreeze(1, IHybridAgileValidator.AuthKind.EMERGENCY)
        );
        validator.freeze(
            address(account), 1, IHybridAgileValidator.AuthKind.EMERGENCY, _signRaw(emergencyPk, freezeDigest)
        );

        vm.prank(FrameConstants.ENTRY_POINT);
        vm.expectRevert(abi.encodeWithSelector(ReferenceFrameAccount.VerificationFailed.selector, uint8(0)));
        account.verify(abi.encodePacked(address(validator)));
        assertFalse(frameEnv.senderApproved());
        assertEq(frameEnv.payer(), address(0));
        assertEq(frameEnv.lastApprovedScope(), 0);

        // 3e. Emergency swap executed -> slot enters UNCONFIRMED (S1) -> validateFrame returns 0 even with new claim
        IHybridAgileValidator.SlotConfig memory newSlot = IHybridAgileValidator.SlotConfig({
            signer: _erc7913Signer(address(mockVerifier), swapPqSigner, bytes12("sphincs-0002")),
            frameVerifier: FrameConstants.LEANSPHINCS_VERIFIER,
            frameKey: swapSphincsFrameKey,
            family: IHybridAgileValidator.AlgoFamily.HASH_LEANSPHINCS
        });
        bytes32 swapDigest = validator.controlDigest(
            address(account),
            IHybridAgileValidator.AuthKind.EMERGENCY,
            validator.actionHashProposeSwap(1, newSlot, IHybridAgileValidator.AuthKind.EMERGENCY)
        );
        validator.proposeSwap(
            address(account), 1, newSlot, IHybridAgileValidator.AuthKind.EMERGENCY, _signRaw(emergencyPk, swapDigest)
        );
        vm.warp(block.timestamp + 48 hours);
        validator.executeSwap(address(account));

        frameEnv.clearClaims();
        frameEnv.addClaim(FrameConstants.SECP256K1_VERIFIER, secpFrameKey, sigHash);
        frameEnv.addClaim(FrameConstants.LEANSPHINCS_VERIFIER, swapSphincsFrameKey, sigHash);

        vm.prank(FrameConstants.ENTRY_POINT);
        vm.expectRevert(abi.encodeWithSelector(ReferenceFrameAccount.VerificationFailed.selector, uint8(0)));
        account.verify(abi.encodePacked(address(validator)));
        assertFalse(frameEnv.senderApproved());
        assertEq(frameEnv.lastApprovedScope(), 0);
    }

    // -------------------------------------------------------------------------
    // 4. Slot Without Frame Verifier (4337-Only ML-DSA Slot)
    // -------------------------------------------------------------------------

    function test_verify_revertsForSlotWithoutFrameVerifier() public {
        ReferenceFrameAccount mlDsaAccount = new ReferenceFrameAccount(address(frameEnv), false, address(0));
        mlDsaAccount.initialize(address(validator), abi.encode(_mixed4337OnlySlotInitConfig()));

        _setupStandardFrameTx(
            address(mlDsaAccount), FrameConstants.APPROVE_EXECUTION_AND_PAYMENT, address(mlDsaAccount)
        );
        frameEnv.clearClaims();
        frameEnv.addClaim(FrameConstants.SECP256K1_VERIFIER, secpFrameKey, sigHash);

        // validateFrame MUST return 0 cleanly without reverting (S9)
        vm.prank(address(mlDsaAccount));
        assertEq(validator.validateFrame(""), FrameConstants.APPROVE_NONE);

        // verify() MUST revert without calling APPROVE
        vm.prank(FrameConstants.ENTRY_POINT);
        vm.expectRevert(abi.encodeWithSelector(ReferenceFrameAccount.VerificationFailed.selector, uint8(0)));
        mlDsaAccount.verify(abi.encodePacked(address(validator)));
        assertFalse(frameEnv.senderApproved());
        assertEq(frameEnv.payer(), address(0));
        assertEq(frameEnv.lastApprovedScope(), 0);
    }

    // -------------------------------------------------------------------------
    // 5. S7: DEFAULT Frame Spoofing with 0xaa Caller Reverts on verify & execute
    // -------------------------------------------------------------------------

    function test_S7_defaultFrameSpoofing0xaaCallerRevertsOnVerifyAndExecute() public {
        MockFrameEnv.FrameDesc[] memory frames = new MockFrameEnv.FrameDesc[](2);
        frames[0] = MockFrameEnv.FrameDesc({
            mode: FrameConstants.FRAME_MODE_DEFAULT,
            flags: FrameConstants.APPROVE_EXECUTION_AND_PAYMENT,
            target: address(account),
            value: 0,
            dataLength: 20,
            status: 0
        });
        frames[1] = MockFrameEnv.FrameDesc({
            mode: FrameConstants.FRAME_MODE_SENDER,
            flags: 0,
            target: address(account),
            value: 0,
            dataLength: 64,
            status: 0
        });

        frameEnv.setTxContext(address(account), sigHash, 0);
        frameEnv.setFrames(frames);
        _addBothClaims();

        // Direct validateFrame in DEFAULT frame returns 0 (never reverts)
        vm.prank(address(account));
        assertEq(validator.validateFrame(""), FrameConstants.APPROVE_NONE);

        // Spoofed 0xaa caller in DEFAULT frame calling account.verify(...) MUST revert
        vm.prank(FrameConstants.ENTRY_POINT);
        vm.expectRevert(
            abi.encodeWithSelector(
                ReferenceFrameAccount.NotVerifyFrame.selector, uint256(FrameConstants.FRAME_MODE_DEFAULT)
            )
        );
        account.verify(abi.encodePacked(address(validator)));
        assertFalse(frameEnv.senderApproved());
        assertEq(frameEnv.lastApprovedScope(), 0);

        // Spoofed 0xaa caller calling account.execute(...) MUST revert (0xaa is NOT EntryPoint!)
        bytes memory execCalldata =
            abi.encodePacked(address(mockTarget), uint256(0), abi.encodeCall(MockTarget.setValue, (999)));
        vm.prank(FrameConstants.ENTRY_POINT);
        vm.expectRevert(abi.encodeWithSelector(OZAccount.AccountUnauthorized.selector, FrameConstants.ENTRY_POINT));
        account.execute(_singleExecMode(), execCalldata);
        assertEq(mockTarget.value(), 0);

        // Constructor guards: reject zero or codeless frameEnv and reject 0xaa as ERC-4337 entryPoint
        vm.expectRevert(ReferenceFrameAccount.InvalidFrameEnv.selector);
        new ReferenceFrameAccount(address(0), false, address(0));

        vm.expectRevert(ReferenceFrameAccount.InvalidFrameEnv.selector);
        new ReferenceFrameAccount(makeAddr("codelessFrameEnv"), false, address(0));

        vm.expectRevert(
            abi.encodeWithSelector(ReferenceFrameAccount.InvalidEntryPoint.selector, FrameConstants.ENTRY_POINT)
        );
        new ReferenceFrameAccount(address(frameEnv), false, FrameConstants.ENTRY_POINT);
    }

    // -------------------------------------------------------------------------
    // 6. S7: Non-Self SENDER Frame Clears Execution Bit (Bit 1)
    // -------------------------------------------------------------------------

    function test_S7_nonSelfSenderFrameClearsExecutionBit() public {
        MockFrameEnv.FrameDesc[] memory frames = new MockFrameEnv.FrameDesc[](5);
        frames[0] = MockFrameEnv.FrameDesc({
            mode: FrameConstants.FRAME_MODE_PROOF,
            flags: 0,
            target: FrameConstants.SECP256K1_VERIFIER,
            value: 0,
            dataLength: 129,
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
        // SENDER frame 3 targets account itself
        frames[3] = MockFrameEnv.FrameDesc({
            mode: FrameConstants.FRAME_MODE_SENDER,
            flags: 0,
            target: address(account),
            value: 0,
            dataLength: 64,
            status: 0
        });
        // SENDER frame 4 targets mockTarget (non-self!)
        frames[4] = MockFrameEnv.FrameDesc({
            mode: FrameConstants.FRAME_MODE_SENDER,
            flags: 0,
            target: address(mockTarget),
            value: 0,
            dataLength: 36,
            status: 0
        });

        _addBothClaims();

        // 6a. allowedScope == 0x3 with senderApproved == true (prior approval): bit 1 cleared -> approves 0x1 (PAYMENT only)
        frameEnv.setTxContext(address(account), sigHash, 2);
        frameEnv.setFrames(frames);
        frameEnv.setSenderApproved(true);

        vm.prank(FrameConstants.ENTRY_POINT);
        uint8 mode = account.verify(abi.encodePacked(address(validator)));
        assertEq(mode, FrameConstants.APPROVE_PAYMENT);
        assertEq(frameEnv.payer(), address(account));
        assertEq(frameEnv.lastApprovedScope(), FrameConstants.APPROVE_PAYMENT);

        // 6b. allowedScope == 0x3 with senderApproved == false: bit 1 cleared to 0x1 -> EIP-8141 APPROVE rejects SenderNotApproved
        frameEnv.setTxContext(address(account), sigHash, 2);
        frameEnv.setFrames(frames);

        vm.prank(FrameConstants.ENTRY_POINT);
        vm.expectRevert(MockFrameEnv.SenderNotApproved.selector);
        account.verify(abi.encodePacked(address(validator)));
        assertFalse(frameEnv.senderApproved());
        assertEq(frameEnv.payer(), address(0));
        assertEq(frameEnv.lastApprovedScope(), 0);

        // 6c. allowedScope == 0x2: bit 1 cleared -> 0x0 -> reverts WITHOUT calling APPROVE
        frames[2].flags = FrameConstants.APPROVE_EXECUTION;
        frameEnv.setTxContext(address(account), sigHash, 2);
        frameEnv.setFrames(frames);

        vm.prank(FrameConstants.ENTRY_POINT);
        vm.expectRevert(abi.encodeWithSelector(ReferenceFrameAccount.VerificationFailed.selector, uint8(0)));
        account.verify(abi.encodePacked(address(validator)));
        assertFalse(frameEnv.senderApproved());
        assertEq(frameEnv.payer(), address(0));
        assertEq(frameEnv.lastApprovedScope(), 0);
    }

    // -------------------------------------------------------------------------
    // 7. S7 (Review Focus #4): Unsupported SENDER Frame Execution Mode Clears Bit 1
    // -------------------------------------------------------------------------

    function test_S7_unsupportedSenderFrameExecutionModeClearsExecutionBit() public {
        NoBatchAtomicFrameAccount subAccount = new NoBatchAtomicFrameAccount(address(frameEnv), false, address(0));
        subAccount.initialize(address(validator), abi.encode(_frameInitConfig()));

        assertTrue(subAccount.supportsExecutionMode(FrameConstants.FRAME_MODE_SINGLE));
        assertTrue(subAccount.supportsExecutionMode(FrameConstants.FRAME_MODE_SINGLE_ATOMIC));
        assertTrue(subAccount.supportsExecutionMode(FrameConstants.FRAME_MODE_BATCH));
        assertFalse(subAccount.supportsExecutionMode(FrameConstants.FRAME_MODE_BATCH_ATOMIC));

        // 2-SENDER-frame atomic batch: frame 3 has ATOMIC_BATCH_FLAG = 1, frame 4 has flags = 0 (still atomic via predecessor!)
        MockFrameEnv.FrameDesc[] memory frames = new MockFrameEnv.FrameDesc[](5);
        frames[0] = MockFrameEnv.FrameDesc({
            mode: FrameConstants.FRAME_MODE_PROOF,
            flags: 0,
            target: FrameConstants.SECP256K1_VERIFIER,
            value: 0,
            dataLength: 129,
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
            mode: FrameConstants.FRAME_MODE_SENDER,
            flags: FrameConstants.ATOMIC_BATCH_FLAG,
            target: address(subAccount),
            value: 0,
            dataLength: 64,
            status: 0
        });
        frames[4] = MockFrameEnv.FrameDesc({
            mode: FrameConstants.FRAME_MODE_SENDER,
            flags: 0,
            target: address(subAccount),
            value: 0,
            dataLength: 64,
            status: 0
        });

        _addBothClaims();

        // 7a. allowedScope == 0x3 with senderApproved == true: clears bit 1 -> approves 0x1 (PAYMENT only)
        frameEnv.setTxContext(address(subAccount), sigHash, 2);
        frameEnv.setFrames(frames);
        frameEnv.setSenderApproved(true);

        vm.prank(FrameConstants.ENTRY_POINT);
        uint8 mode = subAccount.verify(abi.encodePacked(address(validator)));
        assertEq(mode, FrameConstants.APPROVE_PAYMENT);
        assertEq(frameEnv.payer(), address(subAccount));
        assertEq(frameEnv.lastApprovedScope(), FrameConstants.APPROVE_PAYMENT);

        // 7b. allowedScope == 0x2: clears bit 1 -> 0x0 -> reverts without calling APPROVE
        frames[2].flags = FrameConstants.APPROVE_EXECUTION;
        frameEnv.setTxContext(address(subAccount), sigHash, 2);
        frameEnv.setFrames(frames);

        vm.prank(FrameConstants.ENTRY_POINT);
        vm.expectRevert(abi.encodeWithSelector(ReferenceFrameAccount.VerificationFailed.selector, uint8(0)));
        subAccount.verify(abi.encodePacked(address(validator)));
        assertFalse(frameEnv.senderApproved());
        assertEq(frameEnv.payer(), address(0));
        assertEq(frameEnv.lastApprovedScope(), 0);

        // 7c. Positive control: non-atomic 2-SENDER-frame batch (FRAME_MODE_BATCH 0x0301) IS supported -> approves 0x3
        frames[2].flags = FrameConstants.APPROVE_EXECUTION_AND_PAYMENT;
        frames[3].flags = 0;
        frames[4].flags = 0;
        frameEnv.setTxContext(address(subAccount), sigHash, 2);
        frameEnv.setFrames(frames);

        vm.prank(FrameConstants.ENTRY_POINT);
        uint8 batchMode = subAccount.verify(abi.encodePacked(address(validator)));
        assertEq(batchMode, FrameConstants.APPROVE_EXECUTION_AND_PAYMENT);
        assertTrue(frameEnv.senderApproved());
        assertEq(frameEnv.payer(), address(subAccount));

        // 7d. Predecessor-flag isolation: single SENDER frame (index 4) has flags = 0, but preceding DEFAULT frame
        //     (index 3) has ATOMIC_BATCH_FLAG = 1 -> frame 4 is FRAME_MODE_SINGLE_ATOMIC (0x0200)!
        NoSingleAtomicFrameAccount noSingleAtomic = new NoSingleAtomicFrameAccount(address(frameEnv), false, address(0));
        noSingleAtomic.initialize(address(validator), abi.encode(_frameInitConfig()));

        frames[2].flags = FrameConstants.APPROVE_EXECUTION;
        frames[3] = MockFrameEnv.FrameDesc({
            mode: FrameConstants.FRAME_MODE_DEFAULT,
            flags: FrameConstants.ATOMIC_BATCH_FLAG,
            target: address(mockTarget),
            value: 0,
            dataLength: 0,
            status: 0
        });
        frames[4] = MockFrameEnv.FrameDesc({
            mode: FrameConstants.FRAME_MODE_SENDER,
            flags: 0,
            target: address(noSingleAtomic),
            value: 0,
            dataLength: 64,
            status: 0
        });

        frameEnv.setTxContext(address(noSingleAtomic), sigHash, 2);
        frameEnv.setFrames(frames);

        vm.prank(FrameConstants.ENTRY_POINT);
        vm.expectRevert(abi.encodeWithSelector(ReferenceFrameAccount.VerificationFailed.selector, uint8(0)));
        noSingleAtomic.verify(abi.encodePacked(address(validator)));
        assertFalse(frameEnv.senderApproved());
        assertEq(frameEnv.lastApprovedScope(), 0);
    }

    // -------------------------------------------------------------------------
    // 8. S7 (Review Focus #4): Third-Party STATICCALL to validateFrame Returns 0
    // -------------------------------------------------------------------------

    function test_S7_thirdPartyStaticcallToValidateFrameReturnsZero() public {
        _setupStandardFrameTx(address(account), FrameConstants.APPROVE_EXECUTION_AND_PAYMENT, address(account));
        _addBothClaims();

        // 8a. Uninitialized attacker contract calling validateFrame during account's VERIFY frame -> 0
        address uninitializedAttacker = makeAddr("uninitializedAttacker");
        vm.prank(uninitializedAttacker);
        assertEq(validator.validateFrame(""), FrameConstants.APPROVE_NONE);

        // 8b. Initialized attacker account sharing identical frameVerifier/frameKey slots -> STILL returns 0
        ReferenceFrameAccount clonedAttacker = new ReferenceFrameAccount(address(frameEnv), false, address(0));
        clonedAttacker.initialize(address(validator), abi.encode(_frameInitConfig()));
        vm.prank(address(clonedAttacker));
        assertEq(validator.validateFrame(""), FrameConstants.APPROVE_NONE);

        // 8c. msg.sender == txSender, but VERIFY frame's resolvedTarget is a different contract (e.g. paymaster) -> 0
        address paymaster = makeAddr("paymaster");
        MockFrameEnv.FrameDesc[] memory paymasterFrames = new MockFrameEnv.FrameDesc[](3);
        paymasterFrames[0] = MockFrameEnv.FrameDesc({
            mode: FrameConstants.FRAME_MODE_PROOF,
            flags: 0,
            target: FrameConstants.SECP256K1_VERIFIER,
            value: 0,
            dataLength: 129,
            status: 1
        });
        paymasterFrames[1] = MockFrameEnv.FrameDesc({
            mode: FrameConstants.FRAME_MODE_PROOF,
            flags: 0,
            target: FrameConstants.LEANSPHINCS_VERIFIER,
            value: 0,
            dataLength: 1024,
            status: 1
        });
        paymasterFrames[2] = MockFrameEnv.FrameDesc({
            mode: FrameConstants.FRAME_MODE_VERIFY,
            flags: FrameConstants.APPROVE_PAYMENT,
            target: paymaster,
            value: 0,
            dataLength: 20,
            status: 0
        });
        frameEnv.setTxContext(address(account), sigHash, 2);
        frameEnv.setFrames(paymasterFrames);

        vm.prank(address(account));
        assertEq(validator.validateFrame(""), FrameConstants.APPROVE_NONE);

        // Calling account.verify() during paymaster's VERIFY frame also reverts
        vm.prank(FrameConstants.ENTRY_POINT);
        vm.expectRevert(
            abi.encodeWithSelector(ReferenceFrameAccount.InvalidVerifyTarget.selector, paymaster, address(account))
        );
        account.verify(abi.encodePacked(address(validator)));

        // 8d. msg.sender == resolvedTarget, but txSender is another account -> 0
        paymasterFrames[2].target = address(account);
        paymasterFrames[2].flags = FrameConstants.APPROVE_EXECUTION_AND_PAYMENT;
        frameEnv.setTxContext(address(clonedAttacker), sigHash, 2);
        frameEnv.setFrames(paymasterFrames);

        vm.prank(address(account));
        assertEq(validator.validateFrame(""), FrameConstants.APPROVE_NONE);

        // Positive control: account calling validateFrame in its own VERIFY frame returns 0x3
        _setupStandardFrameTx(address(account), FrameConstants.APPROVE_EXECUTION_AND_PAYMENT, address(account));
        vm.prank(address(account));
        assertEq(validator.validateFrame(""), FrameConstants.APPROVE_EXECUTION_AND_PAYMENT);
    }

    // -------------------------------------------------------------------------
    // 9. Uninstalled Validator & Short Calldata
    // -------------------------------------------------------------------------

    function test_verify_revertsOnUninstalledValidatorOrShortData() public {
        _setupStandardFrameTx(address(account), FrameConstants.APPROVE_EXECUTION_AND_PAYMENT, address(account));
        _addBothClaims();

        // Empty calldata
        vm.prank(FrameConstants.ENTRY_POINT);
        vm.expectRevert(abi.encodeWithSelector(ReferenceFrameAccount.InvalidVerifyDataLength.selector, uint256(0)));
        account.verify("");

        // 19-byte calldata (< 20)
        vm.prank(FrameConstants.ENTRY_POINT);
        vm.expectRevert(abi.encodeWithSelector(ReferenceFrameAccount.InvalidVerifyDataLength.selector, uint256(19)));
        account.verify(new bytes(19));

        // Uninstalled validator
        address fakeValidator = makeAddr("fakeValidator");
        vm.prank(FrameConstants.ENTRY_POINT);
        vm.expectRevert(
            abi.encodeWithSelector(
                ERC7579Utils.ERC7579UninstalledModule.selector,
                FrameConstants.MODULE_TYPE_FRAME_VALIDATOR,
                fakeValidator
            )
        );
        account.verify(abi.encodePacked(fakeValidator));

        assertFalse(frameEnv.senderApproved());
        assertEq(frameEnv.payer(), address(0));
        assertEq(frameEnv.lastApprovedScope(), 0);
    }

    // -------------------------------------------------------------------------
    // 10. Type 11 Module Lifecycle & Dual-Type Independence (Review Focus #3)
    // -------------------------------------------------------------------------

    function test_moduleLifecycle_type11InstallUninstallLeavesType1Intact() public {
        assertTrue(account.supportsModule(MODULE_TYPE_VALIDATOR));
        assertTrue(account.supportsModule(MODULE_TYPE_EXECUTOR));
        assertTrue(account.supportsModule(MODULE_TYPE_FALLBACK));
        assertTrue(account.supportsModule(MODULE_TYPE_HOOK));
        assertTrue(account.supportsModule(FrameConstants.MODULE_TYPE_FRAME_VALIDATOR));
        assertFalse(account.supportsModule(99));

        assertTrue(account.isModuleInstalled(MODULE_TYPE_VALIDATOR, address(validator), ""));
        assertTrue(account.isModuleInstalled(FrameConstants.MODULE_TYPE_FRAME_VALIDATOR, address(validator), ""));
        assertEq(validator.getPolicy(address(account)).installCount, 2);

        // One-time initialize cannot be called twice
        vm.expectRevert(ReferenceFrameAccount.AlreadyInitialized.selector);
        account.initialize(address(validator), abi.encode(_frameInitConfig()));

        // Duplicate Type 11 install reverts
        vm.prank(address(account));
        vm.expectRevert(
            abi.encodeWithSelector(
                ERC7579Utils.ERC7579AlreadyInstalledModule.selector,
                FrameConstants.MODULE_TYPE_FRAME_VALIDATOR,
                address(validator)
            )
        );
        account.installModule(FrameConstants.MODULE_TYPE_FRAME_VALIDATOR, address(validator), "");

        // Mismatched module type (only Type 1, not Type 11) reverts
        MockNonFrameValidator onlyType1 = new MockNonFrameValidator();
        vm.prank(address(account));
        vm.expectRevert(
            abi.encodeWithSelector(
                ERC7579Utils.ERC7579MismatchedModuleTypeId.selector,
                FrameConstants.MODULE_TYPE_FRAME_VALIDATOR,
                address(onlyType1)
            )
        );
        account.installModule(FrameConstants.MODULE_TYPE_FRAME_VALIDATOR, address(onlyType1), "");

        // Uninstall Type 11 -> leaves Type 1 installed and validator slots intact
        vm.prank(address(account));
        account.uninstallModule(FrameConstants.MODULE_TYPE_FRAME_VALIDATOR, address(validator), "");

        assertFalse(account.isModuleInstalled(FrameConstants.MODULE_TYPE_FRAME_VALIDATOR, address(validator), ""));
        assertTrue(account.isModuleInstalled(MODULE_TYPE_VALIDATOR, address(validator), ""));
        assertEq(validator.getPolicy(address(account)).installCount, 1);
        assertTrue(validator.isInitialized(address(account)));

        // Type 1 ERC-1271 validation still works!
        bytes32 hash = keccak256("erc1271-still-works");
        address dapp = makeAddr("dapp");
        bytes32 digest = validator.erc1271Digest(address(account), dapp, hash);
        bytes[] memory sigs = new bytes[](2);
        sigs[0] = _signRaw(eccPk, digest);
        sigs[1] = _signRaw(pqPk, digest);

        vm.prank(dapp);
        assertEq(account.isValidSignature(hash, abi.encodePacked(address(validator), abi.encode(sigs))), ERC1271_MAGIC);

        // Type 11 verify() now rejects validator as uninstalled
        _setupStandardFrameTx(address(account), FrameConstants.APPROVE_EXECUTION_AND_PAYMENT, address(account));
        _addBothClaims();
        vm.prank(FrameConstants.ENTRY_POINT);
        vm.expectRevert(
            abi.encodeWithSelector(
                ERC7579Utils.ERC7579UninstalledModule.selector,
                FrameConstants.MODULE_TYPE_FRAME_VALIDATOR,
                address(validator)
            )
        );
        account.verify(abi.encodePacked(address(validator)));

        // Re-installing Type 11 with empty initData restores installCount == 2 and verify() works again
        vm.prank(address(account));
        account.installModule(FrameConstants.MODULE_TYPE_FRAME_VALIDATOR, address(validator), "");
        assertTrue(account.isModuleInstalled(FrameConstants.MODULE_TYPE_FRAME_VALIDATOR, address(validator), ""));
        assertEq(validator.getPolicy(address(account)).installCount, 2);

        vm.prank(FrameConstants.ENTRY_POINT);
        assertEq(account.verify(abi.encodePacked(address(validator))), FrameConstants.APPROVE_EXECUTION_AND_PAYMENT);
    }

    // -------------------------------------------------------------------------
    // 11. S10: verify() Enforces STATICCALL on validateFrame
    // -------------------------------------------------------------------------

    function test_S10_verifyCallsValidateFrameViaStaticcall() public {
        MockStatefulFrameValidator statefulValidator = new MockStatefulFrameValidator();

        vm.prank(address(account));
        account.installModule(FrameConstants.MODULE_TYPE_FRAME_VALIDATOR, address(statefulValidator), "");

        _setupStandardFrameTx(address(account), FrameConstants.APPROVE_EXECUTION_AND_PAYMENT, address(account));

        // EVM reverts the SSTORE inside STATICCALL; verify() reverts and sstoreProbe remains 0
        vm.prank(FrameConstants.ENTRY_POINT);
        vm.expectRevert();
        account.verify(abi.encodePacked(address(statefulValidator)));

        assertEq(statefulValidator.sstoreProbe(), 0);
        assertFalse(frameEnv.senderApproved());
        assertEq(frameEnv.lastApprovedScope(), 0);
    }

    // -------------------------------------------------------------------------
    // 12. Delegate Approve Dispatch (Hegota FrameEnvReal.yul Path)
    // -------------------------------------------------------------------------

    function test_verify_useDelegateApproveDispatchesViaDelegatecall() public {
        MockDelegateFrameEnv delegateEnv = new MockDelegateFrameEnv(address(frameEnv));
        HybridAgileValidator delegateValidator = new HybridAgileValidator(address(delegateEnv));
        ReferenceFrameAccount delegateAccount = new ReferenceFrameAccount(address(delegateEnv), true, address(0));
        delegateAccount.initialize(address(delegateValidator), abi.encode(_frameInitConfig()));

        _setupStandardFrameTx(
            address(delegateAccount), FrameConstants.APPROVE_EXECUTION_AND_PAYMENT, address(delegateAccount)
        );
        _addBothClaims();

        vm.expectEmit(true, false, false, true, address(delegateAccount));
        emit MockDelegateFrameEnv.DelegateApproveExecuted(
            address(delegateAccount), FrameConstants.APPROVE_EXECUTION_AND_PAYMENT
        );

        vm.prank(FrameConstants.ENTRY_POINT);
        uint8 mode = delegateAccount.verify(abi.encodePacked(address(delegateValidator)));
        assertEq(mode, FrameConstants.APPROVE_EXECUTION_AND_PAYMENT);
    }

    // -------------------------------------------------------------------------
    // 13. Initialization Sealing & Caller Restriction
    // -------------------------------------------------------------------------

    function test_initialize_revertsAfterInstallModuleBootstrap() public {
        address attacker = makeAddr("attacker");
        HybridAgileValidator attackerValidator = new HybridAgileValidator(address(frameEnv));
        bytes memory initData = abi.encode(_frameInitConfig());

        // Case 1: Account bootstrapped via self-call `installModule` (Type 1, e.g. EIP-7702)
        ReferenceFrameAccount selfBootstrapped = new ReferenceFrameAccount(address(frameEnv), false, address(0));
        vm.prank(address(selfBootstrapped));
        selfBootstrapped.installModule(MODULE_TYPE_VALIDATOR, address(validator), initData);
        assertTrue(selfBootstrapped.isModuleInstalled(MODULE_TYPE_VALIDATOR, address(validator), ""));

        // Deployer cannot subsequently call `initialize`
        vm.expectRevert(ReferenceFrameAccount.AlreadyInitialized.selector);
        selfBootstrapped.initialize(address(attackerValidator), initData);

        // Self cannot subsequently call `initialize`
        vm.prank(address(selfBootstrapped));
        vm.expectRevert(ReferenceFrameAccount.AlreadyInitialized.selector);
        selfBootstrapped.initialize(address(attackerValidator), initData);

        // Unauthenticated attacker cannot hijack via `initialize`
        vm.prank(attacker);
        vm.expectRevert(ReferenceFrameAccount.AlreadyInitialized.selector);
        selfBootstrapped.initialize(address(attackerValidator), initData);

        assertFalse(selfBootstrapped.isModuleInstalled(MODULE_TYPE_VALIDATOR, address(attackerValidator), ""));
        assertFalse(
            selfBootstrapped.isModuleInstalled(
                FrameConstants.MODULE_TYPE_FRAME_VALIDATOR, address(attackerValidator), ""
            )
        );

        // Case 2: Account bootstrapped via EntryPoint `installModule` (Type 11)
        address customEntryPoint = makeAddr("customEntryPoint");
        ReferenceFrameAccount epBootstrapped = new ReferenceFrameAccount(address(frameEnv), false, customEntryPoint);
        assertEq(address(epBootstrapped.entryPoint()), customEntryPoint);

        vm.prank(customEntryPoint);
        epBootstrapped.installModule(FrameConstants.MODULE_TYPE_FRAME_VALIDATOR, address(validator), initData);
        assertTrue(epBootstrapped.isModuleInstalled(FrameConstants.MODULE_TYPE_FRAME_VALIDATOR, address(validator), ""));

        vm.expectRevert(ReferenceFrameAccount.AlreadyInitialized.selector);
        epBootstrapped.initialize(address(attackerValidator), initData);

        vm.prank(attacker);
        vm.expectRevert(ReferenceFrameAccount.AlreadyInitialized.selector);
        epBootstrapped.initialize(address(attackerValidator), initData);
    }

    function test_initialize_restrictsCallerToDeployerOrSelf() public {
        address deployer = makeAddr("deployer");
        address attacker = makeAddr("attacker");
        bytes memory initData = abi.encode(_frameInitConfig());

        // Deploy fresh account from `deployer`
        vm.prank(deployer);
        ReferenceFrameAccount freshAccount = new ReferenceFrameAccount(address(frameEnv), false, address(0));

        // Third-party attacker (`attacker != deployer && attacker != address(freshAccount)`) MUST revert
        vm.prank(attacker);
        vm.expectRevert(abi.encodeWithSelector(OZAccount.AccountUnauthorized.selector, attacker));
        freshAccount.initialize(address(validator), initData);
        assertFalse(freshAccount.isModuleInstalled(MODULE_TYPE_VALIDATOR, address(validator), ""));
        assertFalse(freshAccount.isModuleInstalled(FrameConstants.MODULE_TYPE_FRAME_VALIDATOR, address(validator), ""));

        // Deployer succeeds
        vm.prank(deployer);
        freshAccount.initialize(address(validator), initData);
        assertTrue(freshAccount.isModuleInstalled(MODULE_TYPE_VALIDATOR, address(validator), ""));
        assertTrue(freshAccount.isModuleInstalled(FrameConstants.MODULE_TYPE_FRAME_VALIDATOR, address(validator), ""));

        // Deploy another fresh account from `deployer`; self-call (`address(selfInitAccount)`) succeeds
        vm.prank(deployer);
        ReferenceFrameAccount selfInitAccount = new ReferenceFrameAccount(address(frameEnv), false, address(0));

        vm.prank(address(selfInitAccount));
        selfInitAccount.initialize(address(validator), initData);
        assertTrue(selfInitAccount.isModuleInstalled(MODULE_TYPE_VALIDATOR, address(validator), ""));
        assertTrue(
            selfInitAccount.isModuleInstalled(FrameConstants.MODULE_TYPE_FRAME_VALIDATOR, address(validator), "")
        );

        // Once initialized, neither deployer nor self can re-initialize
        vm.prank(deployer);
        vm.expectRevert(ReferenceFrameAccount.AlreadyInitialized.selector);
        selfInitAccount.initialize(address(validator), initData);
    }

    // -------------------------------------------------------------------------
    // 14. Type-4 ERC-7579 Hook Integration Across Type-11 Lifecycle, Execute & Verify
    // -------------------------------------------------------------------------

    function test_type4Hook_firesOnType11LifecycleAndExecute_skipsVerify_andBlocksWhenReverting() public {
        MockTrackingHook hook = new MockTrackingHook();

        // Install Type-4 hook on account.
        vm.prank(address(account));
        account.installModule(MODULE_TYPE_HOOK, address(hook), "");
        assertTrue(account.isModuleInstalled(MODULE_TYPE_HOOK, address(hook), ""));
        uint256 preAfterHookInstall = hook.preCheckCount();
        uint256 postAfterHookInstall = hook.postCheckCount();

        // 1. Type-11 uninstallModule fires preCheck/postCheck exactly once.
        vm.prank(address(account));
        account.uninstallModule(FrameConstants.MODULE_TYPE_FRAME_VALIDATOR, address(validator), "");
        assertEq(hook.preCheckCount(), preAfterHookInstall + 1);
        assertEq(hook.postCheckCount(), postAfterHookInstall + 1);

        // 2. Type-11 installModule fires preCheck/postCheck exactly once.
        vm.prank(address(account));
        account.installModule(FrameConstants.MODULE_TYPE_FRAME_VALIDATOR, address(validator), "");
        assertEq(hook.preCheckCount(), preAfterHookInstall + 2);
        assertEq(hook.postCheckCount(), postAfterHookInstall + 2);

        // 3. VERIFY frame (`account.verify`) fires hook ZERO times.
        _setupStandardFrameTx(address(account), FrameConstants.APPROVE_EXECUTION_AND_PAYMENT, address(account));
        _addBothClaims();
        vm.prank(FrameConstants.ENTRY_POINT);
        assertEq(account.verify(abi.encodePacked(address(validator))), FrameConstants.APPROVE_EXECUTION_AND_PAYMENT);
        assertEq(hook.preCheckCount(), preAfterHookInstall + 2);
        assertEq(hook.postCheckCount(), postAfterHookInstall + 2);

        // 4. SENDER frame (`account.execute`) fires preCheck/postCheck exactly once.
        bytes memory execCalldata =
            abi.encodePacked(address(mockTarget), uint256(0), abi.encodeCall(MockTarget.setValue, (777)));
        vm.prank(address(account));
        account.execute(_singleExecMode(), execCalldata);
        assertEq(mockTarget.value(), 777);
        assertEq(hook.preCheckCount(), preAfterHookInstall + 3);
        assertEq(hook.postCheckCount(), postAfterHookInstall + 3);

        // 5. Reverting hook blocks Type-11 uninstallModule and installModule (and leaves Type-11 state unchanged).
        hook.setShouldRevert(true);
        vm.prank(address(account));
        vm.expectRevert(MockTrackingHook.HookBlocked.selector);
        account.uninstallModule(FrameConstants.MODULE_TYPE_FRAME_VALIDATOR, address(validator), "");
        assertTrue(account.isModuleInstalled(FrameConstants.MODULE_TYPE_FRAME_VALIDATOR, address(validator), ""));

        // Uninstall cleanly with hook unblocked, then prove reverting hook also blocks Type-11 installModule.
        hook.setShouldRevert(false);
        vm.prank(address(account));
        account.uninstallModule(FrameConstants.MODULE_TYPE_FRAME_VALIDATOR, address(validator), "");
        assertFalse(account.isModuleInstalled(FrameConstants.MODULE_TYPE_FRAME_VALIDATOR, address(validator), ""));

        hook.setShouldRevert(true);
        vm.prank(address(account));
        vm.expectRevert(MockTrackingHook.HookBlocked.selector);
        account.installModule(FrameConstants.MODULE_TYPE_FRAME_VALIDATOR, address(validator), "");
        assertFalse(account.isModuleInstalled(FrameConstants.MODULE_TYPE_FRAME_VALIDATOR, address(validator), ""));
    }
}
