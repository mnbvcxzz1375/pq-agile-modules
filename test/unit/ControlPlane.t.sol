// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Test} from "forge-std/Test.sol";
import {PackedUserOperation} from "@openzeppelin/contracts/interfaces/IERC4337.sol";
import {IERC1271} from "@openzeppelin/contracts/interfaces/IERC1271.sol";
import {ERC4337Utils} from "@openzeppelin/contracts/account/utils/ERC4337Utils.sol";
import {MessageHashUtils} from "@openzeppelin/contracts/utils/cryptography/MessageHashUtils.sol";

import {IHybridAgileValidator} from "../../src/interfaces/IHybridAgileValidator.sol";
import {HybridAgileValidator} from "../../src/modules/HybridAgileValidator.sol";
import {MockFrameEnv} from "../mocks/MockFrameEnv.sol";
import {MockERC7913Verifier} from "../mocks/MockERC7913Verifier.sol";

/// @dev Minimal test-only subclass allowing direct tombstone injection to verify `executeSwap` re-validation.
contract ControlPlaneValidatorHarness is HybridAgileValidator {
    constructor(address frameEnv_) HybridAgileValidator(frameEnv_) {}

    function setClassicalRetiredForTest(address account, bool retired) external {
        _getStorage().accounts[account].classicalRetired = retired;
    }
}

contract ControlPlaneTest is Test {
    bytes4 internal constant ERC1271_MAGIC = IERC1271.isValidSignature.selector;
    bytes4 internal constant ERC1271_INVALID = 0xffffffff;

    MockFrameEnv internal frameEnv;
    MockERC7913Verifier internal mockVerifier;
    ControlPlaneValidatorHarness internal validator;

    address internal accountA = makeAddr("accountA");
    address internal accountB = makeAddr("accountB");
    address internal relayer = makeAddr("relayer");
    address internal dappSender = makeAddr("dappSender");

    uint256 internal eccPk = 0xA11CE;
    address internal eccSigner;

    uint256 internal ecc2Pk = 0xA22CE;
    address internal ecc2Signer;

    uint256 internal mldsaPk = 0xB0B;
    address internal mldsaSigner;

    uint256 internal slhPk = 0xC0C;
    address internal slhSigner;

    uint256 internal attackerSlhPk = 0xBAD1;
    address internal attackerSlhSigner;

    uint256 internal falconPk = 0xD0D;
    address internal falconSigner;

    uint256 internal emergencyPk = 0xE0E;
    address internal emergencySignerAddr;

    uint256 internal emergency2Pk = 0xE2E;
    address internal emergency2SignerAddr;

    function setUp() public {
        vm.warp(1_700_000_000);

        frameEnv = new MockFrameEnv();
        mockVerifier = new MockERC7913Verifier();
        validator = new ControlPlaneValidatorHarness(address(frameEnv));

        eccSigner = vm.addr(eccPk);
        ecc2Signer = vm.addr(ecc2Pk);
        mldsaSigner = vm.addr(mldsaPk);
        slhSigner = vm.addr(slhPk);
        attackerSlhSigner = vm.addr(attackerSlhPk);
        falconSigner = vm.addr(falconPk);
        emergencySignerAddr = vm.addr(emergencyPk);
        emergency2SignerAddr = vm.addr(emergency2Pk);
    }

    // -------------------------------------------------------------------------
    // Helpers
    // -------------------------------------------------------------------------

    function _erc7913Signer(address verifier, address keySigner, bytes12 tag) internal pure returns (bytes memory) {
        return abi.encodePacked(verifier, keySigner, tag);
    }

    function _eccSlot(address signer) internal pure returns (IHybridAgileValidator.SlotConfig memory) {
        return IHybridAgileValidator.SlotConfig({
            signer: abi.encodePacked(signer),
            frameVerifier: address(0),
            frameKey: bytes32(0),
            family: IHybridAgileValidator.AlgoFamily.CLASSICAL_ECC
        });
    }

    function _pqSlot(address keySigner, bytes12 tag, IHybridAgileValidator.AlgoFamily family)
        internal
        view
        returns (IHybridAgileValidator.SlotConfig memory)
    {
        return IHybridAgileValidator.SlotConfig({
            signer: _erc7913Signer(address(mockVerifier), keySigner, tag),
            frameVerifier: address(0),
            frameKey: bytes32(0),
            family: family
        });
    }

    function _defaultInitConfig(uint64 timelockDelay) internal view returns (IHybridAgileValidator.InitConfig memory) {
        IHybridAgileValidator.SlotConfig[] memory slots = new IHybridAgileValidator.SlotConfig[](2);
        slots[0] = _eccSlot(eccSigner);
        slots[1] = _pqSlot(mldsaSigner, bytes12("mldsa-slot-1"), IHybridAgileValidator.AlgoFamily.LATTICE_MLDSA);

        return IHybridAgileValidator.InitConfig({
            slots: slots,
            emergencySigner: _erc7913Signer(address(mockVerifier), emergencySignerAddr, bytes12("slh-emerg-01")),
            emergencyFamily: IHybridAgileValidator.AlgoFamily.HASH_SLHDSA,
            timelockDelay: timelockDelay
        });
    }

    function _installDefault(address account) internal {
        vm.prank(account);
        validator.onInstall(abi.encode(_defaultInitConfig(0)));
    }

    function _signRaw(uint256 privateKey, bytes32 digest) internal pure returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(privateKey, digest);
        return abi.encodePacked(r, s, v);
    }

    function _signPair(bytes32 digest, uint256 pk0, uint256 pk1) internal pure returns (bytes memory) {
        bytes[] memory sigs = new bytes[](2);
        sigs[0] = _signRaw(pk0, digest);
        sigs[1] = _signRaw(pk1, digest);
        return abi.encode(sigs);
    }

    function _makeUserOp(address sender, bytes memory signature) internal pure returns (PackedUserOperation memory) {
        return PackedUserOperation({
            sender: sender,
            nonce: 0,
            initCode: "",
            callData: "",
            accountGasLimits: bytes32(0),
            preVerificationGas: 0,
            gasFees: bytes32(0),
            paymasterAndData: "",
            signature: signature
        });
    }

    function _validateDailyUserOp(address account, bytes32 userOpHash, uint256 pk0, uint256 pk1)
        internal
        returns (uint256)
    {
        bytes32 digest = validator.userOpDigest(account, userOpHash);
        PackedUserOperation memory op = _makeUserOp(account, _signPair(digest, pk0, pk1));
        vm.prank(account);
        return validator.validateUserOp(op, userOpHash);
    }

    function _validateDaily1271(address account, bytes32 msgHash, uint256 pk0, uint256 pk1) internal returns (bytes4) {
        bytes32 digest = validator.erc1271Digest(account, dappSender, msgHash);
        bytes memory sig = _signPair(digest, pk0, pk1);
        vm.prank(account);
        return validator.isValidSignatureWithSender(dappSender, msgHash, sig);
    }

    function _emergDigest(address account, bytes32 actionHash) internal view returns (bytes32) {
        return validator.controlDigest(account, IHybridAgileValidator.AuthKind.EMERGENCY, actionHash);
    }

    function _ownerDigest(address account, bytes32 actionHash) internal view returns (bytes32) {
        return validator.controlDigest(account, IHybridAgileValidator.AuthKind.ALL_ORIGINAL, actionHash);
    }

    // -------------------------------------------------------------------------
    // 1. Freeze & Unfreeze Auth Rules and S1 Daily Tx Blocking
    // -------------------------------------------------------------------------

    function test_freezeAndUnfreeze_authRulesAndBlocksDailyTx() public {
        _installDefault(accountA);

        bytes32 opHash = keccak256("daily-op-1");
        bytes32 msgHash = keccak256("daily-1271-1");
        assertEq(_validateDailyUserOp(accountA, opHash, eccPk, mldsaPk), ERC4337Utils.SIG_VALIDATION_SUCCESS);
        assertEq(_validateDaily1271(accountA, msgHash, eccPk, mldsaPk), ERC1271_MAGIC);

        // Emergency key freezes slot 1 immediately via relayer
        bytes32 freezeDigest =
            _emergDigest(accountA, validator.actionHashFreeze(1, IHybridAgileValidator.AuthKind.EMERGENCY));
        bytes memory emergSig = _signRaw(emergencyPk, freezeDigest);

        vm.expectEmit(true, true, false, true, address(validator));
        emit IHybridAgileValidator.SlotFrozen(accountA, 1, IHybridAgileValidator.AuthKind.EMERGENCY);
        vm.prank(relayer);
        validator.freeze(accountA, 1, IHybridAgileValidator.AuthKind.EMERGENCY, emergSig);

        assertEq(uint8(validator.getSlot(accountA, 1).status), uint8(IHybridAgileValidator.SlotStatus.FROZEN));
        assertEq(validator.getPolicy(accountA).emergencyNonce, 1);
        assertEq(validator.getPolicy(accountA).ownerNonce, 0);

        // Daily validateUserOp and ERC-1271 immediately fail while any slot is FROZEN (S1)
        assertEq(_validateDailyUserOp(accountA, opHash, eccPk, mldsaPk), ERC4337Utils.SIG_VALIDATION_FAILED);
        assertEq(_validateDaily1271(accountA, msgHash, eccPk, mldsaPk), ERC1271_INVALID);

        // Freezing an already frozen slot reverts
        bytes32 freezeAgainDigest =
            _emergDigest(accountA, validator.actionHashFreeze(1, IHybridAgileValidator.AuthKind.EMERGENCY));
        vm.expectRevert(abi.encodeWithSelector(IHybridAgileValidator.SlotAlreadyFrozen.selector, uint8(1)));
        validator.freeze(
            accountA, 1, IHybridAgileValidator.AuthKind.EMERGENCY, _signRaw(emergencyPk, freezeAgainDigest)
        );

        // Freezing/unfreezing out-of-bounds slot index reverts
        vm.expectRevert(abi.encodeWithSelector(IHybridAgileValidator.InvalidSlotIndex.selector, uint8(2), uint8(2)));
        validator.freeze(accountA, 2, IHybridAgileValidator.AuthKind.EMERGENCY, emergSig);
        vm.expectRevert(abi.encodeWithSelector(IHybridAgileValidator.InvalidSlotIndex.selector, uint8(2), uint8(2)));
        validator.unfreeze(accountA, 2, "");

        // Unfreezing an ACTIVE slot reverts
        vm.expectRevert(abi.encodeWithSelector(IHybridAgileValidator.SlotNotFrozen.selector, uint8(0)));
        validator.unfreeze(accountA, 0, "");

        // Emergency key CANNOT unfreeze (S3) - neither raw sig nor wrapped array
        bytes32 unfreezeDigest = _ownerDigest(accountA, validator.actionHashUnfreeze(1));
        vm.expectRevert(IHybridAgileValidator.UnauthorizedControlAction.selector);
        validator.unfreeze(accountA, 1, _signRaw(emergencyPk, unfreezeDigest));

        vm.expectRevert(IHybridAgileValidator.UnauthorizedControlAction.selector);
        validator.unfreeze(accountA, 1, _signPair(unfreezeDigest, emergencyPk, emergencyPk));

        // Single-family signature CANNOT unfreeze (S5)
        bytes[] memory singleSig = new bytes[](1);
        singleSig[0] = _signRaw(eccPk, unfreezeDigest);
        vm.expectRevert(IHybridAgileValidator.UnauthorizedControlAction.selector);
        validator.unfreeze(accountA, 1, abi.encode(singleSig));

        vm.expectRevert(IHybridAgileValidator.UnauthorizedControlAction.selector);
        validator.unfreeze(accountA, 1, _signPair(unfreezeDigest, eccPk, emergencyPk));

        vm.expectRevert(IHybridAgileValidator.UnauthorizedControlAction.selector);
        validator.unfreeze(accountA, 1, _signPair(unfreezeDigest, emergencyPk, mldsaPk));

        // All original slots (including the FROZEN slot 1!) unfreeze cleanly
        vm.expectEmit(true, true, false, true, address(validator));
        emit IHybridAgileValidator.SlotUnfrozen(accountA, 1);
        vm.prank(relayer);
        validator.unfreeze(accountA, 1, _signPair(unfreezeDigest, eccPk, mldsaPk));

        assertEq(uint8(validator.getSlot(accountA, 1).status), uint8(IHybridAgileValidator.SlotStatus.ACTIVE));
        assertEq(validator.getPolicy(accountA).ownerNonce, 1);
        assertEq(validator.getPolicy(accountA).emergencyNonce, 1);

        // Daily tx & ERC-1271 restored
        assertEq(_validateDailyUserOp(accountA, opHash, eccPk, mldsaPk), ERC4337Utils.SIG_VALIDATION_SUCCESS);
        assertEq(_validateDaily1271(accountA, msgHash, eccPk, mldsaPk), ERC1271_MAGIC);

        // ALL_ORIGINAL explicit signature can also freeze a slot
        bytes32 ownerFreezeDigest =
            _ownerDigest(accountA, validator.actionHashFreeze(0, IHybridAgileValidator.AuthKind.ALL_ORIGINAL));
        vm.expectEmit(true, true, false, true, address(validator));
        emit IHybridAgileValidator.SlotFrozen(accountA, 0, IHybridAgileValidator.AuthKind.ALL_ORIGINAL);
        validator.freeze(
            accountA, 0, IHybridAgileValidator.AuthKind.ALL_ORIGINAL, _signPair(ownerFreezeDigest, eccPk, mldsaPk)
        );
        assertEq(uint8(validator.getSlot(accountA, 0).status), uint8(IHybridAgileValidator.SlotStatus.FROZEN));
    }

    // -------------------------------------------------------------------------
    // 2. Owner Swap Flow, Timelock, Epoch Increment, Old 1271 Invalidated (S4, S8)
    // -------------------------------------------------------------------------

    function test_ownerSwapFlow_timelockEpochAndOld1271Invalidated() public {
        _installDefault(accountA);

        // Pre-swap ERC-1271 signature valid at epoch 0
        bytes32 msgHash = keccak256("offchain-order-epoch-0");
        bytes32 old1271Digest = validator.erc1271Digest(accountA, dappSender, msgHash);
        bytes memory old1271Sig = _signPair(old1271Digest, eccPk, mldsaPk);
        vm.prank(accountA);
        assertEq(validator.isValidSignatureWithSender(dappSender, msgHash, old1271Sig), ERC1271_MAGIC);

        // Owner proposes swapping Slot 1 (ML-DSA) -> SLH-DSA
        IHybridAgileValidator.SlotConfig memory newSlhSlot =
            _pqSlot(slhSigner, bytes12("slh-slot-new"), IHybridAgileValidator.AlgoFamily.HASH_SLHDSA);
        bytes32 proposeDigest = _ownerDigest(
            accountA, validator.actionHashProposeSwap(1, newSlhSlot, IHybridAgileValidator.AuthKind.ALL_ORIGINAL)
        );
        // Safe: test timestamp is 1.7e9 + 48h, well within uint64.
        // forge-lint: disable-next-line(unsafe-typecast)
        uint64 expectedExecAfter = uint64(vm.getBlockTimestamp() + 48 hours);

        vm.expectEmit(true, true, false, true, address(validator));
        emit IHybridAgileValidator.SwapProposed(
            accountA, 1, IHybridAgileValidator.AlgoFamily.HASH_SLHDSA, expectedExecAfter, false
        );
        vm.prank(relayer);
        validator.proposeSwap(
            accountA,
            1,
            newSlhSlot,
            IHybridAgileValidator.AuthKind.ALL_ORIGINAL,
            _signPair(proposeDigest, eccPk, mldsaPk)
        );

        IHybridAgileValidator.PolicyView memory pol = validator.getPolicy(accountA);
        assertTrue(pol.pendingSwap.active);
        assertEq(pol.pendingSwap.slotIndex, 1);
        assertEq(pol.pendingSwap.executableAfter, expectedExecAfter);
        assertFalse(pol.pendingSwap.byEmergency);

        // Second proposeSwap while pending reverts
        bytes32 secondPropDigest = _emergDigest(
            accountA, validator.actionHashProposeSwap(1, newSlhSlot, IHybridAgileValidator.AuthKind.EMERGENCY)
        );
        vm.expectRevert(IHybridAgileValidator.SwapAlreadyPending.selector);
        validator.proposeSwap(
            accountA, 1, newSlhSlot, IHybridAgileValidator.AuthKind.EMERGENCY, _signRaw(emergencyPk, secondPropDigest)
        );

        // executeSwap reverts before 48h (including 1 second early)
        vm.warp(expectedExecAfter - 1);
        vm.expectRevert(
            abi.encodeWithSelector(
                IHybridAgileValidator.TimelockNotExpired.selector, expectedExecAfter, expectedExecAfter - 1
            )
        );
        validator.executeSwap(accountA);

        // Warp to exact executableAfter -> permissionless execution succeeds
        vm.warp(expectedExecAfter);
        vm.expectEmit(true, true, false, true, address(validator));
        emit IHybridAgileValidator.SwapExecuted(accountA, 1, IHybridAgileValidator.AlgoFamily.HASH_SLHDSA, 1, false);
        vm.prank(relayer);
        validator.executeSwap(accountA);

        pol = validator.getPolicy(accountA);
        assertFalse(pol.pendingSwap.active);
        assertFalse(pol.unconfirmed.active);
        assertEq(pol.policyEpoch, 1);
        assertFalse(pol.classicalRetired);

        IHybridAgileValidator.SlotState memory slot1 = validator.getSlot(accountA, 1);
        assertEq(uint8(slot1.status), uint8(IHybridAgileValidator.SlotStatus.ACTIVE));
        assertEq(keccak256(slot1.config.signer), keccak256(newSlhSlot.signer));
        assertEq(uint8(slot1.config.family), uint8(IHybridAgileValidator.AlgoFamily.HASH_SLHDSA));

        // Pre-swap ERC-1271 signature at epoch 0 is now invalid (S4, S8)
        vm.prank(accountA);
        assertEq(validator.isValidSignatureWithSender(dappSender, msgHash, old1271Sig), ERC1271_INVALID);

        // Old keys fail even against new digest; new hybrid keys (ECDSA + SLH-DSA) succeed
        assertEq(_validateDaily1271(accountA, msgHash, eccPk, mldsaPk), ERC1271_INVALID);
        assertEq(_validateDaily1271(accountA, msgHash, eccPk, slhPk), ERC1271_MAGIC);
        assertEq(
            _validateDailyUserOp(accountA, keccak256("post-swap-op"), eccPk, slhPk), ERC4337Utils.SIG_VALIDATION_SUCCESS
        );

        // Finding #1 (S1, S5, Review Focus #5): mid-timelock freeze MUST NOT be silently lifted by executeSwap
        IHybridAgileValidator.SlotConfig memory falconSlot =
            _pqSlot(falconSigner, bytes12("fal-owner-fr"), IHybridAgileValidator.AlgoFamily.LATTICE_FALCON);
        vm.prank(accountA);
        validator.proposeSwap(accountA, 1, falconSlot, IHybridAgileValidator.AuthKind.ALL_ORIGINAL, "");

        bytes32 frzDigest =
            _emergDigest(accountA, validator.actionHashFreeze(1, IHybridAgileValidator.AuthKind.EMERGENCY));
        validator.freeze(accountA, 1, IHybridAgileValidator.AuthKind.EMERGENCY, _signRaw(emergencyPk, frzDigest));
        assertEq(uint8(validator.getSlot(accountA, 1).status), uint8(IHybridAgileValidator.SlotStatus.FROZEN));

        vm.warp(vm.getBlockTimestamp() + 48 hours);
        vm.prank(relayer);
        validator.executeSwap(accountA);

        // Slot config and policyEpoch updated, but status MUST remain FROZEN until explicit unfreeze
        assertEq(uint8(validator.getSlot(accountA, 1).status), uint8(IHybridAgileValidator.SlotStatus.FROZEN));
        assertEq(
            uint8(validator.getSlot(accountA, 1).config.family), uint8(IHybridAgileValidator.AlgoFamily.LATTICE_FALCON)
        );
        assertEq(validator.getPolicy(accountA).policyEpoch, 2);
        assertEq(
            _validateDailyUserOp(accountA, keccak256("still-frozen-after-swap"), eccPk, falconPk),
            ERC4337Utils.SIG_VALIDATION_FAILED
        );
        assertEq(_validateDaily1271(accountA, keccak256("still-frozen-1271"), eccPk, falconPk), ERC1271_INVALID);

        // Empty-signature account self-call remains blocked while slot is FROZEN
        vm.expectRevert(IHybridAgileValidator.SelfCallNotAllowed.selector);
        vm.prank(accountA);
        validator.setTimelockDelay(accountA, 72 hours, "");

        // Owner swap proposed while slot is ALREADY FROZEN also preserves FROZEN status on executeSwap
        IHybridAgileValidator.SlotConfig memory mldsaSlot2 =
            _pqSlot(mldsaSigner, bytes12("mldsa-owner2"), IHybridAgileValidator.AlgoFamily.LATTICE_MLDSA);
        bytes32 propFrozenDigest = _ownerDigest(
            accountA, validator.actionHashProposeSwap(1, mldsaSlot2, IHybridAgileValidator.AuthKind.ALL_ORIGINAL)
        );
        validator.proposeSwap(
            accountA,
            1,
            mldsaSlot2,
            IHybridAgileValidator.AuthKind.ALL_ORIGINAL,
            _signPair(propFrozenDigest, eccPk, falconPk)
        );
        vm.warp(vm.getBlockTimestamp() + 48 hours);
        vm.prank(relayer);
        validator.executeSwap(accountA);
        assertEq(uint8(validator.getSlot(accountA, 1).status), uint8(IHybridAgileValidator.SlotStatus.FROZEN));
        assertEq(validator.getPolicy(accountA).policyEpoch, 3);

        // Only explicit unfreeze with all current slots lifts FROZEN and restores daily validation
        bytes32 unfreezeDigest = _ownerDigest(accountA, validator.actionHashUnfreeze(1));
        vm.expectEmit(true, true, false, true, address(validator));
        emit IHybridAgileValidator.SlotUnfrozen(accountA, 1);
        validator.unfreeze(accountA, 1, _signPair(unfreezeDigest, eccPk, mldsaPk));
        assertEq(uint8(validator.getSlot(accountA, 1).status), uint8(IHybridAgileValidator.SlotStatus.ACTIVE));
        assertEq(
            _validateDailyUserOp(accountA, keccak256("post-unfreeze-owner-swap"), eccPk, mldsaPk),
            ERC4337Utils.SIG_VALIDATION_SUCCESS
        );
    }

    // -------------------------------------------------------------------------
    // 3. Emergency Swap Flow Requires Confirm & Blocks Second Emergency Swap (S1, S3)
    // -------------------------------------------------------------------------

    function test_emergencySwapFlow_requiresConfirmAndBlocksSecondEmergencySwap() public {
        _installDefault(accountA);

        IHybridAgileValidator.SlotConfig memory newSlhSlot =
            _pqSlot(slhSigner, bytes12("slh-emerg-sw"), IHybridAgileValidator.AlgoFamily.HASH_SLHDSA);
        bytes32 propDigest = _emergDigest(
            accountA, validator.actionHashProposeSwap(1, newSlhSlot, IHybridAgileValidator.AuthKind.EMERGENCY)
        );

        vm.prank(relayer);
        validator.proposeSwap(
            accountA, 1, newSlhSlot, IHybridAgileValidator.AuthKind.EMERGENCY, _signRaw(emergencyPk, propDigest)
        );

        vm.warp(vm.getBlockTimestamp() + 48 hours);
        vm.expectEmit(true, true, false, true, address(validator));
        emit IHybridAgileValidator.SwapExecuted(accountA, 1, IHybridAgileValidator.AlgoFamily.HASH_SLHDSA, 1, true);
        vm.prank(relayer);
        validator.executeSwap(accountA);

        // Slot 1 is UNCONFIRMED, unconfirmed record is active, policyEpoch incremented
        assertEq(uint8(validator.getSlot(accountA, 1).status), uint8(IHybridAgileValidator.SlotStatus.UNCONFIRMED));
        IHybridAgileValidator.PolicyView memory pol = validator.getPolicy(accountA);
        assertTrue(pol.unconfirmed.active);
        assertEq(pol.unconfirmed.slotIndex, 1);
        assertEq(uint8(pol.unconfirmed.previousSlot.family), uint8(IHybridAgileValidator.AlgoFamily.LATTICE_MLDSA));
        assertEq(pol.policyEpoch, 1);

        // Daily validateUserOp and ERC-1271 fail while UNCONFIRMED (S1)
        assertEq(
            _validateDailyUserOp(accountA, keccak256("unconfirmed-op"), eccPk, slhPk),
            ERC4337Utils.SIG_VALIDATION_FAILED
        );
        assertEq(_validateDaily1271(accountA, keccak256("unconfirmed-1271"), eccPk, slhPk), ERC1271_INVALID);

        // Emergency key attempting a 2nd proposeSwap on EITHER slot reverts (S3)
        IHybridAgileValidator.SlotConfig memory falconSlot =
            _pqSlot(falconSigner, bytes12("falcon-s0"), IHybridAgileValidator.AlgoFamily.LATTICE_FALCON);
        bytes32 secondSwapSlot0 = _emergDigest(
            accountA, validator.actionHashProposeSwap(0, falconSlot, IHybridAgileValidator.AuthKind.EMERGENCY)
        );
        vm.expectRevert(IHybridAgileValidator.UnconfirmedSwapExists.selector);
        validator.proposeSwap(
            accountA, 0, falconSlot, IHybridAgileValidator.AuthKind.EMERGENCY, _signRaw(emergencyPk, secondSwapSlot0)
        );

        bytes32 secondSwapSlot1 = _emergDigest(
            accountA, validator.actionHashProposeSwap(1, falconSlot, IHybridAgileValidator.AuthKind.EMERGENCY)
        );
        vm.expectRevert(IHybridAgileValidator.UnconfirmedSwapExists.selector);
        validator.proposeSwap(
            accountA, 1, falconSlot, IHybridAgileValidator.AuthKind.EMERGENCY, _signRaw(emergencyPk, secondSwapSlot1)
        );

        // Emergency key cannot freeze an UNCONFIRMED slot
        bytes32 freezeUnconf =
            _emergDigest(accountA, validator.actionHashFreeze(1, IHybridAgileValidator.AuthKind.EMERGENCY));
        vm.expectRevert(
            abi.encodeWithSelector(
                IHybridAgileValidator.SlotNotActive.selector, uint8(1), IHybridAgileValidator.SlotStatus.UNCONFIRMED
            )
        );
        validator.freeze(accountA, 1, IHybridAgileValidator.AuthKind.EMERGENCY, _signRaw(emergencyPk, freezeUnconf));

        // ALL_ORIGINAL freeze, rotateEmergencyKey, setTimelockDelay blocked while unconfirmed
        bytes32 freeze0 =
            _ownerDigest(accountA, validator.actionHashFreeze(0, IHybridAgileValidator.AuthKind.ALL_ORIGINAL));
        vm.expectRevert(IHybridAgileValidator.UnconfirmedSwapExists.selector);
        validator.freeze(accountA, 0, IHybridAgileValidator.AuthKind.ALL_ORIGINAL, _signPair(freeze0, eccPk, slhPk));

        bytes memory newEmerg = _erc7913Signer(address(mockVerifier), emergency2SignerAddr, bytes12("slh-emerg-02"));
        bytes32 rotDigest = _ownerDigest(
            accountA, validator.actionHashRotateEmergencyKey(newEmerg, IHybridAgileValidator.AlgoFamily.HASH_SLHDSA)
        );
        vm.expectRevert(IHybridAgileValidator.UnconfirmedSwapExists.selector);
        validator.rotateEmergencyKey(
            accountA, newEmerg, IHybridAgileValidator.AlgoFamily.HASH_SLHDSA, _signPair(rotDigest, eccPk, slhPk)
        );

        bytes32 delayDigest = _ownerDigest(accountA, validator.actionHashSetTimelockDelay(72 hours));
        vm.expectRevert(IHybridAgileValidator.UnconfirmedSwapExists.selector);
        validator.setTimelockDelay(accountA, 72 hours, _signPair(delayDigest, eccPk, slhPk));

        // confirmSwap rejects old ML-DSA key or emergency key
        bytes32 confirmDigest = _ownerDigest(accountA, validator.actionHashConfirmSwap());
        vm.expectRevert(IHybridAgileValidator.UnauthorizedControlAction.selector);
        validator.confirmSwap(accountA, _signPair(confirmDigest, eccPk, mldsaPk));
        vm.expectRevert(IHybridAgileValidator.UnauthorizedControlAction.selector);
        validator.confirmSwap(accountA, _signRaw(emergencyPk, confirmDigest));

        // confirmSwap with current all slots (ECDSA + new UNCONFIRMED SLH-DSA) activates slot 1
        vm.expectEmit(true, true, false, true, address(validator));
        emit IHybridAgileValidator.SwapConfirmed(accountA, 1, false);
        vm.prank(relayer);
        validator.confirmSwap(accountA, _signPair(confirmDigest, eccPk, slhPk));

        assertEq(uint8(validator.getSlot(accountA, 1).status), uint8(IHybridAgileValidator.SlotStatus.ACTIVE));
        assertFalse(validator.getPolicy(accountA).unconfirmed.active);
        assertEq(validator.getPolicy(accountA).policyEpoch, 1);

        // Daily tx & future emergency swaps are re-enabled
        assertEq(
            _validateDailyUserOp(accountA, keccak256("confirmed-op"), eccPk, slhPk), ERC4337Utils.SIG_VALIDATION_SUCCESS
        );

        // Emergency swap followed by freezing the OTHER slot: confirmSwap still succeeds with FROZEN + UNCONFIRMED
        bytes32 nextEmergProp = _emergDigest(
            accountA, validator.actionHashProposeSwap(1, falconSlot, IHybridAgileValidator.AuthKind.EMERGENCY)
        );
        validator.proposeSwap(
            accountA, 1, falconSlot, IHybridAgileValidator.AuthKind.EMERGENCY, _signRaw(emergencyPk, nextEmergProp)
        );
        assertTrue(validator.getPolicy(accountA).pendingSwap.active);

        vm.warp(vm.getBlockTimestamp() + 48 hours);
        validator.executeSwap(accountA);
        assertEq(uint8(validator.getSlot(accountA, 1).status), uint8(IHybridAgileValidator.SlotStatus.UNCONFIRMED));

        bytes32 emergFreeze0 =
            _emergDigest(accountA, validator.actionHashFreeze(0, IHybridAgileValidator.AuthKind.EMERGENCY));
        validator.freeze(accountA, 0, IHybridAgileValidator.AuthKind.EMERGENCY, _signRaw(emergencyPk, emergFreeze0));
        assertEq(uint8(validator.getSlot(accountA, 0).status), uint8(IHybridAgileValidator.SlotStatus.FROZEN));

        bytes32 confirmWithFrozenDigest = _ownerDigest(accountA, validator.actionHashConfirmSwap());
        validator.confirmSwap(accountA, _signPair(confirmWithFrozenDigest, eccPk, falconPk));
        assertEq(uint8(validator.getSlot(accountA, 1).status), uint8(IHybridAgileValidator.SlotStatus.ACTIVE));
        assertEq(uint8(validator.getSlot(accountA, 0).status), uint8(IHybridAgileValidator.SlotStatus.FROZEN));
    }

    // -------------------------------------------------------------------------
    // 4. Stolen Emergency Key + Missed Timelock -> Owner Reverts (Review Focus #2)
    // -------------------------------------------------------------------------

    function test_stolenEmergencyKey_missedTimelock_classicalNotPrematurelyRetired_ownerReverts() public {
        _installDefault(accountA);

        // Attacker with stolen emergency key freezes Slot 1 (ML-DSA)
        bytes32 freeze1Digest =
            _emergDigest(accountA, validator.actionHashFreeze(1, IHybridAgileValidator.AuthKind.EMERGENCY));
        validator.freeze(accountA, 1, IHybridAgileValidator.AuthKind.EMERGENCY, _signRaw(emergencyPk, freeze1Digest));
        assertEq(uint8(validator.getSlot(accountA, 1).status), uint8(IHybridAgileValidator.SlotStatus.FROZEN));

        // Attacker proposes swapping Slot 0 (ECDSA) -> attacker's SLH-DSA
        IHybridAgileValidator.SlotConfig memory attackerSlot =
            _pqSlot(attackerSlhSigner, bytes12("attacker-slh"), IHybridAgileValidator.AlgoFamily.HASH_SLHDSA);
        bytes32 prop0Digest = _emergDigest(
            accountA, validator.actionHashProposeSwap(0, attackerSlot, IHybridAgileValidator.AuthKind.EMERGENCY)
        );
        validator.proposeSwap(
            accountA, 0, attackerSlot, IHybridAgileValidator.AuthKind.EMERGENCY, _signRaw(emergencyPk, prop0Digest)
        );

        // 48h pass; owner misses timelock; attacker executes swap
        vm.warp(vm.getBlockTimestamp() + 48 hours);
        validator.executeSwap(accountA);

        // Review Focus #2: classicalRetired MUST STILL BE FALSE (deferred until confirmSwap!)
        IHybridAgileValidator.PolicyView memory pol = validator.getPolicy(accountA);
        assertFalse(pol.classicalRetired);
        assertTrue(pol.unconfirmed.active);
        assertEq(pol.unconfirmed.slotIndex, 0);
        assertEq(pol.policyEpoch, 1);
        assertEq(uint8(validator.getSlot(accountA, 0).status), uint8(IHybridAgileValidator.SlotStatus.UNCONFIRMED));
        assertEq(uint8(validator.getSlot(accountA, 1).status), uint8(IHybridAgileValidator.SlotStatus.FROZEN));

        // Attacker cannot execute daily tx (slot 0 UNCONFIRMED, slot 1 FROZEN, missing ML-DSA key)
        assertEq(
            _validateDailyUserOp(accountA, keccak256("attacker-theft"), attackerSlhPk, emergencyPk),
            ERC4337Utils.SIG_VALIDATION_FAILED
        );

        // Attacker cannot confirmSwap without owner's ML-DSA key
        bytes32 confDigest = _ownerDigest(accountA, validator.actionHashConfirmSwap());
        vm.expectRevert(IHybridAgileValidator.UnauthorizedControlAction.selector);
        validator.confirmSwap(accountA, _signPair(confDigest, attackerSlhPk, emergencyPk));

        // Attacker cannot propose a 2nd swap on Slot 1 (S3)
        IHybridAgileValidator.SlotConfig memory attackerSlot2 =
            _pqSlot(falconSigner, bytes12("attacker-fal"), IHybridAgileValidator.AlgoFamily.LATTICE_FALCON);
        bytes32 prop1Digest = _emergDigest(
            accountA, validator.actionHashProposeSwap(1, attackerSlot2, IHybridAgileValidator.AuthKind.EMERGENCY)
        );
        vm.expectRevert(IHybridAgileValidator.UnconfirmedSwapExists.selector);
        validator.proposeSwap(
            accountA, 1, attackerSlot2, IHybridAgileValidator.AuthKind.EMERGENCY, _signRaw(emergencyPk, prop1Digest)
        );

        // Attacker's new key + owner's ML-DSA cannot call revertSwap (needs replaced original ECDSA!)
        bytes32 revertDigest = _ownerDigest(accountA, validator.actionHashRevertSwap());
        vm.expectRevert(IHybridAgileValidator.UnauthorizedControlAction.selector);
        validator.revertSwap(accountA, _signPair(revertDigest, attackerSlhPk, mldsaPk));

        // Owner calls revertSwap with (replaced original ECDSA Slot 0 + remaining FROZEN original ML-DSA Slot 1)
        vm.expectEmit(true, true, false, true, address(validator));
        emit IHybridAgileValidator.SwapReverted(accountA, 0, 2);
        vm.prank(relayer);
        validator.revertSwap(accountA, _signPair(revertDigest, eccPk, mldsaPk));

        // Slot 0 restored to original ECDSA and ACTIVE; policyEpoch incremented; unconfirmed cleared; classical not retired
        pol = validator.getPolicy(accountA);
        assertFalse(pol.unconfirmed.active);
        assertFalse(pol.classicalRetired);
        assertEq(pol.policyEpoch, 2);

        IHybridAgileValidator.SlotState memory restored0 = validator.getSlot(accountA, 0);
        assertEq(uint8(restored0.status), uint8(IHybridAgileValidator.SlotStatus.ACTIVE));
        assertEq(keccak256(restored0.config.signer), keccak256(abi.encodePacked(eccSigner)));
        assertEq(uint8(restored0.config.family), uint8(IHybridAgileValidator.AlgoFamily.CLASSICAL_ECC));

        // Slot 1 remains FROZEN until owner explicitly unfreezes it
        assertEq(uint8(validator.getSlot(accountA, 1).status), uint8(IHybridAgileValidator.SlotStatus.FROZEN));
        assertEq(
            _validateDailyUserOp(accountA, keccak256("still-frozen"), eccPk, mldsaPk),
            ERC4337Utils.SIG_VALIDATION_FAILED
        );

        // Owner unfreezes Slot 1 using original (ECDSA + frozen ML-DSA)
        bytes32 unfreeze1Digest = _ownerDigest(accountA, validator.actionHashUnfreeze(1));
        validator.unfreeze(accountA, 1, _signPair(unfreeze1Digest, eccPk, mldsaPk));
        assertEq(uint8(validator.getSlot(accountA, 1).status), uint8(IHybridAgileValidator.SlotStatus.ACTIVE));

        // Owner rotates compromised emergency key to emergency2
        bytes memory newEmergSigner =
            _erc7913Signer(address(mockVerifier), emergency2SignerAddr, bytes12("slh-emerg-02"));
        bytes32 rotDigest = _ownerDigest(
            accountA,
            validator.actionHashRotateEmergencyKey(newEmergSigner, IHybridAgileValidator.AlgoFamily.HASH_SLHDSA)
        );
        vm.expectEmit(true, false, false, true, address(validator));
        emit IHybridAgileValidator.EmergencyKeyRotated(
            accountA, keccak256(newEmergSigner), IHybridAgileValidator.AlgoFamily.HASH_SLHDSA
        );
        validator.rotateEmergencyKey(
            accountA, newEmergSigner, IHybridAgileValidator.AlgoFamily.HASH_SLHDSA, _signPair(rotDigest, eccPk, mldsaPk)
        );

        // Old stolen emergency key is immediately rejected
        bytes32 stolenFreezeDigest =
            _emergDigest(accountA, validator.actionHashFreeze(0, IHybridAgileValidator.AuthKind.EMERGENCY));
        vm.expectRevert(IHybridAgileValidator.UnauthorizedControlAction.selector);
        validator.freeze(
            accountA, 0, IHybridAgileValidator.AuthKind.EMERGENCY, _signRaw(emergencyPk, stolenFreezeDigest)
        );

        // Daily transactions work normally again with original [ECDSA, ML-DSA]
        assertEq(
            _validateDailyUserOp(accountA, keccak256("recovered-op"), eccPk, mldsaPk),
            ERC4337Utils.SIG_VALIDATION_SUCCESS
        );
    }

    // -------------------------------------------------------------------------
    // 5. Cancel Swap Rejects Emergency & Single Family (S3, S5)
    // -------------------------------------------------------------------------

    function test_cancelSwap_rejectsEmergencyAndSingleFamily() public {
        _installDefault(accountA);

        // Calling cancelSwap with no pending swap reverts
        vm.expectRevert(IHybridAgileValidator.NoPendingSwap.selector);
        validator.cancelSwap(accountA, "");

        // Emergency freezes Slot 1 AND proposes swapping Slot 1 -> SLH-DSA
        bytes32 freezeDigest =
            _emergDigest(accountA, validator.actionHashFreeze(1, IHybridAgileValidator.AuthKind.EMERGENCY));
        validator.freeze(accountA, 1, IHybridAgileValidator.AuthKind.EMERGENCY, _signRaw(emergencyPk, freezeDigest));

        IHybridAgileValidator.SlotConfig memory newSlhSlot =
            _pqSlot(slhSigner, bytes12("slh-cancel-t"), IHybridAgileValidator.AlgoFamily.HASH_SLHDSA);
        bytes32 propDigest = _emergDigest(
            accountA, validator.actionHashProposeSwap(1, newSlhSlot, IHybridAgileValidator.AuthKind.EMERGENCY)
        );
        validator.proposeSwap(
            accountA, 1, newSlhSlot, IHybridAgileValidator.AuthKind.EMERGENCY, _signRaw(emergencyPk, propDigest)
        );

        bytes32 cancelDigest = _ownerDigest(accountA, validator.actionHashCancelSwap());

        // Emergency key CANNOT cancel (S3)
        vm.expectRevert(IHybridAgileValidator.UnauthorizedControlAction.selector);
        validator.cancelSwap(accountA, _signRaw(emergencyPk, cancelDigest));
        vm.expectRevert(IHybridAgileValidator.UnauthorizedControlAction.selector);
        validator.cancelSwap(accountA, _signPair(cancelDigest, emergencyPk, emergencyPk));

        // Compromised PQ-only attacker CANNOT cancel (S5)
        vm.expectRevert(IHybridAgileValidator.UnauthorizedControlAction.selector);
        validator.cancelSwap(accountA, _signPair(cancelDigest, attackerSlhPk, mldsaPk));

        bytes[] memory oneSig = new bytes[](1);
        oneSig[0] = _signRaw(mldsaPk, cancelDigest);
        vm.expectRevert(IHybridAgileValidator.UnauthorizedControlAction.selector);
        validator.cancelSwap(accountA, abi.encode(oneSig));

        // All original slots (including frozen Slot 1!) cancel cleanly
        vm.expectEmit(true, true, false, true, address(validator));
        emit IHybridAgileValidator.SwapCancelled(accountA, 1);
        vm.prank(relayer);
        validator.cancelSwap(accountA, _signPair(cancelDigest, eccPk, mldsaPk));

        assertFalse(validator.getPolicy(accountA).pendingSwap.active);

        // executeSwap now reverts with NoPendingSwap
        vm.warp(vm.getBlockTimestamp() + 48 hours);
        vm.expectRevert(IHybridAgileValidator.NoPendingSwap.selector);
        validator.executeSwap(accountA);
    }

    // -------------------------------------------------------------------------
    // 6. Classical Retirement Latch (Owner Swap & Confirm Swap) + Uninstall Persistence (S6)
    // -------------------------------------------------------------------------

    function test_classicalRetirement_latchesOnOwnerSwapOrConfirmSwap_survivesUninstallReinstall() public {
        // --- Subcase A: Owner-initiated swap ECDSA -> SLH-DSA latches classicalRetired immediately on executeSwap ---
        _installDefault(accountA);

        IHybridAgileValidator.SlotConfig memory slhSlot =
            _pqSlot(slhSigner, bytes12("slh-qday-a"), IHybridAgileValidator.AlgoFamily.HASH_SLHDSA);
        bytes32 propA = _ownerDigest(
            accountA, validator.actionHashProposeSwap(0, slhSlot, IHybridAgileValidator.AuthKind.ALL_ORIGINAL)
        );
        validator.proposeSwap(
            accountA, 0, slhSlot, IHybridAgileValidator.AuthKind.ALL_ORIGINAL, _signPair(propA, eccPk, mldsaPk)
        );

        vm.warp(vm.getBlockTimestamp() + 48 hours);
        vm.expectEmit(true, false, false, true, address(validator));
        emit IHybridAgileValidator.ClassicalPermanentlyRetired(accountA, 1);
        vm.expectEmit(true, true, false, true, address(validator));
        emit IHybridAgileValidator.SwapExecuted(accountA, 0, IHybridAgileValidator.AlgoFamily.HASH_SLHDSA, 1, false);
        validator.executeSwap(accountA);

        assertTrue(validator.getPolicy(accountA).classicalRetired);
        assertEq(validator.getPolicy(accountA).policyEpoch, 1);

        // Proposing swap back to CLASSICAL_ECC reverts with ClassicalRetired (S6)
        IHybridAgileValidator.SlotConfig memory eccAgain = _eccSlot(ecc2Signer);
        bytes32 propBack = _ownerDigest(
            accountA, validator.actionHashProposeSwap(0, eccAgain, IHybridAgileValidator.AuthKind.ALL_ORIGINAL)
        );
        vm.expectRevert(IHybridAgileValidator.ClassicalRetired.selector);
        validator.proposeSwap(
            accountA, 0, eccAgain, IHybridAgileValidator.AuthKind.ALL_ORIGINAL, _signPair(propBack, slhPk, mldsaPk)
        );

        // Uninstall + reinstall with ECC reverts with ClassicalRetired (S6)
        vm.prank(accountA);
        validator.onUninstall("");
        assertTrue(validator.getPolicy(accountA).classicalRetired);
        assertEq(validator.getPolicy(accountA).policyEpoch, 2);

        vm.expectRevert(IHybridAgileValidator.ClassicalRetired.selector);
        vm.prank(accountA);
        validator.onInstall(abi.encode(_defaultInitConfig(0)));

        // Reinstall with pure PQ [ML-DSA, SLH-DSA] succeeds and preserves classicalRetired & monotonic policyEpoch
        IHybridAgileValidator.SlotConfig[] memory pqSlots = new IHybridAgileValidator.SlotConfig[](2);
        pqSlots[0] = _pqSlot(mldsaSigner, bytes12("mldsa-reinst"), IHybridAgileValidator.AlgoFamily.LATTICE_MLDSA);
        pqSlots[1] = _pqSlot(slhSigner, bytes12("slh-reinst"), IHybridAgileValidator.AlgoFamily.HASH_SLHDSA);
        IHybridAgileValidator.InitConfig memory pqInit = IHybridAgileValidator.InitConfig({
            slots: pqSlots,
            emergencySigner: _erc7913Signer(address(mockVerifier), emergencySignerAddr, bytes12("slh-emerg-01")),
            emergencyFamily: IHybridAgileValidator.AlgoFamily.HASH_SLHDSA,
            timelockDelay: 0
        });

        vm.prank(accountA);
        validator.onInstall(abi.encode(pqInit));

        IHybridAgileValidator.PolicyView memory polA = validator.getPolicy(accountA);
        assertTrue(polA.classicalRetired);
        assertEq(polA.policyEpoch, 2);
        assertEq(polA.installCount, 1);
        assertEq(
            _validateDailyUserOp(accountA, keccak256("qday-reinst-op"), mldsaPk, slhPk),
            ERC4337Utils.SIG_VALIDATION_SUCCESS
        );

        // --- Subcase B: Emergency swap ECDSA -> SLH-DSA defers latch until confirmSwap ---
        _installDefault(accountB);

        IHybridAgileValidator.SlotConfig memory slhSlotB =
            _pqSlot(slhSigner, bytes12("slh-qday-b"), IHybridAgileValidator.AlgoFamily.HASH_SLHDSA);
        bytes32 propB = _emergDigest(
            accountB, validator.actionHashProposeSwap(0, slhSlotB, IHybridAgileValidator.AuthKind.EMERGENCY)
        );
        validator.proposeSwap(
            accountB, 0, slhSlotB, IHybridAgileValidator.AuthKind.EMERGENCY, _signRaw(emergencyPk, propB)
        );

        vm.warp(vm.getBlockTimestamp() + 48 hours);
        validator.executeSwap(accountB);
        // Not latched yet!
        assertFalse(validator.getPolicy(accountB).classicalRetired);
        assertTrue(validator.getPolicy(accountB).unconfirmed.active);

        // confirmSwap latches classicalRetired == true and emits ClassicalPermanentlyRetired + SwapConfirmed(..., true)
        bytes32 confirmB = _ownerDigest(accountB, validator.actionHashConfirmSwap());
        vm.expectEmit(true, false, false, true, address(validator));
        emit IHybridAgileValidator.ClassicalPermanentlyRetired(accountB, 1);
        vm.expectEmit(true, true, false, true, address(validator));
        emit IHybridAgileValidator.SwapConfirmed(accountB, 0, true);
        validator.confirmSwap(accountB, _signPair(confirmB, slhPk, mldsaPk));

        assertTrue(validator.getPolicy(accountB).classicalRetired);
        assertFalse(validator.getPolicy(accountB).unconfirmed.active);

        // Re-adding ECC after emergency-confirmed retirement reverts (S6)
        vm.expectRevert(IHybridAgileValidator.ClassicalRetired.selector);
        validator.proposeSwap(accountB, 0, eccAgain, IHybridAgileValidator.AuthKind.ALL_ORIGINAL, "");
    }

    // -------------------------------------------------------------------------
    // 7. Timelock Delay Lengthen Immediate / Shorten Delayed / Below Min Reverts (Review Focus #5)
    // -------------------------------------------------------------------------

    function test_timelockDelay_lengthenImmediate_shortenDelayed_belowMinReverts() public {
        _installDefault(accountA);
        assertEq(validator.getPolicy(accountA).timelockDelay, 48 hours);

        // executeTimelockDelay when none pending reverts
        vm.expectRevert(IHybridAgileValidator.NoPendingDelayChange.selector);
        validator.executeTimelockDelay(accountA);

        // Below 1 hour reverts (0 and 1 hour - 1)
        vm.expectRevert(
            abi.encodeWithSelector(IHybridAgileValidator.TimelockDelayTooShort.selector, uint64(0), uint64(1 hours))
        );
        vm.prank(accountA);
        validator.setTimelockDelay(accountA, 0, "");

        vm.expectRevert(
            abi.encodeWithSelector(
                IHybridAgileValidator.TimelockDelayTooShort.selector, uint64(1 hours - 1), uint64(1 hours)
            )
        );
        vm.prank(accountA);
        validator.setTimelockDelay(accountA, 1 hours - 1, "");

        // Lengthen 48h -> 72h applies immediately
        bytes32 lengthenDigest = _ownerDigest(accountA, validator.actionHashSetTimelockDelay(72 hours));
        vm.expectEmit(true, false, false, true, address(validator));
        emit IHybridAgileValidator.TimelockDelayUpdated(accountA, 48 hours, 72 hours);
        validator.setTimelockDelay(accountA, 72 hours, _signPair(lengthenDigest, eccPk, mldsaPk));

        IHybridAgileValidator.PolicyView memory pol = validator.getPolicy(accountA);
        assertEq(pol.timelockDelay, 72 hours);
        assertFalse(pol.pendingDelay.active);

        // Shorten 72h -> 24h queues pendingDelay waiting the CURRENT 72h delay
        // Safe: test timestamp is ~1.7e9 + 72h, well within uint64.
        // forge-lint: disable-next-line(unsafe-typecast)
        uint64 expectedExecAfter = uint64(vm.getBlockTimestamp() + 72 hours);
        bytes32 shortenDigest = _ownerDigest(accountA, validator.actionHashSetTimelockDelay(24 hours));
        vm.expectEmit(true, false, false, true, address(validator));
        emit IHybridAgileValidator.TimelockDelayProposed(accountA, 24 hours, expectedExecAfter);
        validator.setTimelockDelay(accountA, 24 hours, _signPair(shortenDigest, eccPk, mldsaPk));

        pol = validator.getPolicy(accountA);
        assertEq(pol.timelockDelay, 72 hours);
        assertTrue(pol.pendingDelay.active);
        assertEq(pol.pendingDelay.newDelay, 24 hours);
        assertEq(pol.pendingDelay.executableAfter, expectedExecAfter);

        // executeTimelockDelay reverts before 72h elapsed (even after 24h!)
        vm.warp(vm.getBlockTimestamp() + 24 hours);
        vm.expectRevert(
            abi.encodeWithSelector(
                IHybridAgileValidator.TimelockNotExpired.selector, expectedExecAfter, uint64(vm.getBlockTimestamp())
            )
        );
        validator.executeTimelockDelay(accountA);

        vm.warp(expectedExecAfter - 1);
        vm.expectRevert(
            abi.encodeWithSelector(
                IHybridAgileValidator.TimelockNotExpired.selector, expectedExecAfter, expectedExecAfter - 1
            )
        );
        validator.executeTimelockDelay(accountA);

        // Warp to expectedExecAfter -> permissionless executeTimelockDelay applies 24h
        vm.warp(expectedExecAfter);
        vm.expectEmit(true, false, false, true, address(validator));
        emit IHybridAgileValidator.TimelockDelayUpdated(accountA, 72 hours, 24 hours);
        vm.prank(relayer);
        validator.executeTimelockDelay(accountA);

        pol = validator.getPolicy(accountA);
        assertEq(pol.timelockDelay, 24 hours);
        assertFalse(pol.pendingDelay.active);

        // Shorten to 1h, then lengthen to 96h -> lengthening cancels pendingDelay immediately
        vm.prank(accountA);
        validator.setTimelockDelay(accountA, 1 hours, "");
        assertTrue(validator.getPolicy(accountA).pendingDelay.active);

        vm.prank(accountA);
        validator.setTimelockDelay(accountA, 96 hours, "");
        pol = validator.getPolicy(accountA);
        assertEq(pol.timelockDelay, 96 hours);
        assertFalse(pol.pendingDelay.active);

        vm.expectRevert(IHybridAgileValidator.NoPendingDelayChange.selector);
        validator.executeTimelockDelay(accountA);
    }

    // -------------------------------------------------------------------------
    // 8. Account Self-Call Allowed ONLY When All Slots Active (Review Focus #5)
    // -------------------------------------------------------------------------

    function test_accountSelfCall_allowedOnlyWhenAllSlotsActive() public {
        _installDefault(accountA);

        IHybridAgileValidator.SlotConfig memory newSlhSlot =
            _pqSlot(slhSigner, bytes12("slh-selfcall"), IHybridAgileValidator.AlgoFamily.HASH_SLHDSA);
        bytes memory newEmerg = _erc7913Signer(address(mockVerifier), emergency2SignerAddr, bytes12("slh-emerg-sc"));

        // --- All slots ACTIVE: self-call succeeds for setTimelockDelay, rotateEmergencyKey, proposeSwap(ALL_ORIGINAL) ---
        vm.prank(accountA);
        validator.setTimelockDelay(accountA, 60 hours, "");
        assertEq(validator.getPolicy(accountA).timelockDelay, 60 hours);

        vm.prank(accountA);
        validator.rotateEmergencyKey(accountA, newEmerg, IHybridAgileValidator.AlgoFamily.HASH_SLHDSA, "");
        assertEq(keccak256(validator.getPolicy(accountA).emergencySigner), keccak256(newEmerg));

        // AuthKind.EMERGENCY with empty signatures MUST revert even from accountA when all slots ACTIVE
        vm.expectRevert(IHybridAgileValidator.SelfCallNotAllowed.selector);
        vm.prank(accountA);
        validator.freeze(accountA, 0, IHybridAgileValidator.AuthKind.EMERGENCY, "");

        vm.expectRevert(IHybridAgileValidator.SelfCallNotAllowed.selector);
        vm.prank(accountA);
        validator.proposeSwap(accountA, 1, newSlhSlot, IHybridAgileValidator.AuthKind.EMERGENCY, "");

        // proposeSwap(ALL_ORIGINAL) via self-call succeeds when all slots ACTIVE
        vm.prank(accountA);
        validator.proposeSwap(accountA, 1, newSlhSlot, IHybridAgileValidator.AuthKind.ALL_ORIGINAL, "");
        assertTrue(validator.getPolicy(accountA).pendingSwap.active);

        // cancelSwap MUST NEVER allow empty self-call even when all slots ACTIVE
        vm.expectRevert(IHybridAgileValidator.SelfCallNotAllowed.selector);
        vm.prank(accountA);
        validator.cancelSwap(accountA, "");

        // Passing explicit signatures from accountA still succeeds on cancelSwap
        bytes32 cancelDigest = _ownerDigest(accountA, validator.actionHashCancelSwap());
        vm.prank(accountA);
        validator.cancelSwap(accountA, _signPair(cancelDigest, eccPk, mldsaPk));
        assertFalse(validator.getPolicy(accountA).pendingSwap.active);

        // freeze(ALL_ORIGINAL) via self-call succeeds when all slots ACTIVE
        vm.prank(accountA);
        validator.freeze(accountA, 0, IHybridAgileValidator.AuthKind.ALL_ORIGINAL, "");
        assertEq(uint8(validator.getSlot(accountA, 0).status), uint8(IHybridAgileValidator.SlotStatus.FROZEN));

        // --- Slot 0 is FROZEN: ALL self-calls with empty signatures MUST revert ---
        vm.expectRevert(IHybridAgileValidator.SelfCallNotAllowed.selector);
        vm.prank(accountA);
        validator.freeze(accountA, 1, IHybridAgileValidator.AuthKind.ALL_ORIGINAL, "");

        vm.expectRevert(IHybridAgileValidator.SelfCallNotAllowed.selector);
        vm.prank(accountA);
        validator.unfreeze(accountA, 0, "");

        vm.expectRevert(IHybridAgileValidator.SelfCallNotAllowed.selector);
        vm.prank(accountA);
        validator.proposeSwap(accountA, 1, newSlhSlot, IHybridAgileValidator.AuthKind.ALL_ORIGINAL, "");

        vm.expectRevert(IHybridAgileValidator.SelfCallNotAllowed.selector);
        vm.prank(accountA);
        validator.rotateEmergencyKey(
            accountA,
            _erc7913Signer(address(mockVerifier), emergencySignerAddr, bytes12("slh-emerg-01")),
            IHybridAgileValidator.AlgoFamily.HASH_SLHDSA,
            ""
        );

        vm.expectRevert(IHybridAgileValidator.SelfCallNotAllowed.selector);
        vm.prank(accountA);
        validator.setTimelockDelay(accountA, 72 hours, "");

        // --- Transition to UNCONFIRMED via new emergency key ---
        bytes32 emergPropDigest = _emergDigest(
            accountA, validator.actionHashProposeSwap(1, newSlhSlot, IHybridAgileValidator.AuthKind.EMERGENCY)
        );
        validator.proposeSwap(
            accountA, 1, newSlhSlot, IHybridAgileValidator.AuthKind.EMERGENCY, _signRaw(emergency2Pk, emergPropDigest)
        );
        vm.warp(vm.getBlockTimestamp() + 60 hours);
        validator.executeSwap(accountA);
        assertEq(uint8(validator.getSlot(accountA, 1).status), uint8(IHybridAgileValidator.SlotStatus.UNCONFIRMED));

        // confirmSwap and revertSwap MUST NEVER allow self-call
        vm.expectRevert(IHybridAgileValidator.SelfCallNotAllowed.selector);
        vm.prank(accountA);
        validator.confirmSwap(accountA, "");

        vm.expectRevert(IHybridAgileValidator.SelfCallNotAllowed.selector);
        vm.prank(accountA);
        validator.revertSwap(accountA, "");

        // Other self-call-eligible actions also revert while UNCONFIRMED
        vm.expectRevert(IHybridAgileValidator.UnconfirmedSwapExists.selector);
        vm.prank(accountA);
        validator.proposeSwap(accountA, 0, _eccSlot(ecc2Signer), IHybridAgileValidator.AuthKind.ALL_ORIGINAL, "");

        vm.expectRevert(IHybridAgileValidator.UnconfirmedSwapExists.selector);
        vm.prank(accountA);
        validator.rotateEmergencyKey(accountA, newEmerg, IHybridAgileValidator.AlgoFamily.HASH_SLHDSA, "");

        vm.expectRevert(IHybridAgileValidator.UnconfirmedSwapExists.selector);
        vm.prank(accountA);
        validator.setTimelockDelay(accountA, 72 hours, "");
    }

    // -------------------------------------------------------------------------
    // 9. Control Nonce & Epoch Replay Protection (S8)
    // -------------------------------------------------------------------------

    function test_controlNoncePreventsReplay() public {
        _installDefault(accountA);
        _installDefault(accountB);

        // Sign freeze(0, EMERGENCY) for accountA at emergencyNonce 0
        bytes32 freeze0Digest =
            _emergDigest(accountA, validator.actionHashFreeze(0, IHybridAgileValidator.AuthKind.EMERGENCY));
        bytes memory freeze0Sig = _signRaw(emergencyPk, freeze0Digest);

        // Cross-account replay on accountB (identical keys!) reverts
        vm.expectRevert(IHybridAgileValidator.UnauthorizedControlAction.selector);
        validator.freeze(accountB, 0, IHybridAgileValidator.AuthKind.EMERGENCY, freeze0Sig);

        // Cross-slot replay on accountA (slot 1 instead of 0) reverts
        vm.expectRevert(IHybridAgileValidator.UnauthorizedControlAction.selector);
        validator.freeze(accountA, 1, IHybridAgileValidator.AuthKind.EMERGENCY, freeze0Sig);

        // First execution succeeds and increments emergencyNonce 0 -> 1 (ownerNonce stays 0)
        validator.freeze(accountA, 0, IHybridAgileValidator.AuthKind.EMERGENCY, freeze0Sig);
        assertEq(validator.getPolicy(accountA).emergencyNonce, 1);
        assertEq(validator.getPolicy(accountA).ownerNonce, 0);

        // Unfreeze slot 0 (ownerNonce 0 -> 1, emergencyNonce stays 1)
        bytes32 unfreeze0Digest = _ownerDigest(accountA, validator.actionHashUnfreeze(0));
        validator.unfreeze(accountA, 0, _signPair(unfreeze0Digest, eccPk, mldsaPk));
        assertEq(validator.getPolicy(accountA).ownerNonce, 1);
        assertEq(validator.getPolicy(accountA).emergencyNonce, 1);

        // Replaying the original freeze(0) signature from emergencyNonce 0 reverts
        vm.expectRevert(IHybridAgileValidator.UnauthorizedControlAction.selector);
        validator.freeze(accountA, 0, IHybridAgileValidator.AuthKind.EMERGENCY, freeze0Sig);

        // Cross-epoch replay: sign freeze(0) at epoch 0, execute a swap (epoch 0 -> 1), replay reverts
        IHybridAgileValidator.SlotConfig memory newSlhSlot =
            _pqSlot(slhSigner, bytes12("slh-replay"), IHybridAgileValidator.AlgoFamily.HASH_SLHDSA);
        vm.prank(accountA);
        validator.proposeSwap(accountA, 1, newSlhSlot, IHybridAgileValidator.AuthKind.ALL_ORIGINAL, "");
        assertEq(validator.getPolicy(accountA).ownerNonce, 2);
        assertEq(validator.getPolicy(accountA).emergencyNonce, 1);

        // Sign freeze(0) at current (epoch = 0, emergencyNonce = 1) before executeSwap
        bytes32 preEpochDigest =
            _emergDigest(accountA, validator.actionHashFreeze(0, IHybridAgileValidator.AuthKind.EMERGENCY));
        bytes memory preEpochSig = _signRaw(emergencyPk, preEpochDigest);

        vm.warp(vm.getBlockTimestamp() + 48 hours);
        validator.executeSwap(accountA);
        assertEq(validator.getPolicy(accountA).policyEpoch, 1);
        assertEq(validator.getPolicy(accountA).ownerNonce, 2);
        assertEq(validator.getPolicy(accountA).emergencyNonce, 1);

        // Even though emergencyNonce is still 1, policyEpoch changed 0 -> 1 so preEpochSig reverts!
        vm.expectRevert(IHybridAgileValidator.UnauthorizedControlAction.selector);
        validator.freeze(accountA, 0, IHybridAgileValidator.AuthKind.EMERGENCY, preEpochSig);
    }

    // -------------------------------------------------------------------------
    // 10. Canonical actionHash* Formulas (Pinned for Task 8 Python Signer)
    // -------------------------------------------------------------------------

    function test_actionHashHelpers_matchCanonicalFormulas() public {
        _installDefault(accountA);

        IHybridAgileValidator.SlotConfig memory sampleSlot = IHybridAgileValidator.SlotConfig({
            signer: _erc7913Signer(address(mockVerifier), slhSigner, bytes12("canon-slot-1")),
            frameVerifier: address(0x81a3),
            frameKey: keccak256("sample-frame-key"),
            family: IHybridAgileValidator.AlgoFamily.HASH_LEANSPHINCS
        });
        bytes memory sampleEmerg = _erc7913Signer(address(mockVerifier), emergency2SignerAddr, bytes12("canon-emrg-1"));

        assertEq(
            validator.actionHashFreeze(1, IHybridAgileValidator.AuthKind.EMERGENCY),
            keccak256(
                abi.encode(
                    keccak256("Freeze(uint8 slotIndex,uint8 auth)"),
                    uint8(1),
                    uint8(IHybridAgileValidator.AuthKind.EMERGENCY)
                )
            )
        );
        assertEq(
            validator.actionHashUnfreeze(2), keccak256(abi.encode(keccak256("Unfreeze(uint8 slotIndex)"), uint8(2)))
        );
        assertEq(
            validator.actionHashProposeSwap(1, sampleSlot, IHybridAgileValidator.AuthKind.ALL_ORIGINAL),
            keccak256(
                abi.encode(
                    keccak256(
                        "ProposeSwap(uint8 slotIndex,bytes32 signerHash,address frameVerifier,bytes32 frameKey,uint8 family,uint8 auth)"
                    ),
                    uint8(1),
                    keccak256(sampleSlot.signer),
                    sampleSlot.frameVerifier,
                    sampleSlot.frameKey,
                    uint8(sampleSlot.family),
                    uint8(IHybridAgileValidator.AuthKind.ALL_ORIGINAL)
                )
            )
        );
        assertEq(validator.actionHashCancelSwap(), keccak256(abi.encode(keccak256("CancelSwap()"))));
        assertEq(validator.actionHashConfirmSwap(), keccak256(abi.encode(keccak256("ConfirmSwap()"))));
        assertEq(validator.actionHashRevertSwap(), keccak256(abi.encode(keccak256("RevertSwap()"))));
        assertEq(
            validator.actionHashRotateEmergencyKey(sampleEmerg, IHybridAgileValidator.AlgoFamily.HASH_SLHDSA),
            keccak256(
                abi.encode(
                    keccak256("RotateEmergencyKey(bytes32 signerHash,uint8 family)"),
                    keccak256(sampleEmerg),
                    uint8(IHybridAgileValidator.AlgoFamily.HASH_SLHDSA)
                )
            )
        );
        assertEq(
            validator.actionHashSetTimelockDelay(72 hours),
            keccak256(abi.encode(keccak256("SetTimelockDelay(uint64 newDelay)"), uint64(72 hours)))
        );
        address sampleRegistry = makeAddr("sampleRegistry");
        assertEq(
            validator.actionHashSetVerifierRegistry(sampleRegistry),
            keccak256(abi.encode(keccak256("SetVerifierRegistry(address registry)"), sampleRegistry))
        );

        // Verify controlDigest incorporates policyEpoch, authKind, and independent ownerNonce/emergencyNonce
        vm.prank(accountA);
        validator.setTimelockDelay(accountA, 72 hours, ""); // ownerNonce -> 1, emergencyNonce stays 0
        bytes32 ahOwner = validator.actionHashFreeze(0, IHybridAgileValidator.AuthKind.ALL_ORIGINAL);
        bytes32 expectedOwnerStruct = keccak256(
            abi.encode(
                keccak256(
                    "ControlAction(address account,uint64 policyEpoch,uint8 authKind,uint64 nonce,bytes32 actionHash)"
                ),
                accountA,
                uint64(0),
                uint8(IHybridAgileValidator.AuthKind.ALL_ORIGINAL),
                uint64(1),
                ahOwner
            )
        );
        assertEq(
            validator.controlDigest(accountA, IHybridAgileValidator.AuthKind.ALL_ORIGINAL, ahOwner),
            MessageHashUtils.toTypedDataHash(validator.domainSeparator(), expectedOwnerStruct)
        );

        bytes32 ahEmerg = validator.actionHashFreeze(0, IHybridAgileValidator.AuthKind.EMERGENCY);
        bytes32 expectedEmergStruct = keccak256(
            abi.encode(
                keccak256(
                    "ControlAction(address account,uint64 policyEpoch,uint8 authKind,uint64 nonce,bytes32 actionHash)"
                ),
                accountA,
                uint64(0),
                uint8(IHybridAgileValidator.AuthKind.EMERGENCY),
                uint64(0),
                ahEmerg
            )
        );
        assertEq(
            validator.controlDigest(accountA, IHybridAgileValidator.AuthKind.EMERGENCY, ahEmerg),
            MessageHashUtils.toTypedDataHash(validator.domainSeparator(), expectedEmergStruct)
        );
    }

    // -------------------------------------------------------------------------
    // 11. MAX_TIMELOCK_DELAY (30 days) & uint64 Timelock Overflow Guard
    // -------------------------------------------------------------------------

    function test_timelockOverflow_revertsCleanly() public {
        _installDefault(accountA);

        IHybridAgileValidator.SlotConfig memory newSlhSlot =
            _pqSlot(slhSigner, bytes12("slh-ovf"), IHybridAgileValidator.AlgoFamily.HASH_SLHDSA);

        // Case 1: lengthening above MAX_TIMELOCK_DELAY (30 days) reverts TimelockDelayTooLong
        vm.expectRevert(
            abi.encodeWithSelector(
                IHybridAgileValidator.TimelockDelayTooLong.selector, uint64(30 days + 1), uint64(30 days)
            )
        );
        vm.prank(accountA);
        validator.setTimelockDelay(accountA, 30 days + 1, "");

        vm.expectRevert(
            abi.encodeWithSelector(
                IHybridAgileValidator.TimelockDelayTooLong.selector, type(uint64).max, uint64(30 days)
            )
        );
        vm.prank(accountA);
        validator.setTimelockDelay(accountA, type(uint64).max, "");

        // Exact MAX_TIMELOCK_DELAY (30 days) succeeds and normal swaps remain functional
        vm.prank(accountA);
        validator.setTimelockDelay(accountA, 30 days, "");
        assertEq(validator.getPolicy(accountA).timelockDelay, 30 days);
        vm.prank(accountA);
        validator.proposeSwap(accountA, 1, newSlhSlot, IHybridAgileValidator.AuthKind.ALL_ORIGINAL, "");
        assertTrue(validator.getPolicy(accountA).pendingSwap.active);

        // Case 2: normal timelockDelay (48 hours), but block.timestamp near or above type(uint64).max
        _installDefault(accountB);
        uint256 nearMax = uint256(type(uint64).max) - 10;
        vm.warp(nearMax);

        vm.expectRevert(
            abi.encodeWithSelector(IHybridAgileValidator.TimelockOverflow.selector, nearMax, uint64(48 hours))
        );
        vm.prank(accountB);
        validator.proposeSwap(accountB, 1, newSlhSlot, IHybridAgileValidator.AuthKind.ALL_ORIGINAL, "");

        vm.expectRevert(
            abi.encodeWithSelector(IHybridAgileValidator.TimelockOverflow.selector, nearMax, uint64(48 hours))
        );
        vm.prank(accountB);
        validator.setTimelockDelay(accountB, 24 hours, "");

        vm.expectRevert(
            abi.encodeWithSelector(IHybridAgileValidator.TimelockOverflow.selector, nearMax, uint64(72 hours))
        );
        vm.prank(accountB);
        validator.setTimelockDelay(accountB, 72 hours, "");

        // Case 3: onInstall also guards against uint64 overflow when block.timestamp > type(uint64).max
        uint256 beyondUint64 = uint256(type(uint64).max) + 100;
        vm.warp(beyondUint64);
        address lateAccount = makeAddr("lateAccount");
        vm.expectRevert(
            abi.encodeWithSelector(IHybridAgileValidator.TimelockOverflow.selector, beyondUint64, uint64(48 hours))
        );
        vm.prank(lateAccount);
        validator.onInstall(abi.encode(_defaultInitConfig(0)));
    }

    // -------------------------------------------------------------------------
    // 12. onUninstall Clears pendingSwap, unconfirmed & pendingDelay While Preserving Tombstones
    // -------------------------------------------------------------------------

    function test_onUninstall_clearsPendingSwapUnconfirmedAndPendingDelay_preservesTombstones() public {
        // Account A: populate pendingSwap + pendingDelay, then final uninstall
        _installDefault(accountA);

        IHybridAgileValidator.SlotConfig memory newSlhSlot =
            _pqSlot(slhSigner, bytes12("slh-uninst-a"), IHybridAgileValidator.AlgoFamily.HASH_SLHDSA);
        vm.prank(accountA);
        validator.proposeSwap(accountA, 1, newSlhSlot, IHybridAgileValidator.AuthKind.ALL_ORIGINAL, "");
        vm.prank(accountA);
        validator.setTimelockDelay(accountA, 24 hours, "");

        IHybridAgileValidator.PolicyView memory beforeA = validator.getPolicy(accountA);
        assertTrue(beforeA.pendingSwap.active);
        assertTrue(beforeA.pendingDelay.active);
        assertEq(beforeA.ownerNonce, 2);
        assertEq(beforeA.emergencyNonce, 0);

        vm.prank(accountA);
        validator.onUninstall("");

        IHybridAgileValidator.PolicyView memory afterA = validator.getPolicy(accountA);
        assertEq(afterA.installCount, 0);
        assertEq(afterA.slotCount, 0);
        assertFalse(afterA.pendingSwap.active);
        assertEq(afterA.pendingSwap.executableAfter, 0);
        assertEq(afterA.pendingSwap.newSlot.signer.length, 0);
        assertFalse(afterA.pendingDelay.active);
        assertEq(afterA.pendingDelay.newDelay, 0);
        assertEq(afterA.pendingDelay.executableAfter, 0);
        // Tombstones preserved
        assertEq(afterA.policyEpoch, 1);
        assertEq(afterA.ownerNonce, 2);
        assertEq(afterA.emergencyNonce, 0);
        assertFalse(afterA.classicalRetired);

        // Account B: retire classical, then create unconfirmed emergency swap + pendingDelay, then uninstall
        _installDefault(accountB);
        IHybridAgileValidator.SlotConfig memory slhB0 =
            _pqSlot(slhSigner, bytes12("slh-uninst-b"), IHybridAgileValidator.AlgoFamily.HASH_SLHDSA);
        vm.prank(accountB);
        validator.proposeSwap(accountB, 0, slhB0, IHybridAgileValidator.AuthKind.ALL_ORIGINAL, "");
        vm.warp(vm.getBlockTimestamp() + 48 hours);
        validator.executeSwap(accountB);
        assertTrue(validator.getPolicy(accountB).classicalRetired); // epoch 1, ownerNonce 1

        // Queue a pendingDelay AND an emergency swap that becomes unconfirmed
        vm.prank(accountB);
        validator.setTimelockDelay(accountB, 12 hours, ""); // ownerNonce 2
        IHybridAgileValidator.SlotConfig memory falconB =
            _pqSlot(falconSigner, bytes12("fal-uninst-b"), IHybridAgileValidator.AlgoFamily.LATTICE_FALCON);
        bytes32 propEmergB = _emergDigest(
            accountB, validator.actionHashProposeSwap(1, falconB, IHybridAgileValidator.AuthKind.EMERGENCY)
        );
        validator.proposeSwap(
            accountB, 1, falconB, IHybridAgileValidator.AuthKind.EMERGENCY, _signRaw(emergencyPk, propEmergB)
        ); // emergencyNonce 1
        vm.warp(vm.getBlockTimestamp() + 48 hours);
        validator.executeSwap(accountB); // epoch 2, unconfirmed active!

        assertTrue(validator.getPolicy(accountB).unconfirmed.active);
        assertTrue(validator.getPolicy(accountB).pendingDelay.active);

        vm.prank(accountB);
        validator.onUninstall("");

        IHybridAgileValidator.PolicyView memory afterB = validator.getPolicy(accountB);
        assertEq(afterB.installCount, 0);
        assertFalse(afterB.unconfirmed.active);
        assertEq(afterB.unconfirmed.previousSlot.signer.length, 0);
        assertFalse(afterB.pendingSwap.active);
        assertFalse(afterB.pendingDelay.active);
        // Permanent tombstones preserved & epoch advanced
        assertTrue(afterB.classicalRetired);
        assertEq(afterB.policyEpoch, 3);
        assertEq(afterB.ownerNonce, 2);
        assertEq(afterB.emergencyNonce, 1);
    }

    // -------------------------------------------------------------------------
    // 13. Uninitialized Account, Malformed Signatures, Verifier Isolation & Policy Re-validation
    // -------------------------------------------------------------------------

    function test_notInitialized_allTenControlPlaneFunctionsRevert() public {
        address uninit = makeAddr("uninitAccount");
        IHybridAgileValidator.SlotConfig memory slot = _eccSlot(eccSigner);
        bytes memory emerg = _erc7913Signer(address(mockVerifier), emergencySignerAddr, bytes12("slh-uninit"));

        vm.expectRevert(abi.encodeWithSelector(IHybridAgileValidator.NotInitialized.selector, uninit));
        validator.freeze(uninit, 0, IHybridAgileValidator.AuthKind.EMERGENCY, "");

        vm.expectRevert(abi.encodeWithSelector(IHybridAgileValidator.NotInitialized.selector, uninit));
        validator.unfreeze(uninit, 0, "");

        vm.expectRevert(abi.encodeWithSelector(IHybridAgileValidator.NotInitialized.selector, uninit));
        validator.proposeSwap(uninit, 0, slot, IHybridAgileValidator.AuthKind.EMERGENCY, "");

        vm.expectRevert(abi.encodeWithSelector(IHybridAgileValidator.NotInitialized.selector, uninit));
        validator.cancelSwap(uninit, "");

        vm.expectRevert(abi.encodeWithSelector(IHybridAgileValidator.NotInitialized.selector, uninit));
        validator.executeSwap(uninit);

        vm.expectRevert(abi.encodeWithSelector(IHybridAgileValidator.NotInitialized.selector, uninit));
        validator.confirmSwap(uninit, "");

        vm.expectRevert(abi.encodeWithSelector(IHybridAgileValidator.NotInitialized.selector, uninit));
        validator.revertSwap(uninit, "");

        vm.expectRevert(abi.encodeWithSelector(IHybridAgileValidator.NotInitialized.selector, uninit));
        validator.rotateEmergencyKey(uninit, emerg, IHybridAgileValidator.AlgoFamily.HASH_SLHDSA, "");

        vm.expectRevert(abi.encodeWithSelector(IHybridAgileValidator.NotInitialized.selector, uninit));
        validator.setTimelockDelay(uninit, 48 hours, "");

        vm.expectRevert(abi.encodeWithSelector(IHybridAgileValidator.NotInitialized.selector, uninit));
        validator.executeTimelockDelay(uninit);

        vm.expectRevert(abi.encodeWithSelector(IHybridAgileValidator.NotInitialized.selector, uninit));
        validator.setVerifierRegistry(uninit, address(0), "");
    }

    function test_malformedSignaturesAndRevertingVerifier_revertCleanly() public {
        _installDefault(accountA);
        bytes memory garbage = hex"deadbeef01020304";
        bytes memory newEmerg = _erc7913Signer(address(mockVerifier), emergency2SignerAddr, bytes12("slh-mal-02"));
        IHybridAgileValidator.SlotConfig memory newSlhSlot =
            _pqSlot(slhSigner, bytes12("slh-mal-slot"), IHybridAgileValidator.AlgoFamily.HASH_SLHDSA);

        // Malformed ABI bytes revert cleanly with UnauthorizedControlAction across signed actions
        vm.expectRevert(IHybridAgileValidator.UnauthorizedControlAction.selector);
        validator.freeze(accountA, 0, IHybridAgileValidator.AuthKind.ALL_ORIGINAL, garbage);

        vm.expectRevert(IHybridAgileValidator.UnauthorizedControlAction.selector);
        validator.freeze(accountA, 0, IHybridAgileValidator.AuthKind.EMERGENCY, garbage);

        vm.expectRevert(IHybridAgileValidator.UnauthorizedControlAction.selector);
        validator.proposeSwap(accountA, 1, newSlhSlot, IHybridAgileValidator.AuthKind.ALL_ORIGINAL, garbage);

        vm.expectRevert(IHybridAgileValidator.UnauthorizedControlAction.selector);
        validator.rotateEmergencyKey(accountA, newEmerg, IHybridAgileValidator.AlgoFamily.HASH_SLHDSA, garbage);

        vm.expectRevert(IHybridAgileValidator.UnauthorizedControlAction.selector);
        validator.setTimelockDelay(accountA, 72 hours, garbage);

        // Reverting verifier and SSTORE-attempting verifier fail cleanly without mutating state (S10)
        bytes32 freezeDigest =
            _emergDigest(accountA, validator.actionHashFreeze(0, IHybridAgileValidator.AuthKind.EMERGENCY));
        bytes memory validEmergSig = _signRaw(emergencyPk, freezeDigest);

        mockVerifier.setShouldRevert(true);
        vm.expectRevert(IHybridAgileValidator.UnauthorizedControlAction.selector);
        validator.freeze(accountA, 0, IHybridAgileValidator.AuthKind.EMERGENCY, validEmergSig);
        mockVerifier.setShouldRevert(false);

        mockVerifier.setTrySstore(true);
        vm.expectRevert(IHybridAgileValidator.UnauthorizedControlAction.selector);
        validator.freeze(accountA, 0, IHybridAgileValidator.AuthKind.EMERGENCY, validEmergSig);
        assertEq(mockVerifier.sstoreProbe(), 0);
        mockVerifier.setTrySstore(false);

        // Valid signature succeeds once verifier behaves normally
        validator.freeze(accountA, 0, IHybridAgileValidator.AuthKind.EMERGENCY, validEmergSig);
        assertEq(uint8(validator.getSlot(accountA, 0).status), uint8(IHybridAgileValidator.SlotStatus.FROZEN));
    }

    function test_proposeSwap_policyValidationAndExecuteSwapRevalidation() public {
        _installDefault(accountA);

        // S2 violation: swapping Slot 0 (ECDSA) -> Falcon when Slot 1 is ML-DSA (both LATTICE) reverts
        IHybridAgileValidator.SlotConfig memory falconSlot =
            _pqSlot(falconSigner, bytes12("fal-same-cls"), IHybridAgileValidator.AlgoFamily.LATTICE_FALCON);
        vm.expectRevert(abi.encodeWithSelector(IHybridAgileValidator.InsufficientClassDiversity.selector, uint8(0x02)));
        vm.prank(accountA);
        validator.proposeSwap(accountA, 0, falconSlot, IHybridAgileValidator.AuthKind.ALL_ORIGINAL, "");

        // Duplicate signer with existing Slot 1 reverts
        IHybridAgileValidator.SlotConfig memory dupSlot =
            _pqSlot(mldsaSigner, bytes12("mldsa-slot-1"), IHybridAgileValidator.AlgoFamily.HASH_SLHDSA);
        vm.expectRevert(abi.encodeWithSelector(IHybridAgileValidator.DuplicateSigner.selector, uint8(0), uint8(1)));
        vm.prank(accountA);
        validator.proposeSwap(accountA, 0, dupSlot, IHybridAgileValidator.AuthKind.ALL_ORIGINAL, "");

        // Invalid emergency family on rotateEmergencyKey reverts
        bytes memory badEmerg = _erc7913Signer(address(mockVerifier), emergency2SignerAddr, bytes12("bad-emerg-01"));
        vm.expectRevert(
            abi.encodeWithSelector(
                IHybridAgileValidator.InvalidEmergencyFamily.selector, IHybridAgileValidator.AlgoFamily.LATTICE_MLDSA
            )
        );
        vm.prank(accountA);
        validator.rotateEmergencyKey(accountA, badEmerg, IHybridAgileValidator.AlgoFamily.LATTICE_MLDSA, "");

        // executeSwap re-validates policy before mutating state:
        // Propose swapping Slot 0 (ECDSA) -> ecc2 (valid while classicalRetired == false),
        // then simulate classicalRetired latching before executeSwap -> executeSwap MUST revert ClassicalRetired!
        IHybridAgileValidator.SlotConfig memory ecc2Slot = _eccSlot(ecc2Signer);
        vm.prank(accountA);
        validator.proposeSwap(accountA, 0, ecc2Slot, IHybridAgileValidator.AuthKind.ALL_ORIGINAL, "");
        vm.warp(vm.getBlockTimestamp() + 48 hours);

        validator.setClassicalRetiredForTest(accountA, true);
        vm.expectRevert(IHybridAgileValidator.ClassicalRetired.selector);
        validator.executeSwap(accountA);
    }

    // -------------------------------------------------------------------------
    // 14. Independent ownerNonce / emergencyNonce Front-Run Immunity
    // -------------------------------------------------------------------------

    function test_independentOwnerAndEmergencyNonces_emergencyFreezeCannotFrontRunOwnerRecovery() public {
        _installDefault(accountA);

        // Attacker with stolen emergency key proposes & executes an unconfirmed swap on Slot 1.
        IHybridAgileValidator.SlotConfig memory attackerSlot =
            _pqSlot(attackerSlhSigner, bytes12("att-fr-slot"), IHybridAgileValidator.AlgoFamily.HASH_SLHDSA);
        bytes32 propDigest = _emergDigest(
            accountA, validator.actionHashProposeSwap(1, attackerSlot, IHybridAgileValidator.AuthKind.EMERGENCY)
        );
        validator.proposeSwap(
            accountA, 1, attackerSlot, IHybridAgileValidator.AuthKind.EMERGENCY, _signRaw(emergencyPk, propDigest)
        );
        vm.warp(vm.getBlockTimestamp() + 48 hours);
        validator.executeSwap(accountA);

        // Owner pre-signs revertSwap offline at current (epoch = 1, ownerNonce = 0).
        bytes32 revertDigest = _ownerDigest(accountA, validator.actionHashRevertSwap());
        bytes memory ownerRevertSigs = _signPair(revertDigest, eccPk, mldsaPk);

        // Attacker observes owner's revertSwap in mempool and front-runs by calling freeze(0, EMERGENCY)!
        bytes32 frontRunFreezeDigest =
            _emergDigest(accountA, validator.actionHashFreeze(0, IHybridAgileValidator.AuthKind.EMERGENCY));
        validator.freeze(
            accountA, 0, IHybridAgileValidator.AuthKind.EMERGENCY, _signRaw(emergencyPk, frontRunFreezeDigest)
        );
        assertEq(uint8(validator.getSlot(accountA, 0).status), uint8(IHybridAgileValidator.SlotStatus.FROZEN));
        assertEq(validator.getPolicy(accountA).emergencyNonce, 2);
        assertEq(validator.getPolicy(accountA).ownerNonce, 0);

        // Owner's pre-signed revertSwap STILL SUCCEEDS because ownerNonce was untouched by emergency freeze!
        vm.prank(relayer);
        validator.revertSwap(accountA, ownerRevertSigs);
        assertFalse(validator.getPolicy(accountA).unconfirmed.active);
        assertEq(validator.getPolicy(accountA).policyEpoch, 2);
        assertEq(validator.getPolicy(accountA).ownerNonce, 1);

        // Similarly, owner pre-signs rotateEmergencyKey while attacker front-runs with freeze(1, EMERGENCY).
        bytes memory emerg2Signer = _erc7913Signer(address(mockVerifier), emergency2SignerAddr, bytes12("slh-emerg-02"));
        bytes32 rotDigest = _ownerDigest(
            accountA, validator.actionHashRotateEmergencyKey(emerg2Signer, IHybridAgileValidator.AlgoFamily.HASH_SLHDSA)
        );
        bytes memory ownerRotSigs = _signPair(rotDigest, eccPk, mldsaPk);

        bytes32 frontRunFreeze1Digest =
            _emergDigest(accountA, validator.actionHashFreeze(1, IHybridAgileValidator.AuthKind.EMERGENCY));
        validator.freeze(
            accountA, 1, IHybridAgileValidator.AuthKind.EMERGENCY, _signRaw(emergencyPk, frontRunFreeze1Digest)
        );
        assertEq(validator.getPolicy(accountA).emergencyNonce, 3);
        assertEq(validator.getPolicy(accountA).ownerNonce, 1);

        // Owner's pre-signed rotateEmergencyKey STILL SUCCEEDS!
        vm.prank(relayer);
        validator.rotateEmergencyKey(accountA, emerg2Signer, IHybridAgileValidator.AlgoFamily.HASH_SLHDSA, ownerRotSigs);
        assertEq(keccak256(validator.getPolicy(accountA).emergencySigner), keccak256(emerg2Signer));
        assertEq(validator.getPolicy(accountA).ownerNonce, 2);
    }

    // -------------------------------------------------------------------------
    // 15. AuthKind-Bound actionHash Cross-Auth Replay Rejection
    // -------------------------------------------------------------------------

    function test_authKindBoundActionHash_rejectsCrossAuthReplay() public {
        _installDefault(accountA);

        IHybridAgileValidator.SlotConfig memory newSlhSlot =
            _pqSlot(slhSigner, bytes12("slh-auth-bnd"), IHybridAgileValidator.AlgoFamily.HASH_SLHDSA);

        // actionHashFreeze and actionHashProposeSwap strictly distinguish EMERGENCY vs ALL_ORIGINAL
        assertTrue(
            validator.actionHashFreeze(1, IHybridAgileValidator.AuthKind.EMERGENCY)
                != validator.actionHashFreeze(1, IHybridAgileValidator.AuthKind.ALL_ORIGINAL)
        );
        assertTrue(
            validator.actionHashProposeSwap(1, newSlhSlot, IHybridAgileValidator.AuthKind.EMERGENCY)
                != validator.actionHashProposeSwap(1, newSlhSlot, IHybridAgileValidator.AuthKind.ALL_ORIGINAL)
        );

        // Signing freeze with mismatched AuthKind actionHash or mismatched AuthKind digest fails
        bytes32 wrongFreezeDigest =
            _ownerDigest(accountA, validator.actionHashFreeze(1, IHybridAgileValidator.AuthKind.EMERGENCY));
        vm.expectRevert(IHybridAgileValidator.UnauthorizedControlAction.selector);
        validator.freeze(
            accountA, 1, IHybridAgileValidator.AuthKind.ALL_ORIGINAL, _signPair(wrongFreezeDigest, eccPk, mldsaPk)
        );

        bytes32 wrongEmergFreezeDigest =
            _emergDigest(accountA, validator.actionHashFreeze(1, IHybridAgileValidator.AuthKind.ALL_ORIGINAL));
        vm.expectRevert(IHybridAgileValidator.UnauthorizedControlAction.selector);
        validator.freeze(
            accountA, 1, IHybridAgileValidator.AuthKind.EMERGENCY, _signRaw(emergencyPk, wrongEmergFreezeDigest)
        );

        // Signing proposeSwap with EMERGENCY actionHash submitted under ALL_ORIGINAL (and vice versa) fails
        bytes32 wrongPropDigest = _ownerDigest(
            accountA, validator.actionHashProposeSwap(1, newSlhSlot, IHybridAgileValidator.AuthKind.EMERGENCY)
        );
        vm.expectRevert(IHybridAgileValidator.UnauthorizedControlAction.selector);
        validator.proposeSwap(
            accountA,
            1,
            newSlhSlot,
            IHybridAgileValidator.AuthKind.ALL_ORIGINAL,
            _signPair(wrongPropDigest, eccPk, mldsaPk)
        );
    }

    // -------------------------------------------------------------------------
    // 16. Emergency Signer Distinct From Slots & PQ EOA Rejection Across Swap & Rotate
    // -------------------------------------------------------------------------

    function test_emergencySignerDistinctFromSlots_andPqEoaRejectedAcrossSwapAndRotate() public {
        _installDefault(accountA);

        // 1. proposeSwap attempting to install emergencySigner into a slot reverts EmergencySignerMatchesSlot
        IHybridAgileValidator.SlotConfig memory emergAsSlot = IHybridAgileValidator.SlotConfig({
            signer: validator.getPolicy(accountA).emergencySigner,
            frameVerifier: address(0),
            frameKey: bytes32(0),
            family: IHybridAgileValidator.AlgoFamily.HASH_SLHDSA
        });
        vm.expectRevert(abi.encodeWithSelector(IHybridAgileValidator.EmergencySignerMatchesSlot.selector, uint8(1)));
        vm.prank(accountA);
        validator.proposeSwap(accountA, 1, emergAsSlot, IHybridAgileValidator.AuthKind.ALL_ORIGINAL, "");

        // 2. rotateEmergencyKey attempting to set emergencySigner equal to slot 0 or slot 1 reverts
        bytes memory slot0Signer = validator.getSlot(accountA, 0).config.signer;
        // Slot 0 is a 20-byte EOA so _requireNotPqEoa rejects it first!
        vm.expectRevert(IHybridAgileValidator.PostQuantumEOASignerNotAllowed.selector);
        vm.prank(accountA);
        validator.rotateEmergencyKey(accountA, slot0Signer, IHybridAgileValidator.AlgoFamily.HASH_SLHDSA, "");

        bytes memory slot1Signer = validator.getSlot(accountA, 1).config.signer;
        vm.expectRevert(abi.encodeWithSelector(IHybridAgileValidator.EmergencySignerMatchesSlot.selector, uint8(1)));
        vm.prank(accountA);
        validator.rotateEmergencyKey(accountA, slot1Signer, IHybridAgileValidator.AlgoFamily.HASH_SLHDSA, "");

        // 3. proposeSwap with bare 20-byte EOA in PQ slot reverts PostQuantumEOASignerNotAllowed
        IHybridAgileValidator.SlotConfig memory pqEoaSlot = IHybridAgileValidator.SlotConfig({
            signer: abi.encodePacked(slhSigner),
            frameVerifier: address(0),
            frameKey: bytes32(0),
            family: IHybridAgileValidator.AlgoFamily.HASH_SLHDSA
        });
        vm.expectRevert(IHybridAgileValidator.PostQuantumEOASignerNotAllowed.selector);
        vm.prank(accountA);
        validator.proposeSwap(accountA, 1, pqEoaSlot, IHybridAgileValidator.AuthKind.ALL_ORIGINAL, "");

        // 3b. Error precedence in _buildCandidateAndValidate matches onInstall: validateSlotSet runs before _requireNotPqEoa
        IHybridAgileValidator.SlotConfig memory zeroPqSlot = IHybridAgileValidator.SlotConfig({
            signer: abi.encodePacked(address(0)),
            frameVerifier: address(0),
            frameKey: bytes32(0),
            family: IHybridAgileValidator.AlgoFamily.HASH_SLHDSA
        });
        vm.expectRevert(IHybridAgileValidator.ZeroSignerAddress.selector);
        vm.prank(accountA);
        validator.proposeSwap(accountA, 1, zeroPqSlot, IHybridAgileValidator.AuthKind.ALL_ORIGINAL, "");

        IHybridAgileValidator.SlotConfig memory sameClassPqEoa = IHybridAgileValidator.SlotConfig({
            signer: abi.encodePacked(slhSigner),
            frameVerifier: address(0),
            frameKey: bytes32(0),
            family: IHybridAgileValidator.AlgoFamily.LATTICE_FALCON
        });
        // Replacing slot 0 (ECC) while slot 1 is LATTICE_MLDSA yields [LATTICE, LATTICE] -> InsufficientClassDiversity first
        vm.expectRevert(abi.encodeWithSelector(IHybridAgileValidator.InsufficientClassDiversity.selector, uint8(0x02)));
        vm.prank(accountA);
        validator.proposeSwap(accountA, 0, sameClassPqEoa, IHybridAgileValidator.AuthKind.ALL_ORIGINAL, "");

        // 3c. proposeSwap with mismatched enshrined EIP-8141 frameVerifier reverts FrameVerifierFamilyMismatch
        IHybridAgileValidator.SlotConfig memory mismatchedFrameSlot = IHybridAgileValidator.SlotConfig({
            signer: _erc7913Signer(address(mockVerifier), slhSigner, bytes12("bad-81a1")),
            frameVerifier: address(0x81a1),
            frameKey: keccak256("sneak-secp"),
            family: IHybridAgileValidator.AlgoFamily.HASH_SLHDSA
        });
        vm.expectRevert(
            abi.encodeWithSelector(
                IHybridAgileValidator.FrameVerifierFamilyMismatch.selector,
                address(0x81a1),
                IHybridAgileValidator.AlgoFamily.HASH_SLHDSA
            )
        );
        vm.prank(accountA);
        validator.proposeSwap(accountA, 1, mismatchedFrameSlot, IHybridAgileValidator.AuthKind.ALL_ORIGINAL, "");

        // 4. rotateEmergencyKey with bare 20-byte EOA reverts PostQuantumEOASignerNotAllowed
        vm.expectRevert(IHybridAgileValidator.PostQuantumEOASignerNotAllowed.selector);
        vm.prank(accountA);
        validator.rotateEmergencyKey(
            accountA, abi.encodePacked(emergency2SignerAddr), IHybridAgileValidator.AlgoFamily.HASH_SLHDSA, ""
        );

        // 5. executeSwap re-validates EmergencySignerMatchesSlot if emergency key rotated to pending swap's signer!
        IHybridAgileValidator.SlotConfig memory slhSlot =
            _pqSlot(slhSigner, bytes12("slh-race-chk"), IHybridAgileValidator.AlgoFamily.HASH_SLHDSA);
        vm.prank(accountA);
        validator.proposeSwap(accountA, 1, slhSlot, IHybridAgileValidator.AuthKind.ALL_ORIGINAL, "");

        vm.prank(accountA);
        validator.rotateEmergencyKey(accountA, slhSlot.signer, IHybridAgileValidator.AlgoFamily.HASH_SLHDSA, "");

        vm.warp(vm.getBlockTimestamp() + 48 hours);
        vm.expectRevert(abi.encodeWithSelector(IHybridAgileValidator.EmergencySignerMatchesSlot.selector, uint8(1)));
        validator.executeSwap(accountA);
    }
}
