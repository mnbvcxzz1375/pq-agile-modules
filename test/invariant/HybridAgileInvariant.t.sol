// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Test, console2} from "forge-std/Test.sol";
import {ERC4337Utils} from "@openzeppelin/contracts/account/utils/ERC4337Utils.sol";
import {PackedUserOperation} from "@openzeppelin/contracts/interfaces/IERC4337.sol";
import {IERC1271} from "@openzeppelin/contracts/interfaces/IERC1271.sol";
import {MODULE_TYPE_VALIDATOR} from "@openzeppelin/contracts/interfaces/draft-IERC7579.sol";

import {FrameConstants} from "../../src/frame/FrameConstants.sol";
import {IHybridAgileValidator} from "../../src/interfaces/IHybridAgileValidator.sol";
import {HybridAgileValidator} from "../../src/modules/HybridAgileValidator.sol";
import {HybridPolicyLib} from "../../src/modules/HybridPolicyLib.sol";
import {ReferenceFrameAccount} from "../../src/reference/ReferenceFrameAccount.sol";
import {MockERC7913Verifier} from "../mocks/MockERC7913Verifier.sol";
import {MockFrameEnv} from "../mocks/MockFrameEnv.sol";

/// @dev Non-zero contract address modeling an EIP-8141 lattice frame verifier for invariant fuzzing.
contract InvariantLatticeFrameVerifier {}

/// @title HybridAgileHandler
/// @notice Bounded stateful fuzzing handler exercising all owner, permissionless, and adversarial
///         (emergency-key-only) actions on `HybridAgileValidator` + `ReferenceFrameAccount` + `MockFrameEnv`.
/// @dev Threat-model discipline:
///      - Owner keys (`OWNER_PK_BASE + n`) are strictly disjoint from attacker keys (`ATTACKER_PK_BASE + n`).
///      - The adversarial actor holds ONLY the current `emergencyPk` (even across rotations, for the strongest
///        possible S3 proof) and its own attacker keys, NEVER any owner slot key.
///      - The owner NEVER confirms an unconfirmed swap whose newly installed slot belongs to the attacker.
contract HybridAgileHandler is Test {
    bytes4 internal constant ERC1271_MAGIC = IERC1271.isValidSignature.selector;
    bytes4 internal constant ERC1271_INVALID = bytes4(0xffffffff);

    address internal constant RELAYER = address(0xAE1A7E4);
    address internal constant ATTACKER_EOA = address(0xBAD00001);

    uint256 internal constant OWNER_PK_BASE = 0x100000;
    uint256 internal constant ATTACKER_PK_BASE = 0x500000;
    uint256 internal constant EMERGENCY_PK_BASE = 0x900000;

    MockFrameEnv public immutable FRAME_ENV;
    MockERC7913Verifier public immutable MOCK_VERIFIER;
    address public immutable LATTICE_FRAME_VERIFIER;
    HybridAgileValidator public immutable VALIDATOR;
    ReferenceFrameAccount public immutable ACCOUNT;

    uint256 public nextOwnerNonce;
    uint256 public nextAttackerNonce;
    uint256 public nextEmergencyNonce;
    uint256 public currentEmergencyPk;

    mapping(bytes32 signerHash => uint256 pk) public ownerPks;
    mapping(bytes32 signerHash => bool) public isOwnerSigner;
    mapping(bytes32 signerHash => uint256 pk) public attackerPks;
    mapping(bytes32 signerHash => bool) public isAttackerSigner;

    // -------------------------------------------------------------------------
    // Ghost State
    // -------------------------------------------------------------------------

    bool public ghostClassicalRetired;
    uint64 public ghostMaxEpoch;
    bool public ghostEpochDecreased;
    bool public ghostAttackerEverAuthorizedDailyTx;
    bool public ghostAttackerEverAuthorizedFrame;
    bool public ghostOwnerSlotsStillPresent;
    bool public ghostAttackerBypassedControl;
    bool public ghostClassicalReinstallAllowed;

    // -------------------------------------------------------------------------
    // Per-Action Success Counters (verifying real state-machine exploration)
    // -------------------------------------------------------------------------

    uint256 public callsOwnerFreeze;
    uint256 public callsOwnerUnfreeze;
    uint256 public callsOwnerProposeSwap;
    uint256 public callsOwnerCancelSwap;
    uint256 public callsOwnerConfirmSwap;
    uint256 public callsOwnerRevertSwap;
    uint256 public callsOwnerRotateEmergency;
    uint256 public callsOwnerSetTimelockDelay;
    uint256 public callsOwnerUninstallAndReinstall;
    uint256 public callsWarpTime;
    uint256 public callsExecuteSwap;
    uint256 public callsExecuteTimelockDelay;
    uint256 public callsAttackerFreeze;
    uint256 public callsAttackerProposeSwap;
    uint256 public callsAttackerBlockedSecondSwap;
    uint256 public callsAttackerTryDailyTx;
    uint256 public callsAttackerTryValidateFrame;
    uint256 public callsAttackerTryCancelOrUnfreeze;
    uint256 public callsS6ReinstallEccBlocked;
    uint256 public callsInvalidPolicyProbesBlocked;
    uint256 public callsEmergencyFrontRunSurvived;

    constructor(
        MockFrameEnv frameEnv_,
        MockERC7913Verifier mockVerifier_,
        address latticeFrameVerifier_,
        HybridAgileValidator validator_,
        ReferenceFrameAccount account_
    ) {
        FRAME_ENV = frameEnv_;
        MOCK_VERIFIER = mockVerifier_;
        LATTICE_FRAME_VERIFIER = latticeFrameVerifier_;
        VALIDATOR = validator_;
        ACCOUNT = account_;
        ghostOwnerSlotsStillPresent = true;

        // Bootstrap initial dual-type installation: [CLASSICAL_ECC, LATTICE_MLDSA] + HASH_SLHDSA emergency key.
        IHybridAgileValidator.InitConfig memory cfg = _buildOwnerInitConfig(0, false);
        vm.prank(address(ACCOUNT));
        ACCOUNT.initialize(address(VALIDATOR), abi.encode(cfg));
        _syncGhosts();
    }

    // -------------------------------------------------------------------------
    // Owner Actions
    // -------------------------------------------------------------------------

    function ownerFreeze(uint8 slotSeed, bool useSelfCall) external {
        IHybridAgileValidator.PolicyView memory policy = VALIDATOR.getPolicy(address(ACCOUNT));
        if (policy.unconfirmed.active) return;

        (bool found, uint8 idx) =
            _findSlotWithStatus(slotSeed, policy.slotCount, IHybridAgileValidator.SlotStatus.ACTIVE);
        if (!found) return;

        if (useSelfCall && _allSlotsActive(policy.slotCount)) {
            vm.prank(address(ACCOUNT));
            VALIDATOR.freeze(address(ACCOUNT), idx, IHybridAgileValidator.AuthKind.ALL_ORIGINAL, "");
        } else {
            bytes32 digest = _ownerDigest(VALIDATOR.actionHashFreeze(idx, IHybridAgileValidator.AuthKind.ALL_ORIGINAL));
            bytes memory sigs = _signAllCurrentOwnerSlots(digest, policy.slotCount);
            vm.prank(RELAYER);
            VALIDATOR.freeze(address(ACCOUNT), idx, IHybridAgileValidator.AuthKind.ALL_ORIGINAL, sigs);
        }

        ++callsOwnerFreeze;
        _syncGhosts();
    }

    function ownerUnfreeze(uint8 slotSeed) external {
        IHybridAgileValidator.PolicyView memory policy = VALIDATOR.getPolicy(address(ACCOUNT));
        if (policy.unconfirmed.active) return;

        (bool found, uint8 idx) =
            _findSlotWithStatus(slotSeed, policy.slotCount, IHybridAgileValidator.SlotStatus.FROZEN);
        if (!found) return;

        bytes32 digest = _ownerDigest(VALIDATOR.actionHashUnfreeze(idx));
        bytes memory sigs = _signAllCurrentOwnerSlots(digest, policy.slotCount);
        vm.prank(RELAYER);
        VALIDATOR.unfreeze(address(ACCOUNT), idx, sigs);

        ++callsOwnerUnfreeze;
        _syncGhosts();
    }

    function ownerProposeSwap(uint8 slotSeed, uint8 familySeed, uint8 authSeed, bool useSelfCall) external {
        IHybridAgileValidator.PolicyView memory policy = VALIDATOR.getPolicy(address(ACCOUNT));
        if (policy.pendingSwap.active || policy.unconfirmed.active) return;

        uint8 idx = slotSeed % policy.slotCount;
        IHybridAgileValidator.AlgoFamily newFamily =
            _pickValidFamily(idx, familySeed, policy.slotCount, policy.classicalRetired);
        IHybridAgileValidator.SlotConfig memory newSlot = _mintOwnerSlot(newFamily);

        // ~67% owner emergency swaps (exercising UNCONFIRMED -> confirmSwap -> deferred S6), ~33% ALL_ORIGINAL swaps.
        bool byEmergency = (authSeed % 3) != 1;
        if (byEmergency) {
            bytes32 digest =
                _emergDigest(VALIDATOR.actionHashProposeSwap(idx, newSlot, IHybridAgileValidator.AuthKind.EMERGENCY));
            bytes memory sig = _signEcdsa(currentEmergencyPk, digest);
            vm.prank(RELAYER);
            VALIDATOR.proposeSwap(address(ACCOUNT), idx, newSlot, IHybridAgileValidator.AuthKind.EMERGENCY, sig);
        } else if (useSelfCall && _allSlotsActive(policy.slotCount)) {
            vm.prank(address(ACCOUNT));
            VALIDATOR.proposeSwap(address(ACCOUNT), idx, newSlot, IHybridAgileValidator.AuthKind.ALL_ORIGINAL, "");
        } else {
            bytes32 digest = _ownerDigest(
                VALIDATOR.actionHashProposeSwap(idx, newSlot, IHybridAgileValidator.AuthKind.ALL_ORIGINAL)
            );
            bytes memory sigs = _signAllCurrentOwnerSlots(digest, policy.slotCount);
            vm.prank(RELAYER);
            VALIDATOR.proposeSwap(address(ACCOUNT), idx, newSlot, IHybridAgileValidator.AuthKind.ALL_ORIGINAL, sigs);
        }

        ++callsOwnerProposeSwap;
        _syncGhosts();
    }

    function ownerCancelSwap(uint8 seed) external {
        IHybridAgileValidator.PolicyView memory policy = VALIDATOR.getPolicy(address(ACCOUNT));
        if (!policy.pendingSwap.active || policy.unconfirmed.active) return;

        // Always cancel attacker proposals; cancel own legitimate proposals ~12.5% of the time (avoiding 0/1/255 bias).
        bool isOwnProposal = isOwnerSigner[keccak256(policy.pendingSwap.newSlot.signer)];
        if (isOwnProposal && (seed & 7) != 5) return;

        bytes32 digest = _ownerDigest(VALIDATOR.actionHashCancelSwap());
        bytes memory sigs = _signAllCurrentOwnerSlots(digest, policy.slotCount);
        vm.prank(RELAYER);
        VALIDATOR.cancelSwap(address(ACCOUNT), sigs);

        ++callsOwnerCancelSwap;
        _syncGhosts();
    }

    function ownerConfirmSwap() external {
        IHybridAgileValidator.PolicyView memory policy = VALIDATOR.getPolicy(address(ACCOUNT));
        if (!policy.unconfirmed.active) return;

        // Owner NEVER confirms a swap whose newly installed slot belongs to an attacker.
        IHybridAgileValidator.SlotState memory unconfSlot =
            VALIDATOR.getSlot(address(ACCOUNT), policy.unconfirmed.slotIndex);
        if (!isOwnerSigner[keccak256(unconfSlot.config.signer)]) return;

        bytes32 digest = _ownerDigest(VALIDATOR.actionHashConfirmSwap());
        bytes memory sigs = _signAllCurrentOwnerSlots(digest, policy.slotCount);
        vm.prank(RELAYER);
        VALIDATOR.confirmSwap(address(ACCOUNT), sigs);

        ++callsOwnerConfirmSwap;
        _syncGhosts();
    }

    function ownerRevertSwap(uint8 seed) external {
        IHybridAgileValidator.PolicyView memory policy = VALIDATOR.getPolicy(address(ACCOUNT));
        if (!policy.unconfirmed.active) return;

        // Always revert attacker unconfirmed swaps; revert own unconfirmed swaps ~12.5% of the time (avoiding 0/1/255 bias).
        IHybridAgileValidator.SlotState memory unconfSlot =
            VALIDATOR.getSlot(address(ACCOUNT), policy.unconfirmed.slotIndex);
        if (isOwnerSigner[keccak256(unconfSlot.config.signer)] && (seed & 7) != 5) return;

        bytes32 digest = _ownerDigest(VALIDATOR.actionHashRevertSwap());
        bytes memory sigs = _signAllOriginalOwnerSlotsForRevert(
            digest, policy.slotCount, policy.unconfirmed.slotIndex, policy.unconfirmed.previousSlot.signer
        );
        vm.prank(RELAYER);
        VALIDATOR.revertSwap(address(ACCOUNT), sigs);

        ++callsOwnerRevertSwap;
        _syncGhosts();
    }

    function ownerRotateEmergency(uint256 keySeed) external {
        IHybridAgileValidator.PolicyView memory policy = VALIDATOR.getPolicy(address(ACCOUNT));
        if (policy.unconfirmed.active) return;

        (uint256 newPk, bytes memory newEmergSigner) = _mintEmergencyKey(keySeed);
        bytes32 actionHash =
            VALIDATOR.actionHashRotateEmergencyKey(newEmergSigner, IHybridAgileValidator.AlgoFamily.HASH_SLHDSA);
        bytes32 digest = _ownerDigest(actionHash);
        bytes memory sigs = _signAllCurrentOwnerSlots(digest, policy.slotCount);

        vm.prank(RELAYER);
        VALIDATOR.rotateEmergencyKey(
            address(ACCOUNT), newEmergSigner, IHybridAgileValidator.AlgoFamily.HASH_SLHDSA, sigs
        );
        currentEmergencyPk = newPk;

        ++callsOwnerRotateEmergency;
        _syncGhosts();
    }

    /// @notice Proves independent `ownerNonce`/`emergencyNonce`: owner pre-signs a recovery action (`revertSwap` or
    ///         `rotateEmergencyKey`), attacker front-runs with an emergency `freeze`, and owner's pre-signed tx still succeeds.
    function ownerRecoverySurvivesEmergencyFrontRun(uint8 slotSeed, uint256 keySeed) external {
        IHybridAgileValidator.PolicyView memory policy = VALIDATOR.getPolicy(address(ACCOUNT));
        (bool foundActive, uint8 activeIdx) =
            _findSlotWithStatus(slotSeed, policy.slotCount, IHybridAgileValidator.SlotStatus.ACTIVE);
        if (!foundActive) return;

        if (policy.unconfirmed.active) {
            IHybridAgileValidator.SlotState memory unconfSlot =
                VALIDATOR.getSlot(address(ACCOUNT), policy.unconfirmed.slotIndex);
            // Only revert attacker-installed unconfirmed swaps here so legitimate owner swaps aren't starved of confirmSwap.
            if (isOwnerSigner[keccak256(unconfSlot.config.signer)]) return;

            bytes32 revertDigest = _ownerDigest(VALIDATOR.actionHashRevertSwap());
            bytes memory ownerSigs = _signAllOriginalOwnerSlotsForRevert(
                revertDigest, policy.slotCount, policy.unconfirmed.slotIndex, policy.unconfirmed.previousSlot.signer
            );

            // Attacker front-runs with emergency freeze on activeIdx (increments emergencyNonce only).
            bytes32 freezeDigest =
                _emergDigest(VALIDATOR.actionHashFreeze(activeIdx, IHybridAgileValidator.AuthKind.EMERGENCY));
            vm.prank(ATTACKER_EOA);
            VALIDATOR.freeze(
                address(ACCOUNT),
                activeIdx,
                IHybridAgileValidator.AuthKind.EMERGENCY,
                _signEcdsa(currentEmergencyPk, freezeDigest)
            );
            ++callsAttackerFreeze;

            // Owner's pre-signed revertSwap MUST still succeed!
            vm.prank(RELAYER);
            VALIDATOR.revertSwap(address(ACCOUNT), ownerSigs);
            ++callsOwnerRevertSwap;
            ++callsEmergencyFrontRunSurvived;
            _syncGhosts();
            return;
        }

        if ((slotSeed & 1) == 0) {
            // Pre-sign unfreeze(activeIdx) BEFORE attacker front-runs with freeze(activeIdx):
            // freeze increments emergencyNonce only, so pre-signed unfreeze succeeds and restores ACTIVE status.
            bytes32 unfreezeDigest = _ownerDigest(VALIDATOR.actionHashUnfreeze(activeIdx));
            bytes memory unfreezeSigs = _signAllCurrentOwnerSlots(unfreezeDigest, policy.slotCount);

            bytes32 frFreezeDigest =
                _emergDigest(VALIDATOR.actionHashFreeze(activeIdx, IHybridAgileValidator.AuthKind.EMERGENCY));
            vm.prank(ATTACKER_EOA);
            VALIDATOR.freeze(
                address(ACCOUNT),
                activeIdx,
                IHybridAgileValidator.AuthKind.EMERGENCY,
                _signEcdsa(currentEmergencyPk, frFreezeDigest)
            );
            ++callsAttackerFreeze;

            vm.prank(RELAYER);
            VALIDATOR.unfreeze(address(ACCOUNT), activeIdx, unfreezeSigs);
            ++callsOwnerUnfreeze;
            ++callsEmergencyFrontRunSurvived;
            _syncGhosts();
            return;
        }

        (uint256 newPk, bytes memory newEmergSigner) = _mintEmergencyKey(keySeed);
        bytes32 rotDigest = _ownerDigest(
            VALIDATOR.actionHashRotateEmergencyKey(newEmergSigner, IHybridAgileValidator.AlgoFamily.HASH_SLHDSA)
        );
        bytes memory rotSigs = _signAllCurrentOwnerSlots(rotDigest, policy.slotCount);

        // Attacker front-runs with emergency freeze on activeIdx (increments emergencyNonce only).
        bytes32 frFreezeDigest2 =
            _emergDigest(VALIDATOR.actionHashFreeze(activeIdx, IHybridAgileValidator.AuthKind.EMERGENCY));
        vm.prank(ATTACKER_EOA);
        VALIDATOR.freeze(
            address(ACCOUNT),
            activeIdx,
            IHybridAgileValidator.AuthKind.EMERGENCY,
            _signEcdsa(currentEmergencyPk, frFreezeDigest2)
        );
        ++callsAttackerFreeze;

        // Owner's pre-signed rotateEmergencyKey MUST still succeed!
        vm.prank(RELAYER);
        VALIDATOR.rotateEmergencyKey(
            address(ACCOUNT), newEmergSigner, IHybridAgileValidator.AlgoFamily.HASH_SLHDSA, rotSigs
        );
        currentEmergencyPk = newPk;
        ++callsOwnerRotateEmergency;
        ++callsEmergencyFrontRunSurvived;
        _syncGhosts();
    }

    function ownerSetTimelockDelay(uint64 delaySeed) external {
        IHybridAgileValidator.PolicyView memory policy = VALIDATOR.getPolicy(address(ACCOUNT));
        if (policy.unconfirmed.active) return;

        // Safe: bounded to `[1 hours, 30 days]`, well within `uint64` and `MAX_TIMELOCK_DELAY`.
        // forge-lint: disable-next-line(unsafe-typecast)
        uint64 newDelay = uint64(bound(uint256(delaySeed), 1 hours, 30 days));
        bytes32 digest = _ownerDigest(VALIDATOR.actionHashSetTimelockDelay(newDelay));
        bytes memory sigs = _signAllCurrentOwnerSlots(digest, policy.slotCount);

        vm.prank(RELAYER);
        VALIDATOR.setTimelockDelay(address(ACCOUNT), newDelay, sigs);

        ++callsOwnerSetTimelockDelay;
        _syncGhosts();
    }

    function ownerUninstallAndReinstall(uint8 configSeed) external {
        IHybridAgileValidator.PolicyView memory policy = VALIDATOR.getPolicy(address(ACCOUNT));
        // Only an active, non-frozen, non-unconfirmed account can execute module uninstall/reinstall via daily tx.
        if (policy.unconfirmed.active || !_allSlotsActive(policy.slotCount)) return;
        // Throttle when a swap is pending (~12.5% chance, avoiding 0/1/255 bias) so queued swaps mature cleanly.
        if (policy.pendingSwap.active && (configSeed & 7) != 5) return;

        vm.startPrank(address(ACCOUNT));
        ACCOUNT.uninstallModule(FrameConstants.MODULE_TYPE_FRAME_VALIDATOR, address(VALIDATOR), "");
        ACCOUNT.uninstallModule(MODULE_TYPE_VALIDATOR, address(VALIDATOR), "");

        IHybridAgileValidator.PolicyView memory afterUninstall = VALIDATOR.getPolicy(address(ACCOUNT));
        if (ghostClassicalRetired && !afterUninstall.classicalRetired) {
            ghostClassicalReinstallAllowed = true;
        }
        if (afterUninstall.policyEpoch < ghostMaxEpoch) {
            ghostEpochDecreased = true;
        } else {
            ghostMaxEpoch = afterUninstall.policyEpoch;
        }

        // If classical retirement has latched, prove reinstalling a CLASSICAL_ECC config reverts ClassicalRetired (S6).
        if (afterUninstall.classicalRetired) {
            uint256 savedEmergencyPk = currentEmergencyPk;
            IHybridAgileValidator.InitConfig memory forbiddenEccCfg = _buildOwnerInitConfig(0, false);
            currentEmergencyPk = savedEmergencyPk;
            try ACCOUNT.installModule(MODULE_TYPE_VALIDATOR, address(VALIDATOR), abi.encode(forbiddenEccCfg)) {
                ghostClassicalReinstallAllowed = true;
                vm.stopPrank();
                return;
            } catch (bytes memory reason) {
                if (bytes4(reason) != IHybridAgileValidator.ClassicalRetired.selector) {
                    ghostClassicalReinstallAllowed = true;
                    vm.stopPrank();
                    return;
                } else {
                    ++callsS6ReinstallEccBlocked;
                }
            }
        }

        // Reinstall both Type 1 and Type 11 with a valid fresh owner configuration.
        IHybridAgileValidator.InitConfig memory freshCfg =
            _buildOwnerInitConfig(configSeed, afterUninstall.classicalRetired);
        ACCOUNT.installModule(MODULE_TYPE_VALIDATOR, address(VALIDATOR), abi.encode(freshCfg));
        ACCOUNT.installModule(FrameConstants.MODULE_TYPE_FRAME_VALIDATOR, address(VALIDATOR), "");
        vm.stopPrank();

        ++callsOwnerUninstallAndReinstall;
        _syncGhosts();
    }

    // -------------------------------------------------------------------------
    // Permissionless Actions
    // -------------------------------------------------------------------------

    function warpTime(uint256 deltaSeed) external {
        uint256 delta = bound(deltaSeed, 1 hours, 30 days);
        vm.warp(block.timestamp + delta);
        ++callsWarpTime;
        _syncGhosts();
    }

    function executeSwap(bool advancePastTimelock) external {
        IHybridAgileValidator.PolicyView memory policy = VALIDATOR.getPolicy(address(ACCOUNT));
        if (!policy.pendingSwap.active || policy.unconfirmed.active) return;

        // Multi-hour timelocks (>= 1 hours) are unaffected by block timestamp drift.
        // forge-lint: disable-next-line(block-timestamp)
        if (block.timestamp < policy.pendingSwap.executableAfter) {
            // Always verify premature execution before timelock expiry reverts.
            vm.prank(RELAYER);
            try VALIDATOR.executeSwap(address(ACCOUNT)) {
                ghostAttackerBypassedControl = true;
                return;
            } catch {}

            if (!advancePastTimelock) return;
            vm.warp(uint256(policy.pendingSwap.executableAfter));
        }

        vm.prank(RELAYER);
        VALIDATOR.executeSwap(address(ACCOUNT));
        ++callsExecuteSwap;
        _syncGhosts();
    }

    function executeTimelockDelay(bool advancePastTimelock) external {
        IHybridAgileValidator.PolicyView memory policy = VALIDATOR.getPolicy(address(ACCOUNT));
        if (!policy.pendingDelay.active) return;

        // Multi-hour timelocks (>= 1 hours) are unaffected by block timestamp drift.
        // forge-lint: disable-next-line(block-timestamp)
        if (block.timestamp < policy.pendingDelay.executableAfter) {
            vm.prank(RELAYER);
            try VALIDATOR.executeTimelockDelay(address(ACCOUNT)) {
                ghostAttackerBypassedControl = true;
                return;
            } catch {}

            if (!advancePastTimelock) return;
            vm.warp(uint256(policy.pendingDelay.executableAfter));
        }

        vm.prank(RELAYER);
        VALIDATOR.executeTimelockDelay(address(ACCOUNT));
        ++callsExecuteTimelockDelay;
        _syncGhosts();
    }

    // -------------------------------------------------------------------------
    // Adversarial Actions (Attacker holds ONLY emergencyKey + own attacker keys)
    // -------------------------------------------------------------------------

    function attackerFreeze(uint8 slotSeed) external {
        IHybridAgileValidator.PolicyView memory policy = VALIDATOR.getPolicy(address(ACCOUNT));
        (bool found, uint8 idx) =
            _findSlotWithStatus(slotSeed, policy.slotCount, IHybridAgileValidator.SlotStatus.ACTIVE);
        if (!found) return;

        bytes32 digest = _emergDigest(VALIDATOR.actionHashFreeze(idx, IHybridAgileValidator.AuthKind.EMERGENCY));
        bytes memory sig = _signEcdsa(currentEmergencyPk, digest);

        vm.prank(ATTACKER_EOA);
        VALIDATOR.freeze(address(ACCOUNT), idx, IHybridAgileValidator.AuthKind.EMERGENCY, sig);

        ++callsAttackerFreeze;
        _syncGhosts();
    }

    function attackerProposeSwapWithOwnKey(uint8 slotSeed, uint8 familySeed) external {
        IHybridAgileValidator.PolicyView memory policy = VALIDATOR.getPolicy(address(ACCOUNT));
        if (policy.pendingSwap.active) return;

        uint8 idx = slotSeed % policy.slotCount;
        IHybridAgileValidator.AlgoFamily newFamily =
            _pickValidFamily(idx, familySeed, policy.slotCount, policy.classicalRetired);
        IHybridAgileValidator.SlotConfig memory evilSlot = _mintAttackerSlot(newFamily);

        bytes32 digest =
            _emergDigest(VALIDATOR.actionHashProposeSwap(idx, evilSlot, IHybridAgileValidator.AuthKind.EMERGENCY));
        bytes memory sig = _signEcdsa(currentEmergencyPk, digest);

        if (policy.unconfirmed.active) {
            // S3: attacker MUST NOT be able to queue a 2nd swap while an unconfirmed swap exists.
            vm.prank(ATTACKER_EOA);
            try VALIDATOR.proposeSwap(address(ACCOUNT), idx, evilSlot, IHybridAgileValidator.AuthKind.EMERGENCY, sig) {
                ghostAttackerBypassedControl = true;
                return;
            } catch (bytes memory reason) {
                if (bytes4(reason) != IHybridAgileValidator.UnconfirmedSwapExists.selector) {
                    ghostAttackerBypassedControl = true;
                    return;
                } else {
                    ++callsAttackerBlockedSecondSwap;
                }
            }
            _syncGhosts();
            return;
        }

        vm.prank(ATTACKER_EOA);
        VALIDATOR.proposeSwap(address(ACCOUNT), idx, evilSlot, IHybridAgileValidator.AuthKind.EMERGENCY, sig);

        ++callsAttackerProposeSwap;
        _syncGhosts();
    }

    /// @notice Actively probes S2/S6/uniqueness/PQ-EOA/emergency-distinctness/frameVerifier-class rejections with VALID
    ///         signatures and exact custom-error selector assertions so `invariant_S2` and `invariant_S6` are non-vacuous.
    function attackerTryInvalidPolicyProposals(uint8 slotSeed, uint8 probeSeed) external {
        IHybridAgileValidator.PolicyView memory policy = VALIDATOR.getPolicy(address(ACCOUNT));
        if (policy.unconfirmed.active) return;

        uint8 idx = slotSeed % policy.slotCount;
        uint256 probe = policy.pendingSwap.active ? 5 : (probeSeed % 7);

        if (probe == 5) {
            // Rotate emergency key to match an installed slot signer -> exact selector depends on 20-byte EOA vs >20 B PQ signer.
            bytes memory existingSigner = VALIDATOR.getSlot(address(ACCOUNT), idx).config.signer;
            bytes4 expectedRotErr = (existingSigner.length == 20 && address(bytes20(existingSigner)).code.length == 0)
                ? IHybridAgileValidator.PostQuantumEOASignerNotAllowed.selector
                : IHybridAgileValidator.EmergencySignerMatchesSlot.selector;
            bytes32 rotDigest = _ownerDigest(
                VALIDATOR.actionHashRotateEmergencyKey(existingSigner, IHybridAgileValidator.AlgoFamily.HASH_SLHDSA)
            );
            bytes memory ownerSigs = _signAllCurrentOwnerSlots(rotDigest, policy.slotCount);
            vm.prank(RELAYER);
            try VALIDATOR.rotateEmergencyKey(
                address(ACCOUNT), existingSigner, IHybridAgileValidator.AlgoFamily.HASH_SLHDSA, ownerSigs
            ) {
                ghostAttackerBypassedControl = true;
                return;
            } catch (bytes memory reason) {
                if (reason.length < 4 || bytes4(reason) != expectedRotErr) {
                    ghostAttackerBypassedControl = true;
                    return;
                }
                ++callsInvalidPolicyProbesBlocked;
            }
            _syncGhosts();
            return;
        }

        uint8 otherMask = 0;
        for (uint8 j = 0; j < policy.slotCount; ++j) {
            if (j == idx) continue;
            otherMask |= _classBit(VALIDATOR.getSlot(address(ACCOUNT), j).config.family);
        }

        IHybridAgileValidator.SlotConfig memory invalidSlot;
        bytes4 expectedErr;

        if (probe == 0) {
            // S2 violation: match sole assumption class of remaining slots (2x ECC, MLDSA+FALCON, or SLHDSA+LEANSPHINCS).
            if (otherMask == 1) {
                invalidSlot = _mintAttackerSlot(IHybridAgileValidator.AlgoFamily.CLASSICAL_ECC);
                expectedErr = IHybridAgileValidator.InsufficientClassDiversity.selector;
            } else if (otherMask == 2) {
                invalidSlot = _mintAttackerSlot(IHybridAgileValidator.AlgoFamily.LATTICE_FALCON);
                expectedErr = IHybridAgileValidator.InsufficientClassDiversity.selector;
            } else if (otherMask == 4) {
                invalidSlot = _mintAttackerSlot(IHybridAgileValidator.AlgoFamily.HASH_LEANSPHINCS);
                expectedErr = IHybridAgileValidator.InsufficientClassDiversity.selector;
            } else {
                // Multi-class remaining slots: probe DuplicateSigner instead so proposal is guaranteed invalid.
                uint8 otherIdx = (idx + 1) % policy.slotCount;
                invalidSlot = VALIDATOR.getSlot(address(ACCOUNT), otherIdx).config;
                invalidSlot.frameVerifier = address(0);
                invalidSlot.frameKey = bytes32(0);
                expectedErr = IHybridAgileValidator.DuplicateSigner.selector;
            }
        } else if (probe == 1) {
            // DuplicateSigner: copy another installed slot's signer bytes.
            uint8 otherIdx = (idx + 1) % policy.slotCount;
            invalidSlot = VALIDATOR.getSlot(address(ACCOUNT), otherIdx).config;
            invalidSlot.frameVerifier = address(0);
            invalidSlot.frameKey = bytes32(0);
            expectedErr = IHybridAgileValidator.DuplicateSigner.selector;
        } else if (probe == 2) {
            // EmergencySignerMatchesSlot: pick an S2-valid PQ family so validateSlotSet passes and distinctness triggers.
            IHybridAgileValidator.AlgoFamily validFamily = (otherMask == 4)
                ? IHybridAgileValidator.AlgoFamily.LATTICE_MLDSA
                : IHybridAgileValidator.AlgoFamily.HASH_SLHDSA;
            invalidSlot = IHybridAgileValidator.SlotConfig({
                signer: policy.emergencySigner, frameVerifier: address(0), frameKey: bytes32(0), family: validFamily
            });
            expectedErr = IHybridAgileValidator.EmergencySignerMatchesSlot.selector;
        } else if (probe == 3 && policy.classicalRetired) {
            // S6 violation: propose CLASSICAL_ECC after classicalRetired has permanently latched.
            invalidSlot = _mintAttackerSlot(IHybridAgileValidator.AlgoFamily.CLASSICAL_ECC);
            expectedErr = IHybridAgileValidator.ClassicalRetired.selector;
        } else if (probe == 6) {
            // FrameVerifierFamilyMismatch: enshrined SECP256K1_VERIFIER (0x81a1) assigned to a PQ slot.
            invalidSlot = _mintAttackerSlot(IHybridAgileValidator.AlgoFamily.LATTICE_MLDSA);
            invalidSlot.frameVerifier = FrameConstants.SECP256K1_VERIFIER;
            expectedErr = IHybridAgileValidator.FrameVerifierFamilyMismatch.selector;
        } else {
            // PostQuantumEOASignerNotAllowed: bare 20-byte EOA assigned to an S2-valid PQ slot.
            IHybridAgileValidator.AlgoFamily validPqFamily = (otherMask == 2)
                ? IHybridAgileValidator.AlgoFamily.HASH_SLHDSA
                : IHybridAgileValidator.AlgoFamily.LATTICE_MLDSA;
            invalidSlot = IHybridAgileValidator.SlotConfig({
                signer: abi.encodePacked(vm.addr(ATTACKER_PK_BASE + (++nextAttackerNonce))),
                frameVerifier: address(0),
                frameKey: bytes32(0),
                family: validPqFamily
            });
            expectedErr = IHybridAgileValidator.PostQuantumEOASignerNotAllowed.selector;
        }

        bytes32 digest =
            _emergDigest(VALIDATOR.actionHashProposeSwap(idx, invalidSlot, IHybridAgileValidator.AuthKind.EMERGENCY));
        bytes memory sig = _signEcdsa(currentEmergencyPk, digest);

        vm.prank(ATTACKER_EOA);
        try VALIDATOR.proposeSwap(address(ACCOUNT), idx, invalidSlot, IHybridAgileValidator.AuthKind.EMERGENCY, sig) {
            ghostAttackerBypassedControl = true;
            return;
        } catch (bytes memory reason) {
            if (reason.length < 4 || bytes4(reason) != expectedErr) {
                ghostAttackerBypassedControl = true;
                return;
            }
            ++callsInvalidPolicyProbesBlocked;
        }
        _syncGhosts();
    }

    function attackerTryDailyTx(bytes32 opHash, bytes32 erc1271Hash) external {
        IHybridAgileValidator.PolicyView memory policy = VALIDATOR.getPolicy(address(ACCOUNT));

        PackedUserOperation memory op;
        op.sender = address(ACCOUNT);

        bytes32 uopDigest = VALIDATOR.userOpDigest(address(ACCOUNT), opHash);
        op.signature = _signWithAttackerCapabilities(uopDigest, policy.slotCount);

        vm.prank(address(ACCOUNT));
        uint256 resArray = VALIDATOR.validateUserOp(op, opHash);
        if (resArray == ERC4337Utils.SIG_VALIDATION_SUCCESS) {
            ghostAttackerEverAuthorizedDailyTx = true;
        }

        // Also attempt raw emergency signature directly against validateUserOp.
        op.signature = _signEcdsa(currentEmergencyPk, uopDigest);
        vm.prank(address(ACCOUNT));
        uint256 resRaw = VALIDATOR.validateUserOp(op, opHash);
        if (resRaw == ERC4337Utils.SIG_VALIDATION_SUCCESS) {
            ghostAttackerEverAuthorizedDailyTx = true;
        }

        bytes32 digest1271 = VALIDATOR.erc1271Digest(address(ACCOUNT), ATTACKER_EOA, erc1271Hash);
        bytes memory sig1271 = _signWithAttackerCapabilities(digest1271, policy.slotCount);

        vm.prank(address(ACCOUNT));
        bytes4 magicArray = VALIDATOR.isValidSignatureWithSender(ATTACKER_EOA, erc1271Hash, sig1271);
        if (magicArray == ERC1271_MAGIC) {
            ghostAttackerEverAuthorizedDailyTx = true;
        }

        vm.prank(address(ACCOUNT));
        bytes4 magicRaw =
            VALIDATOR.isValidSignatureWithSender(ATTACKER_EOA, erc1271Hash, _signEcdsa(currentEmergencyPk, digest1271));
        if (magicRaw == ERC1271_MAGIC) {
            ghostAttackerEverAuthorizedDailyTx = true;
        }

        ++callsAttackerTryDailyTx;
        _syncGhosts();
    }

    function attackerTryValidateFrame(bytes32 sigHash) external {
        IHybridAgileValidator.PolicyView memory policy = VALIDATOR.getPolicy(address(ACCOUNT));
        _configureFrameTx(policy.slotCount, sigHash, false);

        vm.prank(address(ACCOUNT));
        uint8 mode = VALIDATOR.validateFrame("");
        if (mode != FrameConstants.APPROVE_NONE) {
            ghostAttackerEverAuthorizedFrame = true;
        }

        vm.prank(FrameConstants.ENTRY_POINT);
        try ACCOUNT.verify(abi.encodePacked(address(VALIDATOR))) returns (uint8 approved) {
            if (approved != FrameConstants.APPROVE_NONE || FRAME_ENV.senderApproved()) {
                ghostAttackerEverAuthorizedFrame = true;
            }
        } catch {}

        ++callsAttackerTryValidateFrame;
        _syncGhosts();
    }

    function attackerTryCancelOrUnfreeze(uint8 slotSeed, uint8 actionSeed) external {
        IHybridAgileValidator.PolicyView memory policy = VALIDATOR.getPolicy(address(ACCOUNT));

        if (policy.unconfirmed.active) {
            if ((actionSeed & 1) == 0) {
                bytes32 confirmDigest = _ownerDigest(VALIDATOR.actionHashConfirmSwap());
                bytes memory confirmSigs = _signWithAttackerCapabilities(confirmDigest, policy.slotCount);
                vm.prank(ATTACKER_EOA);
                try VALIDATOR.confirmSwap(address(ACCOUNT), confirmSigs) {
                    ghostAttackerBypassedControl = true;
                    return;
                } catch (bytes memory reason) {
                    if (bytes4(reason) != IHybridAgileValidator.UnauthorizedControlAction.selector) {
                        ghostAttackerBypassedControl = true;
                        return;
                    }
                }
            } else {
                bytes32 revertDigest = _ownerDigest(VALIDATOR.actionHashRevertSwap());
                bytes memory revertSigs = _signWithAttackerCapabilities(revertDigest, policy.slotCount);
                vm.prank(ATTACKER_EOA);
                try VALIDATOR.revertSwap(address(ACCOUNT), revertSigs) {
                    ghostAttackerBypassedControl = true;
                    return;
                } catch (bytes memory reason) {
                    if (bytes4(reason) != IHybridAgileValidator.UnauthorizedControlAction.selector) {
                        ghostAttackerBypassedControl = true;
                        return;
                    }
                }
            }
            ++callsAttackerTryCancelOrUnfreeze;
            _syncGhosts();
            return;
        }

        uint256 branch = actionSeed % 7;

        if (branch == 0 && policy.pendingSwap.active) {
            bytes32 cancelDigest = _ownerDigest(VALIDATOR.actionHashCancelSwap());
            bytes memory cancelSigs = _signWithAttackerCapabilities(cancelDigest, policy.slotCount);
            vm.prank(ATTACKER_EOA);
            try VALIDATOR.cancelSwap(address(ACCOUNT), cancelSigs) {
                ghostAttackerBypassedControl = true;
                return;
            } catch (bytes memory reason) {
                if (bytes4(reason) != IHybridAgileValidator.UnauthorizedControlAction.selector) {
                    ghostAttackerBypassedControl = true;
                    return;
                }
            }
        } else if (branch == 1 && policy.pendingSwap.active) {
            // Proposing a 2nd swap while one is pending MUST revert SwapAlreadyPending.
            uint8 idx = slotSeed % policy.slotCount;
            IHybridAgileValidator.AlgoFamily fam =
                _pickValidFamily(idx, actionSeed, policy.slotCount, policy.classicalRetired);
            IHybridAgileValidator.SlotConfig memory extraSlot = _mintAttackerSlot(fam);
            bytes32 propDigest =
                _emergDigest(VALIDATOR.actionHashProposeSwap(idx, extraSlot, IHybridAgileValidator.AuthKind.EMERGENCY));
            vm.prank(ATTACKER_EOA);
            try VALIDATOR.proposeSwap(
                address(ACCOUNT),
                idx,
                extraSlot,
                IHybridAgileValidator.AuthKind.EMERGENCY,
                _signEcdsa(currentEmergencyPk, propDigest)
            ) {
                ghostAttackerBypassedControl = true;
                return;
            } catch (bytes memory reason) {
                if (bytes4(reason) != IHybridAgileValidator.SwapAlreadyPending.selector) {
                    ghostAttackerBypassedControl = true;
                    return;
                }
            }
        } else if (branch == 2) {
            (bool foundFrozen, uint8 frozenIdx) =
                _findSlotWithStatus(slotSeed, policy.slotCount, IHybridAgileValidator.SlotStatus.FROZEN);
            if (foundFrozen) {
                bytes32 unfreezeDigest = _ownerDigest(VALIDATOR.actionHashUnfreeze(frozenIdx));
                bytes memory unfreezeSigs = _signWithAttackerCapabilities(unfreezeDigest, policy.slotCount);
                vm.prank(ATTACKER_EOA);
                try VALIDATOR.unfreeze(address(ACCOUNT), frozenIdx, unfreezeSigs) {
                    ghostAttackerBypassedControl = true;
                    return;
                } catch (bytes memory reason) {
                    if (bytes4(reason) != IHybridAgileValidator.UnauthorizedControlAction.selector) {
                        ghostAttackerBypassedControl = true;
                        return;
                    }
                }
            } else {
                _probeAttackerRotateEmergency(policy.slotCount, actionSeed);
            }
        } else if (branch == 3) {
            _probeAttackerRotateEmergency(policy.slotCount, actionSeed);
        } else if (branch == 4) {
            bytes32 delayDigest = _ownerDigest(VALIDATOR.actionHashSetTimelockDelay(2 hours));
            bytes memory delaySigs = _signWithAttackerCapabilities(delayDigest, policy.slotCount);
            vm.prank(ATTACKER_EOA);
            try VALIDATOR.setTimelockDelay(address(ACCOUNT), 2 hours, delaySigs) {
                ghostAttackerBypassedControl = true;
                return;
            } catch (bytes memory reason) {
                if (bytes4(reason) != IHybridAgileValidator.UnauthorizedControlAction.selector) {
                    ghostAttackerBypassedControl = true;
                    return;
                }
            }
        } else if (branch == 5 && !policy.pendingSwap.active) {
            uint8 idx = slotSeed % policy.slotCount;
            IHybridAgileValidator.AlgoFamily fam =
                _pickValidFamily(idx, actionSeed, policy.slotCount, policy.classicalRetired);
            IHybridAgileValidator.SlotConfig memory evilSlot = _mintAttackerSlot(fam);
            bytes32 propAllDigest = _ownerDigest(
                VALIDATOR.actionHashProposeSwap(idx, evilSlot, IHybridAgileValidator.AuthKind.ALL_ORIGINAL)
            );
            bytes memory evilSigs = _signWithAttackerCapabilities(propAllDigest, policy.slotCount);
            vm.prank(ATTACKER_EOA);
            try VALIDATOR.proposeSwap(
                address(ACCOUNT), idx, evilSlot, IHybridAgileValidator.AuthKind.ALL_ORIGINAL, evilSigs
            ) {
                ghostAttackerBypassedControl = true;
                return;
            } catch (bytes memory reason) {
                if (bytes4(reason) != IHybridAgileValidator.UnauthorizedControlAction.selector) {
                    ghostAttackerBypassedControl = true;
                    return;
                }
            }
        } else {
            (bool foundActive, uint8 activeIdx) =
                _findSlotWithStatus(slotSeed, policy.slotCount, IHybridAgileValidator.SlotStatus.ACTIVE);
            if (foundActive) {
                bytes32 freezeAllDigest =
                    _ownerDigest(VALIDATOR.actionHashFreeze(activeIdx, IHybridAgileValidator.AuthKind.ALL_ORIGINAL));
                bytes memory evilSigs = _signWithAttackerCapabilities(freezeAllDigest, policy.slotCount);
                vm.prank(ATTACKER_EOA);
                try VALIDATOR.freeze(
                    address(ACCOUNT), activeIdx, IHybridAgileValidator.AuthKind.ALL_ORIGINAL, evilSigs
                ) {
                    ghostAttackerBypassedControl = true;
                    return;
                } catch (bytes memory reason) {
                    if (bytes4(reason) != IHybridAgileValidator.UnauthorizedControlAction.selector) {
                        ghostAttackerBypassedControl = true;
                        return;
                    }
                }
            } else {
                _probeAttackerRotateEmergency(policy.slotCount, actionSeed);
            }
        }

        ++callsAttackerTryCancelOrUnfreeze;
        _syncGhosts();
    }

    function _probeAttackerRotateEmergency(uint8 slotCount, uint8 salt) internal {
        (, bytes memory evilEmerg) = _mintEmergencyKey(uint256(salt) + 999);
        bytes32 rotDigest = _ownerDigest(
            VALIDATOR.actionHashRotateEmergencyKey(evilEmerg, IHybridAgileValidator.AlgoFamily.HASH_SLHDSA)
        );
        bytes memory evilSigs = _signWithAttackerCapabilities(rotDigest, slotCount);
        vm.prank(ATTACKER_EOA);
        try VALIDATOR.rotateEmergencyKey(
            address(ACCOUNT), evilEmerg, IHybridAgileValidator.AlgoFamily.HASH_SLHDSA, evilSigs
        ) {
            ghostAttackerBypassedControl = true;
        } catch (bytes memory reason) {
            if (bytes4(reason) != IHybridAgileValidator.UnauthorizedControlAction.selector) {
                ghostAttackerBypassedControl = true;
            }
        }
    }

    function _emergDigest(bytes32 actionHash) internal view returns (bytes32) {
        return VALIDATOR.controlDigest(address(ACCOUNT), IHybridAgileValidator.AuthKind.EMERGENCY, actionHash);
    }

    function _ownerDigest(bytes32 actionHash) internal view returns (bytes32) {
        return VALIDATOR.controlDigest(address(ACCOUNT), IHybridAgileValidator.AuthKind.ALL_ORIGINAL, actionHash);
    }

    // -------------------------------------------------------------------------
    // Verification Helpers (excluded from fuzz targetSelector)
    // -------------------------------------------------------------------------

    /// @notice Signs `digest` validly with EVERY currently installed slot key (owner OR attacker-installed),
    ///         enabling the strongest possible S1 check when any slot is FROZEN or UNCONFIRMED.
    function signAllCurrentSlotsValidly(bytes32 digest) external view returns (bytes memory) {
        uint8 slotCount = VALIDATOR.getPolicy(address(ACCOUNT)).slotCount;
        bytes[] memory sigs = new bytes[](slotCount);
        for (uint8 i = 0; i < slotCount; ++i) {
            bytes32 signerHash = keccak256(VALIDATOR.getSlot(address(ACCOUNT), i).config.signer);
            uint256 pk = isOwnerSigner[signerHash] ? ownerPks[signerHash] : attackerPks[signerHash];
            sigs[i] = _signEcdsa(pk, digest);
        }
        return abi.encode(sigs);
    }

    /// @notice Configures `FRAME_ENV` with a valid 4-frame tx and registers proof claims for ALL current slots
    ///         (S1 and positive liveness probe), returning `(validateFrameMode, verifySucceeded, verifyApprovedMode)`.
    function probeFrameWithAllClaims(bytes32 sigHash)
        external
        returns (uint8 frameMode, bool verifySucceeded, uint8 verifyApprovedMode)
    {
        uint8 slotCount = VALIDATOR.getPolicy(address(ACCOUNT)).slotCount;
        _configureFrameTx(slotCount, sigHash, true);

        vm.prank(address(ACCOUNT));
        frameMode = VALIDATOR.validateFrame("");

        vm.prank(FrameConstants.ENTRY_POINT);
        try ACCOUNT.verify(abi.encodePacked(address(VALIDATOR))) returns (uint8 approved) {
            verifySucceeded = true;
            verifyApprovedMode = approved;
        } catch {
            verifySucceeded = false;
            verifyApprovedMode = FrameConstants.APPROVE_NONE;
        }
    }

    // -------------------------------------------------------------------------
    // Internal Helpers
    // -------------------------------------------------------------------------

    function _syncGhosts() internal {
        IHybridAgileValidator.PolicyView memory policy = VALIDATOR.getPolicy(address(ACCOUNT));

        if (policy.classicalRetired) {
            ghostClassicalRetired = true;
        }
        if (policy.policyEpoch < ghostMaxEpoch) {
            ghostEpochDecreased = true;
        } else {
            ghostMaxEpoch = policy.policyEpoch;
        }

        if (policy.slotCount < 2) {
            ghostOwnerSlotsStillPresent = false;
            return;
        }

        uint256 ownerSlots = 0;
        for (uint8 i = 0; i < policy.slotCount; ++i) {
            IHybridAgileValidator.SlotState memory st = VALIDATOR.getSlot(address(ACCOUNT), i);
            bytes32 signerHash = keccak256(st.config.signer);
            if (isOwnerSigner[signerHash]) {
                ++ownerSlots;
            } else {
                bool validUnconf = policy.unconfirmed.active && i == policy.unconfirmed.slotIndex
                    && st.status == IHybridAgileValidator.SlotStatus.UNCONFIRMED
                    && isOwnerSigner[keccak256(policy.unconfirmed.previousSlot.signer)];
                if (!validUnconf) {
                    ghostOwnerSlotsStillPresent = false;
                }
            }
        }
        if (ownerSlots == 0) {
            ghostOwnerSlotsStillPresent = false;
        }
    }

    function _allSlotsActive(uint8 slotCount) internal view returns (bool) {
        for (uint8 i = 0; i < slotCount; ++i) {
            if (VALIDATOR.getSlot(address(ACCOUNT), i).status != IHybridAgileValidator.SlotStatus.ACTIVE) {
                return false;
            }
        }
        return true;
    }

    function _findSlotWithStatus(uint8 seed, uint8 slotCount, IHybridAgileValidator.SlotStatus target)
        internal
        view
        returns (bool found, uint8 idx)
    {
        for (uint8 k = 0; k < slotCount; ++k) {
            // Safe: `slotCount <= MAX_SLOTS (4)`, so modulo result fits in `uint8`.
            // forge-lint: disable-next-line(unsafe-typecast)
            uint8 candidate = uint8((uint256(seed) + k) % slotCount);
            if (VALIDATOR.getSlot(address(ACCOUNT), candidate).status == target) {
                return (true, candidate);
            }
        }
        return (false, 0);
    }

    function _classBit(IHybridAgileValidator.AlgoFamily family) internal pure returns (uint8) {
        IHybridAgileValidator.AssumptionClass cls = HybridPolicyLib.assumptionClass(family);
        if (cls == IHybridAgileValidator.AssumptionClass.ECC) return 1;
        if (cls == IHybridAgileValidator.AssumptionClass.LATTICE) return 2;
        if (cls == IHybridAgileValidator.AssumptionClass.HASH) return 4;
        return 0;
    }

    function _pickValidFamily(uint8 targetIdx, uint8 familySeed, uint8 slotCount, bool classicalRetired)
        internal
        view
        returns (IHybridAgileValidator.AlgoFamily)
    {
        uint8 otherMask = 0;
        for (uint8 j = 0; j < slotCount; ++j) {
            if (j == targetIdx) continue;
            otherMask |= _classBit(VALIDATOR.getSlot(address(ACCOUNT), j).config.family);
        }

        IHybridAgileValidator.AlgoFamily[5] memory families = [
            IHybridAgileValidator.AlgoFamily.CLASSICAL_ECC,
            IHybridAgileValidator.AlgoFamily.LATTICE_MLDSA,
            IHybridAgileValidator.AlgoFamily.LATTICE_FALCON,
            IHybridAgileValidator.AlgoFamily.HASH_LEANSPHINCS,
            IHybridAgileValidator.AlgoFamily.HASH_SLHDSA
        ];

        for (uint8 k = 0; k < 5; ++k) {
            IHybridAgileValidator.AlgoFamily cand = families[(uint256(familySeed) + k) % 5];
            if (cand == IHybridAgileValidator.AlgoFamily.CLASSICAL_ECC && classicalRetired) {
                continue;
            }
            uint8 candMask = otherMask | _classBit(cand);
            uint8 distinct = (candMask & 1) + ((candMask >> 1) & 1) + ((candMask >> 2) & 1);
            bool hasPq = (candMask & 6) != 0;
            if (distinct >= 2 && hasPq) {
                return cand;
            }
        }

        // Unreachable for any valid slotCount >= 2; fallback keeps LATTICE+HASH valid.
        return IHybridAgileValidator.AlgoFamily.HASH_SLHDSA;
    }

    function _mintOwnerSlot(IHybridAgileValidator.AlgoFamily family)
        internal
        returns (IHybridAgileValidator.SlotConfig memory slot)
    {
        uint256 n = ++nextOwnerNonce;
        uint256 pk = OWNER_PK_BASE + n;
        slot = _buildSlotForPk(pk, family, "owner", n);
        bytes32 signerHash = keccak256(slot.signer);
        ownerPks[signerHash] = pk;
        isOwnerSigner[signerHash] = true;
    }

    function _mintAttackerSlot(IHybridAgileValidator.AlgoFamily family)
        internal
        returns (IHybridAgileValidator.SlotConfig memory slot)
    {
        uint256 n = ++nextAttackerNonce;
        uint256 pk = ATTACKER_PK_BASE + n;
        slot = _buildSlotForPk(pk, family, "attacker", n);
        bytes32 signerHash = keccak256(slot.signer);
        attackerPks[signerHash] = pk;
        isAttackerSigner[signerHash] = true;
    }

    function _mintEmergencyKey(uint256 salt) internal returns (uint256 pk, bytes memory signer) {
        uint256 n = ++nextEmergencyNonce;
        pk = EMERGENCY_PK_BASE + n;
        address addr = vm.addr(pk);
        bytes12 tag = bytes12(keccak256(abi.encode("emerg", n, salt)));
        signer = abi.encodePacked(address(MOCK_VERIFIER), addr, tag);
    }

    function _buildSlotForPk(uint256 pk, IHybridAgileValidator.AlgoFamily family, string memory label, uint256 nonce)
        internal
        view
        returns (IHybridAgileValidator.SlotConfig memory)
    {
        address addr = vm.addr(pk);
        IHybridAgileValidator.AssumptionClass cls = HybridPolicyLib.assumptionClass(family);
        if (cls == IHybridAgileValidator.AssumptionClass.ECC) {
            return IHybridAgileValidator.SlotConfig({
                signer: abi.encodePacked(addr),
                frameVerifier: FrameConstants.SECP256K1_VERIFIER,
                frameKey: bytes32(uint256(uint160(addr))),
                family: family
            });
        }
        bytes12 tag = bytes12(keccak256(abi.encode(label, uint8(family), nonce)));
        address frameVerifier = (cls == IHybridAgileValidator.AssumptionClass.LATTICE)
            ? LATTICE_FRAME_VERIFIER
            : FrameConstants.LEANSPHINCS_VERIFIER;
        return IHybridAgileValidator.SlotConfig({
            signer: abi.encodePacked(address(MOCK_VERIFIER), addr, tag),
            frameVerifier: frameVerifier,
            frameKey: keccak256(abi.encode(label, uint8(family), nonce, addr)),
            family: family
        });
    }

    function _buildOwnerInitConfig(uint8 configSeed, bool classicalRetired)
        internal
        returns (IHybridAgileValidator.InitConfig memory)
    {
        uint256 mode = configSeed % 4;
        IHybridAgileValidator.SlotConfig[] memory slots;

        if (classicalRetired) {
            if (mode == 0) {
                slots = new IHybridAgileValidator.SlotConfig[](2);
                slots[0] = _mintOwnerSlot(IHybridAgileValidator.AlgoFamily.LATTICE_MLDSA);
                slots[1] = _mintOwnerSlot(IHybridAgileValidator.AlgoFamily.HASH_SLHDSA);
            } else if (mode == 1) {
                slots = new IHybridAgileValidator.SlotConfig[](2);
                slots[0] = _mintOwnerSlot(IHybridAgileValidator.AlgoFamily.LATTICE_FALCON);
                slots[1] = _mintOwnerSlot(IHybridAgileValidator.AlgoFamily.HASH_LEANSPHINCS);
            } else if (mode == 2) {
                slots = new IHybridAgileValidator.SlotConfig[](3);
                slots[0] = _mintOwnerSlot(IHybridAgileValidator.AlgoFamily.LATTICE_MLDSA);
                slots[1] = _mintOwnerSlot(IHybridAgileValidator.AlgoFamily.LATTICE_FALCON);
                slots[2] = _mintOwnerSlot(IHybridAgileValidator.AlgoFamily.HASH_SLHDSA);
            } else {
                slots = new IHybridAgileValidator.SlotConfig[](4);
                slots[0] = _mintOwnerSlot(IHybridAgileValidator.AlgoFamily.LATTICE_MLDSA);
                slots[1] = _mintOwnerSlot(IHybridAgileValidator.AlgoFamily.LATTICE_FALCON);
                slots[2] = _mintOwnerSlot(IHybridAgileValidator.AlgoFamily.HASH_LEANSPHINCS);
                slots[3] = _mintOwnerSlot(IHybridAgileValidator.AlgoFamily.HASH_SLHDSA);
            }
        } else if (mode == 0) {
            slots = new IHybridAgileValidator.SlotConfig[](2);
            slots[0] = _mintOwnerSlot(IHybridAgileValidator.AlgoFamily.CLASSICAL_ECC);
            slots[1] = _mintOwnerSlot(IHybridAgileValidator.AlgoFamily.LATTICE_MLDSA);
        } else if (mode == 1) {
            slots = new IHybridAgileValidator.SlotConfig[](2);
            slots[0] = _mintOwnerSlot(IHybridAgileValidator.AlgoFamily.CLASSICAL_ECC);
            slots[1] = _mintOwnerSlot(IHybridAgileValidator.AlgoFamily.HASH_LEANSPHINCS);
        } else if (mode == 2) {
            slots = new IHybridAgileValidator.SlotConfig[](3);
            slots[0] = _mintOwnerSlot(IHybridAgileValidator.AlgoFamily.CLASSICAL_ECC);
            slots[1] = _mintOwnerSlot(IHybridAgileValidator.AlgoFamily.LATTICE_MLDSA);
            slots[2] = _mintOwnerSlot(IHybridAgileValidator.AlgoFamily.HASH_SLHDSA);
        } else {
            slots = new IHybridAgileValidator.SlotConfig[](2);
            slots[0] = _mintOwnerSlot(IHybridAgileValidator.AlgoFamily.LATTICE_MLDSA);
            slots[1] = _mintOwnerSlot(IHybridAgileValidator.AlgoFamily.HASH_SLHDSA);
        }

        (uint256 emergPk, bytes memory emergSigner) = _mintEmergencyKey(configSeed);
        currentEmergencyPk = emergPk;

        return IHybridAgileValidator.InitConfig({
            slots: slots,
            emergencySigner: emergSigner,
            emergencyFamily: IHybridAgileValidator.AlgoFamily.HASH_SLHDSA,
            timelockDelay: 48 hours
        });
    }

    function _signEcdsa(uint256 pk, bytes32 digest) internal pure returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(pk, digest);
        return abi.encodePacked(r, s, v);
    }

    function _signAllCurrentOwnerSlots(bytes32 digest, uint8 slotCount) internal view returns (bytes memory) {
        bytes[] memory sigs = new bytes[](slotCount);
        for (uint8 i = 0; i < slotCount; ++i) {
            bytes32 signerHash = keccak256(VALIDATOR.getSlot(address(ACCOUNT), i).config.signer);
            sigs[i] = _signEcdsa(ownerPks[signerHash], digest);
        }
        return abi.encode(sigs);
    }

    function _signAllOriginalOwnerSlotsForRevert(
        bytes32 digest,
        uint8 slotCount,
        uint8 unconfIdx,
        bytes memory prevSigner
    ) internal view returns (bytes memory) {
        bytes[] memory sigs = new bytes[](slotCount);
        for (uint8 i = 0; i < slotCount; ++i) {
            bytes32 signerHash = (i == unconfIdx)
                ? keccak256(prevSigner)
                : keccak256(VALIDATOR.getSlot(address(ACCOUNT), i).config.signer);
            sigs[i] = _signEcdsa(ownerPks[signerHash], digest);
        }
        return abi.encode(sigs);
    }

    function _signWithAttackerCapabilities(bytes32 digest, uint8 slotCount) internal view returns (bytes memory) {
        bytes[] memory sigs = new bytes[](slotCount);
        for (uint8 i = 0; i < slotCount; ++i) {
            bytes32 signerHash = keccak256(VALIDATOR.getSlot(address(ACCOUNT), i).config.signer);
            // Attacker can sign with its own installed slot key (if any), else only has `currentEmergencyPk`.
            uint256 pk = isAttackerSigner[signerHash] ? attackerPks[signerHash] : currentEmergencyPk;
            sigs[i] = _signEcdsa(pk, digest);
        }
        return abi.encode(sigs);
    }

    function _configureFrameTx(uint8 slotCount, bytes32 sigHash, bool addAllClaims) internal {
        FRAME_ENV.clearClaims();

        uint256 frameCount = uint256(slotCount) + 2;
        MockFrameEnv.FrameDesc[] memory frames = new MockFrameEnv.FrameDesc[](frameCount);
        for (uint8 i = 0; i < slotCount; ++i) {
            IHybridAgileValidator.SlotState memory st = VALIDATOR.getSlot(address(ACCOUNT), i);
            frames[i] = MockFrameEnv.FrameDesc({
                mode: FrameConstants.FRAME_MODE_PROOF,
                flags: 0,
                target: st.config.frameVerifier,
                value: 0,
                dataLength: 128,
                status: 1
            });
            if (addAllClaims || isAttackerSigner[keccak256(st.config.signer)]) {
                FRAME_ENV.addClaim(st.config.frameVerifier, st.config.frameKey, sigHash);
            }
        }

        // Attacker also registers an emergency-derived dummy claim to ensure emergency claims never satisfy slots.
        if (!addAllClaims) {
            FRAME_ENV.addClaim(
                FrameConstants.LEANSPHINCS_VERIFIER, keccak256(abi.encode("emerg-claim", currentEmergencyPk)), sigHash
            );
        }

        frames[slotCount] = MockFrameEnv.FrameDesc({
            mode: FrameConstants.FRAME_MODE_VERIFY,
            flags: FrameConstants.APPROVE_EXECUTION_AND_PAYMENT,
            target: address(0),
            value: 0,
            dataLength: 20,
            status: 0
        });
        frames[slotCount + 1] = MockFrameEnv.FrameDesc({
            mode: FrameConstants.FRAME_MODE_SENDER, flags: 0, target: address(0), value: 0, dataLength: 64, status: 0
        });

        FRAME_ENV.setFrames(frames);
        FRAME_ENV.setTxContext(address(ACCOUNT), sigHash, slotCount);
    }
}

/// @title HybridAgileInvariantTest
/// @notice Stateful invariant fuzzing suite (256 runs x 64 depth) proving S1, S2, S3 (attacker holding
///         ONLY the emergency key), S6 (permanent classical retirement even across uninstall/reinstall),
///         and monotonic `policyEpoch` across arbitrary owner, permissionless, and adversarial sequences.
contract HybridAgileInvariantTest is Test {
    bytes4 internal constant ERC1271_MAGIC = IERC1271.isValidSignature.selector;
    bytes4 internal constant ERC1271_INVALID = bytes4(0xffffffff);
    bytes32 internal constant PROBE_OP_HASH = keccak256("invariant-s1-userop");
    bytes32 internal constant PROBE_1271_HASH = keccak256("invariant-s1-erc1271");
    bytes32 internal constant PROBE_FRAME_SIGHASH = keccak256("invariant-s1-frame");
    address internal constant PROBE_DAPP = address(0x2222222222222222222222222222222222222222);

    MockFrameEnv internal frameEnv;
    MockERC7913Verifier internal mockVerifier;
    InvariantLatticeFrameVerifier internal latticeFrameVerifier;
    HybridAgileValidator internal validator;
    ReferenceFrameAccount internal account;
    HybridAgileHandler internal handler;

    function setUp() public {
        vm.warp(1_700_000_000);

        frameEnv = new MockFrameEnv();
        mockVerifier = new MockERC7913Verifier();
        latticeFrameVerifier = new InvariantLatticeFrameVerifier();
        validator = new HybridAgileValidator(address(frameEnv));
        account = new ReferenceFrameAccount(address(frameEnv), false, address(0));

        handler = new HybridAgileHandler(frameEnv, mockVerifier, address(latticeFrameVerifier), validator, account);

        // Sanity check: confirm all 4 daily validation paths succeed on the initial ACTIVE slot set.
        _assertDailyPaths(false);

        bytes4[] memory selectors = new bytes4[](19);
        selectors[0] = HybridAgileHandler.ownerFreeze.selector;
        selectors[1] = HybridAgileHandler.ownerUnfreeze.selector;
        selectors[2] = HybridAgileHandler.ownerProposeSwap.selector;
        selectors[3] = HybridAgileHandler.ownerCancelSwap.selector;
        selectors[4] = HybridAgileHandler.ownerConfirmSwap.selector;
        selectors[5] = HybridAgileHandler.ownerRevertSwap.selector;
        selectors[6] = HybridAgileHandler.ownerRotateEmergency.selector;
        selectors[7] = HybridAgileHandler.ownerRecoverySurvivesEmergencyFrontRun.selector;
        selectors[8] = HybridAgileHandler.ownerSetTimelockDelay.selector;
        selectors[9] = HybridAgileHandler.ownerUninstallAndReinstall.selector;
        selectors[10] = HybridAgileHandler.warpTime.selector;
        selectors[11] = HybridAgileHandler.executeSwap.selector;
        selectors[12] = HybridAgileHandler.executeTimelockDelay.selector;
        selectors[13] = HybridAgileHandler.attackerFreeze.selector;
        selectors[14] = HybridAgileHandler.attackerProposeSwapWithOwnKey.selector;
        selectors[15] = HybridAgileHandler.attackerTryInvalidPolicyProposals.selector;
        selectors[16] = HybridAgileHandler.attackerTryDailyTx.selector;
        selectors[17] = HybridAgileHandler.attackerTryValidateFrame.selector;
        selectors[18] = HybridAgileHandler.attackerTryCancelOrUnfreeze.selector;

        targetContract(address(handler));
        targetSelector(FuzzSelector({addr: address(handler), selectors: selectors}));
    }

    /// @notice S1 + Positive Liveness: Whenever any required slot is FROZEN or UNCONFIRMED, all 4 daily
    ///         validation paths (`validateUserOp`, `isValidSignatureWithSender`, `validateFrame`, and
    ///         `ReferenceFrameAccount.verify`) MUST fail even with valid signatures/claims from all slots.
    ///         Conversely, whenever all slots are ACTIVE, all 4 daily validation paths MUST succeed.
    /// forge-config: default.invariant.runs = 256
    /// forge-config: default.invariant.depth = 64
    function invariant_S1_noDailyTxWhenFrozenOrUnconfirmed() public {
        IHybridAgileValidator.PolicyView memory policy = validator.getPolicy(address(account));
        bool hasNonActive = false;
        for (uint8 i = 0; i < policy.slotCount; ++i) {
            if (validator.getSlot(address(account), i).status != IHybridAgileValidator.SlotStatus.ACTIVE) {
                hasNonActive = true;
                break;
            }
        }
        _assertDailyPaths(hasNonActive);
    }

    function _assertDailyPaths(bool expectBlocked) internal {
        // 1. ERC-4337 validateUserOp
        PackedUserOperation memory op;
        op.sender = address(account);
        bytes32 uopDigest = validator.userOpDigest(address(account), PROBE_OP_HASH);
        op.signature = handler.signAllCurrentSlotsValidly(uopDigest);
        vm.prank(address(account));
        uint256 uopRes = validator.validateUserOp(op, PROBE_OP_HASH);

        // 2. ERC-1271 isValidSignatureWithSender
        bytes32 digest1271 = validator.erc1271Digest(address(account), PROBE_DAPP, PROBE_1271_HASH);
        bytes memory sig1271 = handler.signAllCurrentSlotsValidly(digest1271);
        vm.prank(address(account));
        bytes4 erc1271Res = validator.isValidSignatureWithSender(PROBE_DAPP, PROBE_1271_HASH, sig1271);

        // 3 & 4. EIP-8141 validateFrame & ReferenceFrameAccount.verify (reverted via snapshot so fuzz state is untouched)
        uint256 snap = vm.snapshotState();
        (uint8 frameMode, bool verifySucceeded, uint8 verifyApprovedMode) =
            handler.probeFrameWithAllClaims(PROBE_FRAME_SIGHASH);
        vm.revertToState(snap);

        if (expectBlocked) {
            assertEq(uopRes, ERC4337Utils.SIG_VALIDATION_FAILED, "S1: validateUserOp succeeded while slot non-ACTIVE");
            assertEq(erc1271Res, ERC1271_INVALID, "S1: ERC-1271 succeeded while slot non-ACTIVE");
            assertEq(frameMode, FrameConstants.APPROVE_NONE, "S1: validateFrame approved while slot non-ACTIVE");
            assertFalse(verifySucceeded, "S1: ReferenceFrameAccount.verify succeeded while slot non-ACTIVE");
        } else {
            assertEq(
                uopRes, ERC4337Utils.SIG_VALIDATION_SUCCESS, "Liveness: validateUserOp failed when all slots ACTIVE"
            );
            assertEq(erc1271Res, ERC1271_MAGIC, "Liveness: ERC-1271 failed when all slots ACTIVE");
            assertEq(
                frameMode,
                FrameConstants.APPROVE_EXECUTION_AND_PAYMENT,
                "Liveness: validateFrame did not approve 0x3 when all slots ACTIVE"
            );
            assertTrue(verifySucceeded, "Liveness: ReferenceFrameAccount.verify reverted when all slots ACTIVE");
            assertEq(
                verifyApprovedMode,
                FrameConstants.APPROVE_EXECUTION_AND_PAYMENT,
                "Liveness: ReferenceFrameAccount.verify did not return 0x3 when all slots ACTIVE"
            );
        }
    }

    /// @notice S2: Installed required slots always satisfy `2 <= slotCount <= 4`, >= 2 distinct assumption
    ///         classes, >= 1 PQ class (LATTICE or HASH), unique signers, unique frame keys, and distinct SLH-DSA emergency key.
    /// forge-config: default.invariant.runs = 256
    /// forge-config: default.invariant.depth = 64
    function invariant_S2_installedSlotsAlwaysCrossClassAndPQ() public view {
        assertTrue(validator.isInitialized(address(account)), "S2: account unexpectedly uninitialized");

        IHybridAgileValidator.PolicyView memory policy = validator.getPolicy(address(account));
        assertGe(policy.slotCount, HybridPolicyLib.MIN_SLOTS, "S2: slotCount < MIN_SLOTS");
        assertLe(policy.slotCount, HybridPolicyLib.MAX_SLOTS, "S2: slotCount > MAX_SLOTS");
        assertEq(
            uint8(policy.emergencyFamily),
            uint8(IHybridAgileValidator.AlgoFamily.HASH_SLHDSA),
            "S2: emergency family not HASH_SLHDSA"
        );
        assertGe(policy.emergencySigner.length, 20, "S2: emergency signer too short");

        _assertInstalledSlotsS2(policy.slotCount, keccak256(policy.emergencySigner));
    }

    function _assertInstalledSlotsS2(uint8 slotCount, bytes32 emergHash) internal view {
        uint8 classMask = 0;
        bytes32[] memory signerHashes = new bytes32[](slotCount);
        address[] memory frameVerifiers = new address[](slotCount);
        bytes32[] memory frameKeys = new bytes32[](slotCount);

        for (uint8 i = 0; i < slotCount; ++i) {
            IHybridAgileValidator.SlotConfig memory cfg = validator.getSlot(address(account), i).config;
            assertTrue(cfg.family != IHybridAgileValidator.AlgoFamily.NONE, "S2: slot family NONE");
            assertGe(cfg.signer.length, 20, "S2: slot signer too short");

            IHybridAgileValidator.AssumptionClass cls = HybridPolicyLib.assumptionClass(cfg.family);
            if (cfg.frameVerifier == FrameConstants.SECP256K1_VERIFIER) {
                assertEq(
                    uint8(cls),
                    uint8(IHybridAgileValidator.AssumptionClass.ECC),
                    "S2: SECP256K1_VERIFIER paired with non-ECC family"
                );
            } else if (cfg.frameVerifier == FrameConstants.LEANSPHINCS_VERIFIER) {
                assertEq(
                    uint8(cls),
                    uint8(IHybridAgileValidator.AssumptionClass.HASH),
                    "S2: LEANSPHINCS_VERIFIER paired with non-HASH family"
                );
            }
            if (cls == IHybridAgileValidator.AssumptionClass.ECC) classMask |= 1;
            else if (cls == IHybridAgileValidator.AssumptionClass.LATTICE) classMask |= 2;
            else if (cls == IHybridAgileValidator.AssumptionClass.HASH) classMask |= 4;

            bytes32 sh = keccak256(cfg.signer);
            assertTrue(sh != emergHash, "S2: emergencySigner matches installed slot signer");
            signerHashes[i] = sh;
            frameVerifiers[i] = cfg.frameVerifier;
            frameKeys[i] = cfg.frameKey;
        }

        for (uint8 i = 0; i < slotCount; ++i) {
            for (uint8 j = 0; j < i; ++j) {
                assertTrue(signerHashes[j] != signerHashes[i], "S2: duplicate slot signer");
                if (frameVerifiers[i] != address(0)) {
                    assertFalse(
                        frameVerifiers[j] == frameVerifiers[i] && frameKeys[j] == frameKeys[i],
                        "S2: duplicate frame key"
                    );
                }
            }
        }

        uint8 distinctClasses = (classMask & 1) + ((classMask >> 1) & 1) + ((classMask >> 2) & 1);
        assertGe(distinctClasses, 2, "S2: fewer than 2 distinct assumption classes");
        assertTrue((classMask & 6) != 0, "S2: no post-quantum assumption class");
    }

    /// @notice S3: An attacker holding ONLY the emergency key (even continuously across rotations) can NEVER
    ///         authorize a daily ERC-4337/ERC-1271 tx, NEVER authorize an EIP-8141 frame tx, NEVER bypass
    ///         control-plane guards, and NEVER replace all owner slots.
    /// forge-config: default.invariant.runs = 256
    /// forge-config: default.invariant.depth = 64
    function invariant_S3_emergencyKeyAloneNeverAuthorizesExecution() public view {
        assertFalse(handler.ghostAttackerEverAuthorizedDailyTx(), "S3: attacker with emergency key authorized daily tx");
        assertFalse(handler.ghostAttackerEverAuthorizedFrame(), "S3: attacker with emergency key authorized frame tx");
        assertFalse(handler.ghostAttackerBypassedControl(), "S3: attacker bypassed control-plane guard");
        assertTrue(handler.ghostOwnerSlotsStillPresent(), "S3: owner slots compromised");

        IHybridAgileValidator.PolicyView memory policy = validator.getPolicy(address(account));
        uint256 nonOwnerSlots = 0;
        for (uint8 i = 0; i < policy.slotCount; ++i) {
            IHybridAgileValidator.SlotState memory st = validator.getSlot(address(account), i);
            if (!handler.isOwnerSigner(keccak256(st.config.signer))) {
                ++nonOwnerSlots;
                assertTrue(policy.unconfirmed.active, "S3: non-owner slot exists without unconfirmed swap");
                assertEq(i, policy.unconfirmed.slotIndex, "S3: non-owner slot is not unconfirmed.slotIndex");
                assertEq(
                    uint8(st.status),
                    uint8(IHybridAgileValidator.SlotStatus.UNCONFIRMED),
                    "S3: attacker slot not UNCONFIRMED"
                );
                assertTrue(
                    handler.isOwnerSigner(keccak256(policy.unconfirmed.previousSlot.signer)),
                    "S3: unconfirmed.previousSlot is not an owner key"
                );
            }
        }
        assertLe(nonOwnerSlots, 1, "S3: more than 1 non-owner slot installed");
    }

    /// @notice S6: Once `classicalRetired` latches to `true`, it NEVER resets to `false` (even across full
    ///         Type 11 + Type 1 uninstall and reinstall), and no `CLASSICAL_ECC` slot can ever exist again.
    /// forge-config: default.invariant.runs = 256
    /// forge-config: default.invariant.depth = 64
    function invariant_S6_classicalRetiredIsPermanentEvenAcrossUninstall() public view {
        assertFalse(handler.ghostClassicalReinstallAllowed(), "S6: ECC reinstall allowed after classical retirement");

        IHybridAgileValidator.PolicyView memory policy = validator.getPolicy(address(account));
        if (handler.ghostClassicalRetired()) {
            assertTrue(policy.classicalRetired, "S6: classicalRetired tombstone was cleared");
            for (uint8 i = 0; i < policy.slotCount; ++i) {
                IHybridAgileValidator.AlgoFamily fam = validator.getSlot(address(account), i).config.family;
                assertTrue(
                    HybridPolicyLib.assumptionClass(fam) != IHybridAgileValidator.AssumptionClass.ECC,
                    "S6: CLASSICAL_ECC slot present after retirement"
                );
            }
        }
    }

    /// @notice Monotonicity: `policyEpoch` NEVER decreases across swaps, reverts, or uninstall/reinstall cycles,
    ///         and `timelockDelay` always respects `[MIN_TIMELOCK_DELAY (1 hours), MAX_TIMELOCK_DELAY (30 days)]`.
    /// forge-config: default.invariant.runs = 256
    /// forge-config: default.invariant.depth = 64
    function invariant_policyEpochNeverDecreases() public view {
        assertFalse(handler.ghostEpochDecreased(), "policyEpoch decreased intra-sequence");

        IHybridAgileValidator.PolicyView memory policy = validator.getPolicy(address(account));
        assertGe(policy.policyEpoch, handler.ghostMaxEpoch(), "policyEpoch below observed maximum");
        assertGe(policy.timelockDelay, HybridPolicyLib.MIN_TIMELOCK_DELAY, "timelockDelay below 1 hour floor");
        assertLe(policy.timelockDelay, HybridPolicyLib.MAX_TIMELOCK_DELAY, "timelockDelay above 30 day cap");
    }

    function afterInvariant() public view {
        IHybridAgileValidator.PolicyView memory policy = validator.getPolicy(address(account));
        console2.log("=== HybridAgileInvariant Action Summary (last run) ===");
        console2.log("finalPolicyEpoch:", policy.policyEpoch);
        console2.log("finalOwnerNonce:", policy.ownerNonce);
        console2.log("finalEmergencyNonce:", policy.emergencyNonce);
        console2.log("ghostClassicalRetired:", handler.ghostClassicalRetired());
        console2.log("ownerFreeze:", handler.callsOwnerFreeze());
        console2.log("ownerUnfreeze:", handler.callsOwnerUnfreeze());
        console2.log("ownerProposeSwap:", handler.callsOwnerProposeSwap());
        console2.log("ownerCancelSwap:", handler.callsOwnerCancelSwap());
        console2.log("ownerConfirmSwap:", handler.callsOwnerConfirmSwap());
        console2.log("ownerRevertSwap:", handler.callsOwnerRevertSwap());
        console2.log("ownerRotateEmergency:", handler.callsOwnerRotateEmergency());
        console2.log("ownerSetTimelockDelay:", handler.callsOwnerSetTimelockDelay());
        console2.log("ownerUninstallAndReinstall:", handler.callsOwnerUninstallAndReinstall());
        console2.log("warpTime:", handler.callsWarpTime());
        console2.log("executeSwap:", handler.callsExecuteSwap());
        console2.log("executeTimelockDelay:", handler.callsExecuteTimelockDelay());
        console2.log("attackerFreeze:", handler.callsAttackerFreeze());
        console2.log("attackerProposeSwap:", handler.callsAttackerProposeSwap());
        console2.log("attackerBlockedSecondSwap:", handler.callsAttackerBlockedSecondSwap());
        console2.log("attackerTryDailyTx:", handler.callsAttackerTryDailyTx());
        console2.log("attackerTryValidateFrame:", handler.callsAttackerTryValidateFrame());
        console2.log("attackerTryCancelOrUnfreeze:", handler.callsAttackerTryCancelOrUnfreeze());
        console2.log("s6ReinstallEccBlocked:", handler.callsS6ReinstallEccBlocked());
        console2.log("invalidPolicyProbesBlocked:", handler.callsInvalidPolicyProbesBlocked());
        console2.log("emergencyFrontRunSurvived:", handler.callsEmergencyFrontRunSurvived());
    }
}
