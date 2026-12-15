// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {
    IERC7579Module,
    IERC7579Validator,
    MODULE_TYPE_VALIDATOR
} from "@openzeppelin/contracts/interfaces/draft-IERC7579.sol";
import {PackedUserOperation} from "@openzeppelin/contracts/interfaces/IERC4337.sol";
import {IERC1271} from "@openzeppelin/contracts/interfaces/IERC1271.sol";
import {IERC7913SignatureVerifier} from "@openzeppelin/contracts/interfaces/IERC7913.sol";
import {ERC4337Utils} from "@openzeppelin/contracts/account/utils/ERC4337Utils.sol";
import {EIP712} from "@openzeppelin/contracts/utils/cryptography/EIP712.sol";
import {SignatureChecker} from "@openzeppelin/contracts/utils/cryptography/SignatureChecker.sol";

import {IHybridAgileValidator} from "../interfaces/IHybridAgileValidator.sol";
import {HybridPolicyLib} from "./HybridPolicyLib.sol";
import {IFrameValidator} from "../interfaces/IERC8286FrameAccount.sol";
import {FrameConstants} from "../frame/FrameConstants.sol";
import {FrameEnvLib} from "../frame/FrameEnvLib.sol";

/// @title HybridAgileValidator
/// @notice Dual-target ERC-7579 (Type 1) and ERC-8286 (Type 11) hybrid post-quantum validator with
///         ERC-7201 per-account storage, ref-counted multi-type lifecycle, permanent retirement/epoch
///         tombstones, non-reverting STATICCALL-isolated verification, and an EIP-712 control plane.
/// @dev Enforces security invariants S1–S10 across ERC-4337/ERC-1271 and EIP-8141/ERC-8286 paths.
contract HybridAgileValidator is IHybridAgileValidator, IERC7579Validator, IFrameValidator, EIP712 {
    // -------------------------------------------------------------------------
    // Constants & Immutables
    // -------------------------------------------------------------------------

    /// @dev Internal authorization modes for `_authorizeControl`.
    uint8 internal constant AUTH_MODE_EMERGENCY = 0;
    uint8 internal constant AUTH_MODE_ALL_ALLOW_SELF = 1;
    uint8 internal constant AUTH_MODE_ALL_EXPLICIT = 2;
    uint8 internal constant AUTH_MODE_REVERT_EXPLICIT = 3;

    /// @dev ERC-1271 failure sentinel returned when signature validation fails.
    bytes4 internal constant ERC1271_INVALID = 0xffffffff;

    /// @notice EIP-712 typehash binding ERC-4337 `validateUserOp` signatures to account, epoch, and `userOpHash` (S8).
    bytes32 public constant USER_OP_AUTH_TYPEHASH =
        keccak256("UserOpAuth(address account,uint64 policyEpoch,bytes32 userOpHash)");

    /// @notice EIP-712 typehash binding ERC-1271 `isValidSignatureWithSender` signatures (S8).
    bytes32 public constant ERC1271_AUTH_TYPEHASH =
        keccak256("ERC1271Auth(address account,uint64 policyEpoch,address sender,bytes32 hash)");

    /// @notice EIP-712 typehash binding control-plane action signatures to account, epoch, authority, nonce, and `actionHash` (S8).
    bytes32 public constant CONTROL_ACTION_TYPEHASH =
        keccak256("ControlAction(address account,uint64 policyEpoch,uint8 authKind,uint64 nonce,bytes32 actionHash)");

    /// @dev Canonical action typehashes pinned for off-chain control-plane signers and deterministic fixtures.
    ///      Exposed externally via the deterministic `actionHash*` pure helpers in `IHybridAgileValidator`.
    bytes32 internal constant ACTION_FREEZE_TYPEHASH = keccak256("Freeze(uint8 slotIndex,uint8 auth)");
    bytes32 internal constant ACTION_UNFREEZE_TYPEHASH = keccak256("Unfreeze(uint8 slotIndex)");
    bytes32 internal constant ACTION_PROPOSE_SWAP_TYPEHASH = keccak256(
        "ProposeSwap(uint8 slotIndex,bytes32 signerHash,address frameVerifier,bytes32 frameKey,uint8 family,uint8 auth)"
    );
    bytes32 internal constant ACTION_CANCEL_SWAP_TYPEHASH = keccak256("CancelSwap()");
    bytes32 internal constant ACTION_CONFIRM_SWAP_TYPEHASH = keccak256("ConfirmSwap()");
    bytes32 internal constant ACTION_REVERT_SWAP_TYPEHASH = keccak256("RevertSwap()");
    bytes32 internal constant ACTION_ROTATE_EMERGENCY_KEY_TYPEHASH =
        keccak256("RotateEmergencyKey(bytes32 signerHash,uint8 family)");
    bytes32 internal constant ACTION_SET_TIMELOCK_DELAY_TYPEHASH = keccak256("SetTimelockDelay(uint64 newDelay)");

    /// @dev ERC-7201 namespaced storage root:
    ///      `keccak256(abi.encode(uint256(keccak256("pq.agile.storage.HybridAgileValidator")) - 1)) & ~bytes32(uint256(0xff))`
    bytes32 internal constant HYBRID_AGILE_VALIDATOR_STORAGE_LOCATION =
        0xe369cb1ded1a3dcfe21f93dd80faba98cb8e6a19fa5e6431f0e095560af7c500;

    /// @notice Immutable `IFrameEnv` contract address isolating EIP-8141 opcode queries.
    address public immutable FRAME_ENV;

    // -------------------------------------------------------------------------
    // ERC-7201 Namespaced Storage
    // -------------------------------------------------------------------------

    /// @dev Per-account validator state and permanent tombstones (`classicalRetired`, `policyEpoch`, `ownerNonce`,
    ///      `emergencyNonce`). Hot validation fields (`installCount`, `policyEpoch`, `ownerNonce`, `emergencyNonce`,
    ///      `classicalRetired`, `emergencyFamily`) pack into a single 27-byte storage slot.
    struct AccountState {
        SlotState[] slots;
        bytes emergencySigner;
        AlgoFamily emergencyFamily;
        bool classicalRetired;
        uint8 installCount;
        uint64 policyEpoch;
        uint64 ownerNonce;
        uint64 emergencyNonce;
        uint64 timelockDelay;
        SwapProposal pendingSwap;
        UnconfirmedSwap unconfirmed;
        PendingDelayChange pendingDelay;
    }

    /// @custom:storage-location erc7201:pq.agile.storage.HybridAgileValidator
    struct HybridAgileValidatorStorage {
        mapping(address account => AccountState) accounts;
    }

    /// @dev Returns a storage pointer to the ERC-7201 namespaced storage struct.
    function _getStorage() internal pure returns (HybridAgileValidatorStorage storage s) {
        assembly ("memory-safe") {
            s.slot := HYBRID_AGILE_VALIDATOR_STORAGE_LOCATION
        }
    }

    // -------------------------------------------------------------------------
    // Constructor
    // -------------------------------------------------------------------------

    /// @param frameEnv_ Deployed `IFrameEnv` address (`MockFrameEnv` in Foundry tests, `FrameEnvReal.yul` on Hegotá).
    constructor(address frameEnv_) EIP712("HybridAgileValidator", "1") {
        if (frameEnv_ == address(0) || frameEnv_.code.length == 0) {
            revert InvalidFrameEnv(frameEnv_);
        }
        FRAME_ENV = frameEnv_;
    }

    // -------------------------------------------------------------------------
    // ERC-7579 / ERC-8286 Module Lifecycle (Review Focus #3)
    // -------------------------------------------------------------------------

    /// @inheritdoc IERC7579Module
    function isModuleType(uint256 moduleTypeId) external pure override returns (bool) {
        return moduleTypeId == MODULE_TYPE_VALIDATOR || moduleTypeId == FrameConstants.MODULE_TYPE_FRAME_VALIDATOR;
    }

    /// @inheritdoc IERC7579Module
    /// @dev Supports dual-type installation (Type 1 + Type 11) via `installCount` ref-counting (capped at 2):
    ///      - First install (`installCount == 0`): requires ABI-encoded `InitConfig`, enforces S2, S6 (against
    ///        any persisted `classicalRetired` tombstone), uniqueness, PQ non-EOA rule, emergency config &
    ///        distinctness from slots, and timelock bounds `[1 hours, 30 days]`. Pure-PQ installs immediately
    ///        latch `classicalRetired = true`.
    ///      - Second install (`installCount == 1`): requires empty `data` and increments `installCount` to 2.
    function onInstall(bytes calldata data) external override {
        AccountState storage acct = _getStorage().accounts[msg.sender];

        if (acct.installCount > 0) {
            if (data.length > 0 || acct.installCount >= 2) {
                revert AlreadyInitialized(msg.sender);
            }
            ++acct.installCount;
            emit ValidatorInstallRefAdded(msg.sender, acct.installCount);
            return;
        }

        if (data.length == 0) {
            revert EmptyInstallData();
        }

        InitConfig memory cfg = abi.decode(data, (InitConfig));
        HybridPolicyLib.validateSlotSet(cfg.slots, acct.classicalRetired);
        HybridPolicyLib.validateEmergencyConfig(cfg.emergencySigner, cfg.emergencyFamily);
        HybridPolicyLib.validateEmergencyDistinctFromSlots(cfg.slots, cfg.emergencySigner);
        _requireNotPqEoa(cfg.emergencySigner, cfg.emergencyFamily);
        uint64 resolvedDelay = HybridPolicyLib.resolveTimelockDelay(cfg.timelockDelay);
        _checkedExecutableAfter(resolvedDelay);

        uint256 slotCount = cfg.slots.length;
        for (uint256 i = 0; i < slotCount; ++i) {
            _requireNotPqEoa(cfg.slots[i].signer, cfg.slots[i].family);
            acct.slots.push(SlotState({config: cfg.slots[i], status: SlotStatus.ACTIVE}));
        }

        acct.emergencySigner = cfg.emergencySigner;
        acct.emergencyFamily = cfg.emergencyFamily;
        acct.timelockDelay = resolvedDelay;
        acct.installCount = 1;

        // Safe: `HybridPolicyLib.validateSlotSet` bounds `slotCount <= MAX_SLOTS (4)`.
        // forge-lint: disable-next-line(unsafe-typecast)
        emit ValidatorInstalled(msg.sender, acct.policyEpoch, uint8(slotCount), resolvedDelay);
        _maybeRetireClassical(acct, msg.sender);
    }

    /// @inheritdoc IERC7579Module
    /// @dev Decrements `installCount`. Only when the final reference is removed (`installCount == 0`) are
    ///      active slots, emergency key, timelock, and pending transitions cleared and `policyEpoch` advanced.
    ///      Permanent tombstones (`classicalRetired`, `policyEpoch`, `ownerNonce`, `emergencyNonce`) are preserved.
    function onUninstall(bytes calldata) external override {
        AccountState storage acct = _getStorage().accounts[msg.sender];

        if (acct.installCount == 0) {
            revert NotInitialized(msg.sender);
        }

        uint8 remaining = acct.installCount - 1;
        acct.installCount = remaining;

        if (remaining > 0) {
            emit ValidatorInstallRefRemoved(msg.sender, remaining);
            return;
        }

        delete acct.slots;
        delete acct.emergencySigner;
        delete acct.emergencyFamily;
        delete acct.timelockDelay;
        delete acct.pendingSwap;
        delete acct.unconfirmed;
        delete acct.pendingDelay;

        ++acct.policyEpoch;
        emit ValidatorUninstalled(msg.sender, acct.policyEpoch);
    }

    // -------------------------------------------------------------------------
    // ERC-4337 & ERC-1271 Validation (S1, S8, S9, S10)
    // -------------------------------------------------------------------------

    /// @inheritdoc IERC7579Validator
    /// @dev Never reverts on malformed signatures, wrong counts, uninitialized accounts, or reverting verifiers (S9).
    ///      Verifies every required slot strictly via `STATICCALL` (S10) against the EIP-712 `UserOpAuth` digest (S8).
    function validateUserOp(PackedUserOperation calldata userOp, bytes32 userOpHash)
        external
        view
        override
        returns (uint256)
    {
        if (userOp.sender != msg.sender) {
            return ERC4337Utils.SIG_VALIDATION_FAILED;
        }

        AccountState storage acct = _getStorage().accounts[msg.sender];
        if (acct.installCount == 0) {
            return ERC4337Utils.SIG_VALIDATION_FAILED;
        }

        bytes32 digest = _userOpDigest(msg.sender, acct.policyEpoch, userOpHash);
        return _verifySlots(acct, digest, userOp.signature, true, false)
            ? ERC4337Utils.SIG_VALIDATION_SUCCESS
            : ERC4337Utils.SIG_VALIDATION_FAILED;
    }

    /// @inheritdoc IERC7579Validator
    /// @dev Never reverts on malformed inputs or reverting verifiers (S9). Verifies every required slot
    ///      strictly via `STATICCALL` (S10) against the EIP-712 `ERC1271Auth` digest (S8).
    function isValidSignatureWithSender(address sender, bytes32 hash, bytes calldata signature)
        external
        view
        override
        returns (bytes4)
    {
        AccountState storage acct = _getStorage().accounts[msg.sender];
        if (acct.installCount == 0) {
            return ERC1271_INVALID;
        }

        bytes32 digest = _erc1271Digest(msg.sender, acct.policyEpoch, sender, hash);
        return _verifySlots(acct, digest, signature, true, false) ? IERC1271.isValidSignature.selector : ERC1271_INVALID;
    }

    // -------------------------------------------------------------------------
    // ERC-8286 Frame Validation (S1, S7, S9, S10)
    // -------------------------------------------------------------------------

    /// @inheritdoc IFrameValidator
    /// @dev Enforces S1 (all slots `ACTIVE`), S7 (`VERIFY` mode and `msg.sender == txSender == resolvedTarget`),
    ///      S8 (exact `TXPARAM_SIG_HASH` claim match), S9 (returns `APPROVE_NONE` without reverting on invalid
    ///      state/input), and S10 (`view` / `STATICCALL` introspection via `FrameEnvLib`).
    function validateFrame(bytes calldata data) external view override returns (uint8 approvalMode) {
        if (data.length > 1) {
            return FrameConstants.APPROVE_NONE;
        }
        if (data.length == 1) {
            uint8 requested = uint8(data[0]);
            if (requested == FrameConstants.APPROVE_NONE || requested > FrameConstants.APPROVE_SCOPE_MASK) {
                return FrameConstants.APPROVE_NONE;
            }
        }

        AccountState storage acct = _getStorage().accounts[msg.sender];
        uint256 slotCount = acct.slots.length;
        if (acct.installCount == 0 || slotCount == 0) {
            return FrameConstants.APPROVE_NONE;
        }

        address frameEnv = FRAME_ENV;
        uint256 callerWord = uint256(uint160(msg.sender));
        if (FrameEnvLib.txParam(frameEnv, FrameConstants.TXPARAM_SENDER) != callerWord) {
            return FrameConstants.APPROVE_NONE;
        }

        uint256 frameIndex = FrameEnvLib.txParam(frameEnv, FrameConstants.TXPARAM_CURRENT_FRAME_INDEX);
        if (
            FrameEnvLib.frameParam(frameEnv, frameIndex, FrameConstants.FRAMEPARAM_MODE)
                    != FrameConstants.FRAME_MODE_VERIFY
                || FrameEnvLib.frameParam(frameEnv, frameIndex, FrameConstants.FRAMEPARAM_RESOLVED_TARGET) != callerWord
        ) {
            return FrameConstants.APPROVE_NONE;
        }

        bytes32 sigHash = bytes32(FrameEnvLib.txParam(frameEnv, FrameConstants.TXPARAM_SIG_HASH));
        for (uint256 i = 0; i < slotCount; ++i) {
            SlotState storage slot = acct.slots[i];
            if (slot.status != SlotStatus.ACTIVE) {
                return FrameConstants.APPROVE_NONE;
            }
            address verifier = slot.config.frameVerifier;
            bytes32 frameKey = slot.config.frameKey;
            if (verifier == address(0) || frameKey == bytes32(0)) {
                return FrameConstants.APPROVE_NONE;
            }
            if (!FrameEnvLib.hasClaim(frameEnv, verifier, frameKey, sigHash)) {
                return FrameConstants.APPROVE_NONE;
            }
        }

        uint256 maskedScope = FrameEnvLib.frameParam(frameEnv, frameIndex, FrameConstants.FRAMEPARAM_ALLOWED_SCOPE)
            & FrameConstants.APPROVE_SCOPE_MASK;
        // Safe: masked to 2-bit `APPROVE_SCOPE_MASK (0x3)` directly above.
        // forge-lint: disable-next-line(unsafe-typecast)
        uint8 scope = uint8(maskedScope);
        if (data.length == 1) {
            scope &= uint8(data[0]);
        }
        return scope;
    }

    // -------------------------------------------------------------------------
    // Crypto-Agility Control Plane State Machine (S3, S4, S5, S6)
    // -------------------------------------------------------------------------

    /// @inheritdoc IHybridAgileValidator
    function freeze(address account, uint8 slotIndex, AuthKind auth, bytes calldata signatures) external override {
        AccountState storage acct = _requireInitialized(account);
        _requireValidSlotIndex(acct, slotIndex);

        SlotStatus st = acct.slots[slotIndex].status;
        if (st == SlotStatus.FROZEN) {
            revert SlotAlreadyFrozen(slotIndex);
        }
        if (st != SlotStatus.ACTIVE) {
            revert SlotNotActive(slotIndex, st);
        }

        uint8 authMode;
        if (auth == AuthKind.EMERGENCY) {
            authMode = AUTH_MODE_EMERGENCY;
        } else {
            if (acct.unconfirmed.active) {
                revert UnconfirmedSwapExists();
            }
            authMode = AUTH_MODE_ALL_ALLOW_SELF;
        }

        _authorizeControl(acct, account, actionHashFreeze(slotIndex, auth), authMode, signatures);

        acct.slots[slotIndex].status = SlotStatus.FROZEN;
        emit SlotFrozen(account, slotIndex, auth);
    }

    /// @inheritdoc IHybridAgileValidator
    function unfreeze(address account, uint8 slotIndex, bytes calldata signatures) external override {
        AccountState storage acct = _requireInitialized(account);
        if (acct.unconfirmed.active) {
            revert UnconfirmedSwapExists();
        }
        _requireValidSlotIndex(acct, slotIndex);
        if (acct.slots[slotIndex].status != SlotStatus.FROZEN) {
            revert SlotNotFrozen(slotIndex);
        }

        _authorizeControl(acct, account, actionHashUnfreeze(slotIndex), AUTH_MODE_ALL_EXPLICIT, signatures);

        acct.slots[slotIndex].status = SlotStatus.ACTIVE;
        emit SlotUnfrozen(account, slotIndex);
    }

    /// @inheritdoc IHybridAgileValidator
    function proposeSwap(
        address account,
        uint8 slotIndex,
        SlotConfig calldata newSlot,
        AuthKind auth,
        bytes calldata signatures
    ) external override {
        AccountState storage acct = _requireInitialized(account);
        if (acct.pendingSwap.active) {
            revert SwapAlreadyPending();
        }
        if (acct.unconfirmed.active) {
            revert UnconfirmedSwapExists();
        }
        _requireValidSlotIndex(acct, slotIndex);

        _buildCandidateAndValidate(acct, slotIndex, newSlot);
        uint64 executableAfter = _checkedExecutableAfter(acct.timelockDelay);

        bool byEmergency = (auth == AuthKind.EMERGENCY);
        _authorizeControl(
            acct,
            account,
            actionHashProposeSwap(slotIndex, newSlot, auth),
            byEmergency ? AUTH_MODE_EMERGENCY : AUTH_MODE_ALL_ALLOW_SELF,
            signatures
        );

        SwapProposal storage p = acct.pendingSwap;
        p.slotIndex = slotIndex;
        p.newSlot = newSlot;
        p.executableAfter = executableAfter;
        p.byEmergency = byEmergency;
        p.active = true;

        emit SwapProposed(account, slotIndex, newSlot.family, executableAfter, byEmergency);
    }

    /// @inheritdoc IHybridAgileValidator
    function cancelSwap(address account, bytes calldata signatures) external override {
        AccountState storage acct = _requireInitialized(account);
        if (!acct.pendingSwap.active) {
            revert NoPendingSwap();
        }
        if (acct.unconfirmed.active) {
            revert UnconfirmedSwapExists();
        }

        _authorizeControl(acct, account, actionHashCancelSwap(), AUTH_MODE_ALL_EXPLICIT, signatures);

        uint8 slotIndex = acct.pendingSwap.slotIndex;
        delete acct.pendingSwap;
        emit SwapCancelled(account, slotIndex);
    }

    /// @inheritdoc IHybridAgileValidator
    function executeSwap(address account) external override {
        AccountState storage acct = _requireInitialized(account);
        SwapProposal storage p = acct.pendingSwap;
        if (!p.active) {
            revert NoPendingSwap();
        }
        if (acct.unconfirmed.active) {
            revert UnconfirmedSwapExists();
        }

        _requireTimelockExpired(p.executableAfter);

        uint8 idx = p.slotIndex;
        bool byEmergency = p.byEmergency;
        AlgoFamily newFamily = p.newSlot.family;

        // Re-validate candidate slot set against current S2/S6/uniqueness/PQ-EOA/emergency-distinctness policy.
        _buildCandidateAndValidate(acct, idx, p.newSlot);

        if (byEmergency) {
            // S3 & Review Focus #2: save previous slot directly in storage before overwriting, defer retirement latch.
            UnconfirmedSwap storage u = acct.unconfirmed;
            u.slotIndex = idx;
            u.previousSlot = acct.slots[idx].config;
            u.active = true;
            acct.slots[idx].status = SlotStatus.UNCONFIRMED;
        }
        // Owner-initiated swaps preserve slot status: ACTIVE stays ACTIVE; FROZEN stays FROZEN until explicit `unfreeze` (S1, S5).

        acct.slots[idx].config = p.newSlot;
        uint64 newEpoch = ++acct.policyEpoch;
        delete acct.pendingSwap;

        if (!byEmergency) {
            _maybeRetireClassical(acct, account);
        }

        emit SwapExecuted(account, idx, newFamily, newEpoch, byEmergency);
    }

    /// @inheritdoc IHybridAgileValidator
    function confirmSwap(address account, bytes calldata signatures) external override {
        AccountState storage acct = _requireInitialized(account);
        if (!acct.unconfirmed.active) {
            revert NoUnconfirmedSwap();
        }

        _authorizeControl(acct, account, actionHashConfirmSwap(), AUTH_MODE_ALL_EXPLICIT, signatures);

        uint8 idx = acct.unconfirmed.slotIndex;
        acct.slots[idx].status = SlotStatus.ACTIVE;
        delete acct.unconfirmed;

        // Review Focus #2: latch permanent S6 retirement only after owner confirms the emergency swap.
        _maybeRetireClassical(acct, account);

        emit SwapConfirmed(account, idx, acct.classicalRetired);
    }

    /// @inheritdoc IHybridAgileValidator
    function revertSwap(address account, bytes calldata signatures) external override {
        AccountState storage acct = _requireInitialized(account);
        if (!acct.unconfirmed.active) {
            revert NoUnconfirmedSwap();
        }

        _authorizeControl(acct, account, actionHashRevertSwap(), AUTH_MODE_REVERT_EXPLICIT, signatures);

        uint8 idx = acct.unconfirmed.slotIndex;
        acct.slots[idx].config = acct.unconfirmed.previousSlot;
        acct.slots[idx].status = SlotStatus.ACTIVE;
        uint64 newEpoch = ++acct.policyEpoch;
        delete acct.unconfirmed;

        emit SwapReverted(account, idx, newEpoch);
    }

    /// @inheritdoc IHybridAgileValidator
    function rotateEmergencyKey(
        address account,
        bytes calldata newEmergencySigner,
        AlgoFamily family,
        bytes calldata signatures
    ) external override {
        AccountState storage acct = _requireInitialized(account);
        if (acct.unconfirmed.active) {
            revert UnconfirmedSwapExists();
        }
        HybridPolicyLib.validateEmergencyConfig(newEmergencySigner, family);
        _requireNotPqEoa(newEmergencySigner, family);

        bytes32 newEmergHash = keccak256(newEmergencySigner);
        uint256 slotCount = acct.slots.length;
        for (uint8 i = 0; i < slotCount; ++i) {
            if (keccak256(acct.slots[i].config.signer) == newEmergHash) {
                // Bounded loop (slotCount <= MAX_SLOTS == 4).
                // forge-lint: disable-next-line(require-revert-in-loop)
                revert EmergencySignerMatchesSlot(i);
            }
        }

        _authorizeControl(
            acct,
            account,
            actionHashRotateEmergencyKey(newEmergencySigner, family),
            AUTH_MODE_ALL_ALLOW_SELF,
            signatures
        );

        acct.emergencySigner = newEmergencySigner;
        acct.emergencyFamily = family;
        emit EmergencyKeyRotated(account, newEmergHash, family);
    }

    /// @inheritdoc IHybridAgileValidator
    function setTimelockDelay(address account, uint64 newDelay, bytes calldata signatures) external override {
        AccountState storage acct = _requireInitialized(account);
        if (acct.unconfirmed.active) {
            revert UnconfirmedSwapExists();
        }
        HybridPolicyLib.validateTimelockDelay(newDelay);

        uint64 oldDelay = acct.timelockDelay;
        uint64 executableAfter = _checkedExecutableAfter(newDelay < oldDelay ? oldDelay : newDelay);

        _authorizeControl(acct, account, actionHashSetTimelockDelay(newDelay), AUTH_MODE_ALL_ALLOW_SELF, signatures);

        if (newDelay >= oldDelay) {
            acct.timelockDelay = newDelay;
            delete acct.pendingDelay;
            emit TimelockDelayUpdated(account, oldDelay, newDelay);
        } else {
            PendingDelayChange storage pd = acct.pendingDelay;
            pd.newDelay = newDelay;
            pd.executableAfter = executableAfter;
            pd.active = true;
            emit TimelockDelayProposed(account, newDelay, executableAfter);
        }
    }

    /// @inheritdoc IHybridAgileValidator
    function executeTimelockDelay(address account) external override {
        AccountState storage acct = _requireInitialized(account);
        PendingDelayChange storage pd = acct.pendingDelay;
        if (!pd.active) {
            revert NoPendingDelayChange();
        }

        _requireTimelockExpired(pd.executableAfter);

        uint64 oldDelay = acct.timelockDelay;
        uint64 newDelay = pd.newDelay;
        acct.timelockDelay = newDelay;
        delete acct.pendingDelay;

        emit TimelockDelayUpdated(account, oldDelay, newDelay);
    }

    // -------------------------------------------------------------------------
    // Digest & View Functions
    // -------------------------------------------------------------------------

    /// @inheritdoc IHybridAgileValidator
    function userOpDigest(address account, bytes32 userOpHash) external view override returns (bytes32) {
        return _userOpDigest(account, _getStorage().accounts[account].policyEpoch, userOpHash);
    }

    /// @inheritdoc IHybridAgileValidator
    function erc1271Digest(address account, address sender, bytes32 hash) external view override returns (bytes32) {
        return _erc1271Digest(account, _getStorage().accounts[account].policyEpoch, sender, hash);
    }

    /// @inheritdoc IHybridAgileValidator
    function controlDigest(address account, AuthKind auth, bytes32 actionHash)
        external
        view
        override
        returns (bytes32)
    {
        return _controlDigest(account, _getStorage().accounts[account], auth, actionHash);
    }

    /// @inheritdoc IHybridAgileValidator
    function domainSeparator() external view override returns (bytes32) {
        return _domainSeparatorV4();
    }

    /// @inheritdoc IHybridAgileValidator
    function getPolicy(address account) external view override returns (PolicyView memory) {
        AccountState storage acct = _getStorage().accounts[account];
        // Safe: `acct.slots.length <= MAX_SLOTS (4)` is enforced on install and never grows.
        // forge-lint: disable-next-line(unsafe-typecast)
        uint8 slotCount = uint8(acct.slots.length);
        return PolicyView({
            policyEpoch: acct.policyEpoch,
            ownerNonce: acct.ownerNonce,
            emergencyNonce: acct.emergencyNonce,
            timelockDelay: acct.timelockDelay,
            classicalRetired: acct.classicalRetired,
            installCount: acct.installCount,
            slotCount: slotCount,
            emergencySigner: acct.emergencySigner,
            emergencyFamily: acct.emergencyFamily,
            pendingSwap: acct.pendingSwap,
            unconfirmed: acct.unconfirmed,
            pendingDelay: acct.pendingDelay
        });
    }

    /// @inheritdoc IHybridAgileValidator
    function getSlot(address account, uint8 index) external view override returns (SlotState memory) {
        AccountState storage acct = _getStorage().accounts[account];
        _requireValidSlotIndex(acct, index);
        return acct.slots[index];
    }

    /// @inheritdoc IHybridAgileValidator
    function isInitialized(address account) external view override returns (bool) {
        return _getStorage().accounts[account].installCount > 0;
    }

    // -------------------------------------------------------------------------
    // Deterministic Action-Hash Helpers
    // -------------------------------------------------------------------------

    /// @inheritdoc IHybridAgileValidator
    function actionHashFreeze(uint8 slotIndex, AuthKind auth) public pure override returns (bytes32) {
        return keccak256(abi.encode(ACTION_FREEZE_TYPEHASH, slotIndex, uint8(auth)));
    }

    /// @inheritdoc IHybridAgileValidator
    function actionHashUnfreeze(uint8 slotIndex) public pure override returns (bytes32) {
        return keccak256(abi.encode(ACTION_UNFREEZE_TYPEHASH, slotIndex));
    }

    /// @inheritdoc IHybridAgileValidator
    function actionHashProposeSwap(uint8 slotIndex, SlotConfig calldata newSlot, AuthKind auth)
        public
        pure
        override
        returns (bytes32)
    {
        return keccak256(
            abi.encode(
                ACTION_PROPOSE_SWAP_TYPEHASH,
                slotIndex,
                keccak256(newSlot.signer),
                newSlot.frameVerifier,
                newSlot.frameKey,
                uint8(newSlot.family),
                uint8(auth)
            )
        );
    }

    /// @inheritdoc IHybridAgileValidator
    function actionHashCancelSwap() public pure override returns (bytes32) {
        return keccak256(abi.encode(ACTION_CANCEL_SWAP_TYPEHASH));
    }

    /// @inheritdoc IHybridAgileValidator
    function actionHashConfirmSwap() public pure override returns (bytes32) {
        return keccak256(abi.encode(ACTION_CONFIRM_SWAP_TYPEHASH));
    }

    /// @inheritdoc IHybridAgileValidator
    function actionHashRevertSwap() public pure override returns (bytes32) {
        return keccak256(abi.encode(ACTION_REVERT_SWAP_TYPEHASH));
    }

    /// @inheritdoc IHybridAgileValidator
    function actionHashRotateEmergencyKey(bytes calldata newEmergencySigner, AlgoFamily family)
        public
        pure
        override
        returns (bytes32)
    {
        return keccak256(abi.encode(ACTION_ROTATE_EMERGENCY_KEY_TYPEHASH, keccak256(newEmergencySigner), uint8(family)));
    }

    /// @inheritdoc IHybridAgileValidator
    function actionHashSetTimelockDelay(uint64 newDelay) public pure override returns (bytes32) {
        return keccak256(abi.encode(ACTION_SET_TIMELOCK_DELAY_TYPEHASH, newDelay));
    }

    // -------------------------------------------------------------------------
    // Internal Verification, Control-Plane & Digest Helpers
    // -------------------------------------------------------------------------

    function _requireInitialized(address account) private view returns (AccountState storage acct) {
        acct = _getStorage().accounts[account];
        if (acct.installCount == 0) {
            revert NotInitialized(account);
        }
    }

    function _requireValidSlotIndex(AccountState storage acct, uint8 slotIndex) private view {
        // Safe: `acct.slots.length <= MAX_SLOTS (4)` is enforced on install and never grows.
        // forge-lint: disable-next-line(unsafe-typecast)
        uint8 slotCount = uint8(acct.slots.length);
        if (slotIndex >= slotCount) {
            revert InvalidSlotIndex(slotIndex, slotCount);
        }
    }

    /// @dev Prevents classical ECDSA EOA signers from being installed into post-quantum slots or emergency keys.
    ///      20-byte contract signers (ERC-1271) and >20-byte ERC-7913 signers (`verifier || key`) remain allowed.
    function _requireNotPqEoa(bytes memory signer, AlgoFamily family) private view {
        if (family != AlgoFamily.CLASSICAL_ECC && signer.length == 20) {
            address signerAddr;
            assembly ("memory-safe") {
                signerAddr := shr(96, mload(add(signer, 32)))
            }
            if (signerAddr.code.length == 0) {
                // Bounded config check (called standalone or inside `onInstall` with slotCount <= 4).
                // forge-lint: disable-next-line(require-revert-in-loop)
                revert PostQuantumEOASignerNotAllowed();
            }
        }
    }

    function _allSlotsActive(AccountState storage acct) private view returns (bool) {
        uint256 slotCount = acct.slots.length;
        for (uint256 i = 0; i < slotCount; ++i) {
            if (acct.slots[i].status != SlotStatus.ACTIVE) {
                return false;
            }
        }
        return true;
    }

    function _checkedExecutableAfter(uint64 delay) private view returns (uint64) {
        // Overflow guard only; multi-hour timelocks (>= 1 hours) are unaffected by block timestamp drift.
        // forge-lint: disable-next-line(block-timestamp,unsafe-typecast)
        if (block.timestamp > type(uint64).max || uint64(block.timestamp) > type(uint64).max - delay) {
            revert TimelockOverflow(block.timestamp, delay);
        }
        unchecked {
            // Safe: `block.timestamp <= type(uint64).max` and `uint64(block.timestamp) <= type(uint64).max - delay`.
            // forge-lint: disable-next-line(unsafe-typecast,block-timestamp)
            return uint64(block.timestamp) + delay;
        }
    }

    function _requireTimelockExpired(uint64 executableAfter) private view {
        // Multi-hour timelocks (>= 1 hours) are unaffected by ~12s validator timestamp drift.
        // forge-lint: disable-next-line(block-timestamp)
        if (block.timestamp < executableAfter) {
            // Safe: `block.timestamp < executableAfter <= type(uint64).max`.
            // forge-lint: disable-next-line(unsafe-typecast)
            revert TimelockNotExpired(executableAfter, uint64(block.timestamp));
        }
    }

    function _buildCandidateAndValidate(AccountState storage acct, uint8 slotIndex, SlotConfig memory newSlot)
        private
        view
    {
        _requireNotPqEoa(newSlot.signer, newSlot.family);
        uint256 slotCount = acct.slots.length;
        SlotConfig[] memory candidate = new SlotConfig[](slotCount);
        for (uint256 i = 0; i < slotCount; ++i) {
            candidate[i] = (i == slotIndex) ? newSlot : acct.slots[i].config;
        }
        HybridPolicyLib.validateSlotSet(candidate, acct.classicalRetired);
        HybridPolicyLib.validateEmergencyDistinctFromSlots(candidate, acct.emergencySigner);
    }

    function _maybeRetireClassical(AccountState storage acct, address account) private {
        if (acct.classicalRetired) {
            return;
        }
        uint256 slotCount = acct.slots.length;
        for (uint256 i = 0; i < slotCount; ++i) {
            if (HybridPolicyLib.assumptionClass(acct.slots[i].config.family) == AssumptionClass.ECC) {
                return;
            }
        }
        acct.classicalRetired = true;
        emit ClassicalPermanentlyRetired(account, acct.policyEpoch);
    }

    function _userOpDigest(address account, uint64 policyEpoch, bytes32 userOpHash) private view returns (bytes32) {
        return _hashTypedDataV4(keccak256(abi.encode(USER_OP_AUTH_TYPEHASH, account, policyEpoch, userOpHash)));
    }

    function _erc1271Digest(address account, uint64 policyEpoch, address sender, bytes32 hash)
        private
        view
        returns (bytes32)
    {
        return _hashTypedDataV4(keccak256(abi.encode(ERC1271_AUTH_TYPEHASH, account, policyEpoch, sender, hash)));
    }

    function _controlDigest(address account, AccountState storage acct, AuthKind auth, bytes32 actionHash)
        private
        view
        returns (bytes32)
    {
        uint64 nonce = (auth == AuthKind.EMERGENCY) ? acct.emergencyNonce : acct.ownerNonce;
        return _hashTypedDataV4(
            keccak256(abi.encode(CONTROL_ACTION_TYPEHASH, account, acct.policyEpoch, uint8(auth), nonce, actionHash))
        );
    }

    /// @dev Zero-copy, overflow-safe calldata bounds validator for canonical `abi.encode(bytes[] sigs)` with exact
    ///      element count `expectedCount <= MAX_SLOTS (4)`. Rejects malformed layouts and ABI-aliasing memory bombs in
    ///      O(1) without allocating memory or making external self-calls (S9).
    function _trySliceSignatures(bytes calldata encoded, uint256 expectedCount)
        private
        pure
        returns (bool ok, uint256[4] memory starts, uint256[4] memory ends)
    {
        uint256 len = encoded.length;
        if (expectedCount > HybridPolicyLib.MAX_SLOTS || len < 64 + expectedCount * 32) {
            return (false, starts, ends);
        }

        uint256 outerOffset;
        uint256 arrayLen;
        assembly ("memory-safe") {
            outerOffset := calldataload(encoded.offset)
            arrayLen := calldataload(add(encoded.offset, 32))
        }
        if (outerOffset != 0x20 || arrayLen != expectedCount) {
            return (false, starts, ends);
        }

        uint256 maxRelOffset = len - 64;
        for (uint256 i = 0; i < expectedCount; ++i) {
            uint256 relOffset;
            assembly ("memory-safe") {
                relOffset := calldataload(add(add(encoded.offset, 64), shl(5, i)))
            }
            if (relOffset > maxRelOffset || maxRelOffset - relOffset < 32) {
                return (false, starts, ends);
            }
            uint256 lenPos = 64 + relOffset;
            uint256 elemLen;
            assembly ("memory-safe") {
                elemLen := calldataload(add(encoded.offset, lenPos))
            }
            uint256 sigStart = lenPos + 32;
            if (elemLen > len - sigStart) {
                return (false, starts, ends);
            }
            starts[i] = sigStart;
            ends[i] = sigStart + elemLen;
        }
        return (true, starts, ends);
    }

    /// @dev Verifies a single ERC-7913 / ERC-1271 / EOA signature directly from calldata via `STATICCALL` (S9/S10),
    ///      capping ERC-7913 returndata copy to 32 bytes to prevent returnbomb DoS.
    function _isValidSignerSignature(bytes memory signer, bytes32 digest, bytes calldata signature)
        private
        view
        returns (bool)
    {
        uint256 signerLen = signer.length;
        if (signerLen < 20) {
            return false;
        }
        address verifier;
        assembly ("memory-safe") {
            verifier := shr(96, mload(add(signer, 32)))
        }
        if (signerLen == 20) {
            return SignatureChecker.isValidSignatureNowCalldata(verifier, digest, signature);
        }

        uint256 keyLen;
        unchecked {
            keyLen = signerLen - 20;
        }
        bytes memory key = new bytes(keyLen);
        assembly ("memory-safe") {
            mcopy(add(key, 32), add(signer, 52), keyLen)
        }
        bytes memory callData = abi.encodeCall(IERC7913SignatureVerifier.verify, (key, digest, signature));
        bool ok;
        bytes32 word;
        assembly ("memory-safe") {
            ok := staticcall(gas(), verifier, add(callData, 32), mload(callData), 0x00, 0x20)
            ok := and(ok, eq(returndatasize(), 32))
            word := mload(0x00)
        }
        return ok && word == bytes32(IERC7913SignatureVerifier.verify.selector);
    }

    /// @dev Verifies all required slots via `STATICCALL` (S10). When `requireAllActive` is true, enforces S1
    ///      (all slots `ACTIVE`); when `usePreviousForUnconfirmed` is true, checks `unconfirmed.previousSlot` at
    ///      `unconfirmed.slotIndex` for `revertSwap`.
    function _verifySlots(
        AccountState storage acct,
        bytes32 digest,
        bytes calldata encodedSignatures,
        bool requireAllActive,
        bool usePreviousForUnconfirmed
    ) private view returns (bool) {
        uint256 slotCount = acct.slots.length;
        if (slotCount == 0 || (requireAllActive && !_allSlotsActive(acct))) {
            return false;
        }

        (bool decodedOk, uint256[4] memory starts, uint256[4] memory ends) =
            _trySliceSignatures(encodedSignatures, slotCount);
        if (!decodedOk) {
            return false;
        }

        uint8 unconfIdx = usePreviousForUnconfirmed ? acct.unconfirmed.slotIndex : 0;
        for (uint256 i = 0; i < slotCount; ++i) {
            bytes memory signer = (usePreviousForUnconfirmed && i == unconfIdx)
                ? acct.unconfirmed.previousSlot.signer
                : acct.slots[i].config.signer;
            if (!_isValidSignerSignature(signer, digest, encodedSignatures[starts[i]:ends[i]])) {
                return false;
            }
        }

        return true;
    }

    /// @dev Enforces bounded account self-call rules (Review Focus #5), verifies EIP-712 control signatures (S8/S10),
    ///      and increments the authority-specific nonce (`emergencyNonce` or `ownerNonce`) independently on success.
    function _authorizeControl(
        AccountState storage acct,
        address account,
        bytes32 actionHash,
        uint8 authMode,
        bytes calldata signatures
    ) private {
        bool isEmergency = (authMode == AUTH_MODE_EMERGENCY);
        if (msg.sender == account && signatures.length == 0) {
            if (authMode != AUTH_MODE_ALL_ALLOW_SELF || !_allSlotsActive(acct)) {
                revert SelfCallNotAllowed();
            }
        } else {
            AuthKind authKind = isEmergency ? AuthKind.EMERGENCY : AuthKind.ALL_ORIGINAL;
            bytes32 digest = _controlDigest(account, acct, authKind, actionHash);
            bool ok = isEmergency
                ? (signatures.length > 0 && _isValidSignerSignature(acct.emergencySigner, digest, signatures))
                : _verifySlots(acct, digest, signatures, false, authMode == AUTH_MODE_REVERT_EXPLICIT);
            if (!ok) {
                revert UnauthorizedControlAction();
            }
        }

        if (isEmergency) {
            ++acct.emergencyNonce;
        } else {
            ++acct.ownerNonce;
        }
    }
}
