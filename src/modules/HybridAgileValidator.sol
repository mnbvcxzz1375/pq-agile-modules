// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {
    IERC7579Module,
    IERC7579Validator,
    MODULE_TYPE_VALIDATOR
} from "@openzeppelin/contracts/interfaces/draft-IERC7579.sol";
import {PackedUserOperation} from "@openzeppelin/contracts/interfaces/IERC4337.sol";
import {IERC1271} from "@openzeppelin/contracts/interfaces/IERC1271.sol";
import {ERC4337Utils} from "@openzeppelin/contracts/account/utils/ERC4337Utils.sol";
import {EIP712} from "@openzeppelin/contracts/utils/cryptography/EIP712.sol";
import {SignatureChecker} from "@openzeppelin/contracts/utils/cryptography/SignatureChecker.sol";

import {IHybridAgileValidator} from "../interfaces/IHybridAgileValidator.sol";
import {HybridPolicyLib} from "./HybridPolicyLib.sol";
import {IFrameValidator} from "../interfaces/IERC8286FrameAccount.sol";
import {FrameConstants} from "../frame/FrameConstants.sol";

/// @title HybridAgileValidator
/// @notice Dual-target ERC-7579 (Type 1) and ERC-8286 (Type 11) hybrid post-quantum validator with
///         ERC-7201 per-account storage, ref-counted multi-type lifecycle, permanent retirement/epoch
///         tombstones, non-reverting STATICCALL-isolated verification, and an EIP-712 control plane.
/// @dev Enforces security invariants S1, S2, S6 (across uninstall/reinstall), S8, S9, and S10 in this phase;
///      control-plane mutators (S3–S6 transitions) are completed in Task 6 and `validateFrame` (S7) in Task 7.
contract HybridAgileValidator is IHybridAgileValidator, IERC7579Validator, IFrameValidator, EIP712 {
    // -------------------------------------------------------------------------
    // Temporary Stub Error (Removed in Task 6)
    // -------------------------------------------------------------------------

    /// @dev Temporary sentinel for control-plane mutators implemented in Task 6.
    error NotImplemented();

    // -------------------------------------------------------------------------
    // Constants & Immutables
    // -------------------------------------------------------------------------

    /// @dev ERC-1271 failure sentinel returned when signature validation fails.
    bytes4 internal constant ERC1271_INVALID = 0xffffffff;

    /// @notice EIP-712 typehash binding ERC-4337 `validateUserOp` signatures to account, epoch, and `userOpHash` (S8).
    bytes32 public constant USER_OP_AUTH_TYPEHASH =
        keccak256("UserOpAuth(address account,uint64 policyEpoch,bytes32 userOpHash)");

    /// @notice EIP-712 typehash binding ERC-1271 `isValidSignatureWithSender` signatures (S8).
    bytes32 public constant ERC1271_AUTH_TYPEHASH =
        keccak256("ERC1271Auth(address account,uint64 policyEpoch,address sender,bytes32 hash)");

    /// @notice EIP-712 typehash binding control-plane action signatures to account, epoch, nonce, and `actionHash` (S8).
    bytes32 public constant CONTROL_ACTION_TYPEHASH =
        keccak256("ControlAction(address account,uint64 policyEpoch,uint64 controlNonce,bytes32 actionHash)");

    /// @notice Canonical action typehashes pinned for off-chain control-plane signers and deterministic fixtures.
    bytes32 public constant ACTION_FREEZE_TYPEHASH = keccak256("Freeze(uint8 slotIndex)");
    bytes32 public constant ACTION_UNFREEZE_TYPEHASH = keccak256("Unfreeze(uint8 slotIndex)");
    bytes32 public constant ACTION_PROPOSE_SWAP_TYPEHASH = keccak256(
        "ProposeSwap(uint8 slotIndex,bytes32 signerHash,address frameVerifier,bytes32 frameKey,uint8 family)"
    );
    bytes32 public constant ACTION_CANCEL_SWAP_TYPEHASH = keccak256("CancelSwap()");
    bytes32 public constant ACTION_CONFIRM_SWAP_TYPEHASH = keccak256("ConfirmSwap()");
    bytes32 public constant ACTION_REVERT_SWAP_TYPEHASH = keccak256("RevertSwap()");
    bytes32 public constant ACTION_ROTATE_EMERGENCY_KEY_TYPEHASH =
        keccak256("RotateEmergencyKey(bytes32 signerHash,uint8 family)");
    bytes32 public constant ACTION_SET_TIMELOCK_DELAY_TYPEHASH = keccak256("SetTimelockDelay(uint64 newDelay)");

    /// @dev ERC-7201 namespaced storage root:
    ///      `keccak256(abi.encode(uint256(keccak256("pq.agile.storage.HybridAgileValidator")) - 1)) & ~bytes32(uint256(0xff))`
    bytes32 internal constant HYBRID_AGILE_VALIDATOR_STORAGE_LOCATION =
        0xe369cb1ded1a3dcfe21f93dd80faba98cb8e6a19fa5e6431f0e095560af7c500;

    /// @notice Immutable `IFrameEnv` contract address isolating EIP-8141 opcode queries.
    address public immutable FRAME_ENV;

    // -------------------------------------------------------------------------
    // ERC-7201 Namespaced Storage
    // -------------------------------------------------------------------------

    /// @dev Per-account validator state and permanent tombstones (`classicalRetired`, `policyEpoch`, `controlNonce`).
    struct AccountState {
        SlotState[] slots;
        bytes emergencySigner;
        AlgoFamily emergencyFamily;
        uint64 policyEpoch;
        uint64 controlNonce;
        uint64 timelockDelay;
        bool classicalRetired;
        uint8 installCount;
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
    /// @dev Supports dual-type installation (Type 1 + Type 11) via `installCount` ref-counting:
    ///      - First install (`installCount == 0`): requires ABI-encoded `InitConfig`, enforces S2, S6 (against
    ///        any persisted `classicalRetired` tombstone), uniqueness, emergency config, and timelock floor.
    ///      - Subsequent install (`installCount > 0`): requires empty `data` and increments `installCount`.
    function onInstall(bytes calldata data) external override {
        AccountState storage acct = _getStorage().accounts[msg.sender];

        if (acct.installCount > 0) {
            if (data.length > 0) {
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
        uint64 resolvedDelay = HybridPolicyLib.resolveTimelockDelay(cfg.timelockDelay);

        uint256 slotCount = cfg.slots.length;
        for (uint256 i = 0; i < slotCount; ++i) {
            acct.slots.push(SlotState({config: cfg.slots[i], status: SlotStatus.ACTIVE}));
        }

        acct.emergencySigner = cfg.emergencySigner;
        acct.emergencyFamily = cfg.emergencyFamily;
        acct.timelockDelay = resolvedDelay;
        acct.installCount = 1;

        // Safe: `HybridPolicyLib.validateSlotSet` bounds `slotCount <= MAX_SLOTS (4)`.
        // forge-lint: disable-next-line(unsafe-typecast)
        emit ValidatorInstalled(msg.sender, acct.policyEpoch, uint8(slotCount), resolvedDelay);
    }

    /// @inheritdoc IERC7579Module
    /// @dev Decrements `installCount`. Only when the final reference is removed (`installCount == 0`) are
    ///      active slots, emergency key, timelock, and pending transitions cleared and `policyEpoch` advanced.
    ///      Permanent tombstones (`classicalRetired`, `policyEpoch`, `controlNonce`) are preserved across uninstall.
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
        return _verifyAllActiveSlots(acct, digest, userOp.signature)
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
        return _verifyAllActiveSlots(acct, digest, signature) ? IERC1271.isValidSignature.selector : ERC1271_INVALID;
    }

    /// @notice External self-call helper for non-reverting ABI decoding of `bytes[]` signatures (S9).
    /// @dev Invoked via `try this._decodeSignatures(encoded)` so malformed ABI offsets/lengths fail cleanly
    ///      instead of reverting `validateUserOp` or `isValidSignatureWithSender`.
    // Leading underscore marks internal self-call helper per specification.
    // forge-lint: disable-next-line(mixed-case-function)
    function _decodeSignatures(bytes calldata encoded) external pure returns (bytes[] memory sigs) {
        return abi.decode(encoded, (bytes[]));
    }

    // -------------------------------------------------------------------------
    // ERC-8286 Frame Validation (Stubbed Until Task 7)
    // -------------------------------------------------------------------------

    /// @inheritdoc IFrameValidator
    function validateFrame(bytes calldata) external pure override returns (uint8 approvalMode) {
        return FrameConstants.APPROVE_NONE;
    }

    // -------------------------------------------------------------------------
    // Control-Plane Functions (Stubbed Until Task 6)
    // -------------------------------------------------------------------------

    /// @inheritdoc IHybridAgileValidator
    function freeze(address, uint8, AuthKind, bytes calldata) external pure override {
        revert NotImplemented();
    }

    /// @inheritdoc IHybridAgileValidator
    function unfreeze(address, uint8, bytes calldata) external pure override {
        revert NotImplemented();
    }

    /// @inheritdoc IHybridAgileValidator
    function proposeSwap(address, uint8, SlotConfig calldata, AuthKind, bytes calldata) external pure override {
        revert NotImplemented();
    }

    /// @inheritdoc IHybridAgileValidator
    function cancelSwap(address, bytes calldata) external pure override {
        revert NotImplemented();
    }

    /// @inheritdoc IHybridAgileValidator
    function executeSwap(address) external pure override {
        revert NotImplemented();
    }

    /// @inheritdoc IHybridAgileValidator
    function confirmSwap(address, bytes calldata) external pure override {
        revert NotImplemented();
    }

    /// @inheritdoc IHybridAgileValidator
    function revertSwap(address, bytes calldata) external pure override {
        revert NotImplemented();
    }

    /// @inheritdoc IHybridAgileValidator
    function rotateEmergencyKey(address, bytes calldata, AlgoFamily, bytes calldata) external pure override {
        revert NotImplemented();
    }

    /// @inheritdoc IHybridAgileValidator
    function setTimelockDelay(address, uint64, bytes calldata) external pure override {
        revert NotImplemented();
    }

    /// @inheritdoc IHybridAgileValidator
    function executeTimelockDelay(address) external pure override {
        revert NotImplemented();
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
    function controlDigest(address account, bytes32 actionHash) external view override returns (bytes32) {
        AccountState storage acct = _getStorage().accounts[account];
        return _hashTypedDataV4(
            keccak256(abi.encode(CONTROL_ACTION_TYPEHASH, account, acct.policyEpoch, acct.controlNonce, actionHash))
        );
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
            controlNonce: acct.controlNonce,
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
        SlotState[] storage slots = _getStorage().accounts[account].slots;
        // Safe: `slots.length <= MAX_SLOTS (4)`.
        // forge-lint: disable-next-line(unsafe-typecast)
        uint8 slotCount = uint8(slots.length);
        if (index >= slotCount) {
            revert InvalidSlotIndex(index, slotCount);
        }
        return slots[index];
    }

    /// @inheritdoc IHybridAgileValidator
    function isInitialized(address account) external view override returns (bool) {
        return _getStorage().accounts[account].installCount > 0;
    }

    // -------------------------------------------------------------------------
    // Deterministic Action-Hash Helpers
    // -------------------------------------------------------------------------

    /// @inheritdoc IHybridAgileValidator
    function actionHashFreeze(uint8 slotIndex) public pure override returns (bytes32) {
        return keccak256(abi.encode(ACTION_FREEZE_TYPEHASH, slotIndex));
    }

    /// @inheritdoc IHybridAgileValidator
    function actionHashUnfreeze(uint8 slotIndex) public pure override returns (bytes32) {
        return keccak256(abi.encode(ACTION_UNFREEZE_TYPEHASH, slotIndex));
    }

    /// @inheritdoc IHybridAgileValidator
    function actionHashProposeSwap(uint8 slotIndex, SlotConfig calldata newSlot)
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
                uint8(newSlot.family)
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
    // Internal Verification & Digest Helpers
    // -------------------------------------------------------------------------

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

    /// @dev Safely decodes `bytes[]` via a self-`STATICCALL` so arbitrary calldata never reverts (S9).
    function _tryDecodeSignatures(bytes calldata encoded) internal view returns (bool ok, bytes[] memory sigs) {
        if (encoded.length < 64) {
            return (false, sigs);
        }
        try this._decodeSignatures(encoded) returns (bytes[] memory decoded) {
            return (true, decoded);
        } catch {
            return (false, sigs);
        }
    }

    /// @dev Verifies that all required slots are `ACTIVE` (S1) and every slot's signature is valid via `STATICCALL` (S10).
    function _verifyAllActiveSlots(AccountState storage acct, bytes32 digest, bytes calldata encodedSignatures)
        private
        view
        returns (bool)
    {
        uint256 slotCount = acct.slots.length;
        if (slotCount == 0) {
            return false;
        }

        // Check slot statuses before decoding/verifying so frozen or unconfirmed accounts fail fast (S1).
        for (uint256 i = 0; i < slotCount; ++i) {
            if (acct.slots[i].status != SlotStatus.ACTIVE) {
                return false;
            }
        }

        (bool decodedOk, bytes[] memory sigs) = _tryDecodeSignatures(encodedSignatures);
        if (!decodedOk || sigs.length != slotCount) {
            return false;
        }

        for (uint256 i = 0; i < slotCount; ++i) {
            if (!SignatureChecker.isValidSignatureNow(acct.slots[i].config.signer, digest, sigs[i])) {
                return false;
            }
        }

        return true;
    }
}
