// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {ERC4337Utils} from "@openzeppelin/contracts/account/utils/ERC4337Utils.sol";
import {ERC7579Utils, Mode, CallType, ExecType} from "@openzeppelin/contracts/account/utils/draft-ERC7579Utils.sol";
import {IAccount, IEntryPoint, PackedUserOperation} from "@openzeppelin/contracts/interfaces/IERC4337.sol";
import {IERC1271} from "@openzeppelin/contracts/interfaces/IERC1271.sol";
import {EIP712} from "@openzeppelin/contracts/utils/cryptography/EIP712.sol";

import {FrameConstants} from "../frame/FrameConstants.sol";
import {FrameEnvLib} from "../frame/FrameEnvLib.sol";
import {IHybridAgileValidator} from "../interfaces/IHybridAgileValidator.sol";
import {HybridPolicyLib} from "../modules/HybridPolicyLib.sol";
import {HybridSigLib} from "../modules/HybridSigLib.sol";

// Pinned to EIP-8141: ethereum/EIPs@2a8d5a46622e01fe04eb602965c33fdd1cc6d57f (2026-12-11)
// Pinned to ERC-8286: ethereum/ERCs@30bfdf9cd3c6c31eb180dded09c2e162a2c248e2 (2026-09-13)

/// @title EmbeddedHybridFrameAccount
/// @notice Self-contained EIP-8141 public-mempool-compatible hybrid post-quantum smart account embedding the full
///         S1–S10 crypto-agile policy and control plane directly in `address(this)` ERC-7201 storage.
/// @dev Implements the non-modular ERC-8286 verification/execution subset (0–1 byte `verify(bytes)` narrowing payload;
///      no leading 20-byte external validator prefix). Unlike an external singleton `HybridAgileValidator` (whose
///      foreign `SLOAD` violates EIP-8141 public `framepool` storage isolation), `verify` performs ONLY packed
///      own-account `SLOAD`s (2 cold slots per signature slot) and stateless `FrameEnvReal.yul` introspection.
///      Public `framepool` admission (`MaxVerifyGas = 100,000`, `MaxVerifyStateGas = 500,000`) applies to
///      **already-deployed** accounts whose PROOF + VERIFY prefix fits within `100,000` gas (e.g., 2-slot
///      `secp256k1 + leanSPHINCS` uses ~`52k` prefix gas; 3–4 `leanSPHINCS`-only slots or EIP-8141 counterfactual
///      `DEPLOY`-frame txs exceed protocol `framepool` prefix caps under EIP-8037).
///      Unaudited reference implementation; not for production use. MUST be deployed per account instance (e.g., via
///      factory / `initCode`) and NOT used as a shared EIP-7702 singleton delegate because `_DEPLOYER` is immutable.
contract EmbeddedHybridFrameAccount is IAccount, IERC1271, EIP712 {
    using ERC7579Utils for *;

    // -------------------------------------------------------------------------
    // Constants & Immutables
    // -------------------------------------------------------------------------

    uint8 internal constant AUTH_MODE_EMERGENCY = 0;
    uint8 internal constant AUTH_MODE_ALL_ALLOW_SELF = 1;
    uint8 internal constant AUTH_MODE_ALL_EXPLICIT = 2;
    uint8 internal constant AUTH_MODE_REVERT_EXPLICIT = 3;

    bytes4 internal constant ERC1271_INVALID = 0xffffffff;

    /// @notice EIP-712 typehash binding ERC-4337 `validateUserOp` signatures to account, epoch, and `userOpHash` (S8).
    bytes32 public constant USER_OP_AUTH_TYPEHASH =
        keccak256("UserOpAuth(address account,uint64 policyEpoch,bytes32 userOpHash)");

    /// @notice EIP-712 typehash binding ERC-1271 `isValidSignature` signatures (S8).
    bytes32 public constant ERC1271_AUTH_TYPEHASH =
        keccak256("ERC1271Auth(address account,uint64 policyEpoch,address sender,bytes32 hash)");

    /// @notice EIP-712 typehash binding control-plane action signatures to account, epoch, authority, nonce, and `actionHash` (S8).
    bytes32 public constant CONTROL_ACTION_TYPEHASH =
        keccak256("ControlAction(address account,uint64 policyEpoch,uint8 authKind,uint64 nonce,bytes32 actionHash)");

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
    bytes32 internal constant ACTION_SET_VERIFIER_REGISTRY_TYPEHASH =
        keccak256("SetVerifierRegistry(address registry)");

    /// @dev ERC-7201 namespaced storage root:
    ///      `keccak256(abi.encode(uint256(keccak256("pq.agile.storage.EmbeddedHybridFrameAccount")) - 1)) & ~bytes32(uint256(0xff))`
    bytes32 internal constant EMBEDDED_HYBRID_FRAME_ACCOUNT_STORAGE_LOCATION =
        0x8bf1db4f69389469de727a8a286bc2765b16318f05d526a7abedf71e6af9ed00;

    /// @notice Immutable `IFrameEnv` contract isolating EIP-8141 opcode interactions.
    address public immutable FRAME_ENV;

    /// @notice Whether `APPROVE` is invoked via `DELEGATECALL` (`FrameEnvReal.yul`) or `CALL` (`MockFrameEnv`).
    bool public immutable USE_DELEGATE_APPROVE;

    /// @dev Configured ERC-4337 EntryPoint (defaults to `ERC4337Utils.ENTRYPOINT_V09`).
    IEntryPoint private immutable _ENTRY_POINT;

    /// @dev Address that deployed this account instance (authorized alongside `address(this)` to call `initialize`).
    address private immutable _DEPLOYER;

    // -------------------------------------------------------------------------
    // Errors
    // -------------------------------------------------------------------------

    error AccountUnauthorized(address caller);
    error InvalidEntryPoint(address entryPoint);
    error AlreadyInitialized();
    error NotVerifyFrame(uint256 mode);
    error InvalidVerifyTarget(address resolvedTarget, address account);
    error InvalidVerifySender(address txSender, address account);
    error InvalidVerifyDataLength(uint256 length);
    error VerificationFailed(uint8 approvalMode);

    // -------------------------------------------------------------------------
    // Events (Aligned with IHybridAgileValidator)
    // -------------------------------------------------------------------------

    event ValidatorInstalled(address indexed account, uint64 policyEpoch, uint8 slotCount, uint64 timelockDelay);
    event SlotFrozen(address indexed account, uint8 indexed slotIndex, IHybridAgileValidator.AuthKind auth);
    event SlotUnfrozen(address indexed account, uint8 indexed slotIndex);
    event SwapProposed(
        address indexed account,
        uint8 indexed slotIndex,
        IHybridAgileValidator.AlgoFamily newFamily,
        uint64 executableAfter,
        bool byEmergency
    );
    event SwapCancelled(address indexed account, uint8 indexed slotIndex);
    event SwapExecuted(
        address indexed account,
        uint8 indexed slotIndex,
        IHybridAgileValidator.AlgoFamily newFamily,
        uint64 newPolicyEpoch,
        bool unconfirmed
    );
    event SwapConfirmed(address indexed account, uint8 indexed slotIndex, bool classicalRetired);
    event SwapReverted(address indexed account, uint8 indexed slotIndex, uint64 newPolicyEpoch);
    event ClassicalPermanentlyRetired(address indexed account, uint64 policyEpoch);
    event EmergencyKeyRotated(address indexed account, bytes32 newSignerHash, IHybridAgileValidator.AlgoFamily family);
    event TimelockDelayUpdated(address indexed account, uint64 oldDelay, uint64 newDelay);
    event TimelockDelayProposed(address indexed account, uint64 newDelay, uint64 executableAfter);
    event VerifierRegistryUpdated(
        address indexed account, address indexed previousRegistry, address indexed newRegistry
    );

    // -------------------------------------------------------------------------
    // ERC-7201 Namespaced Storage
    // -------------------------------------------------------------------------

    /// @dev Compact hot-path slot storage packing `frameVerifier` (20 B) + `family` (1 B) + `status` (1 B)
    ///      into a single 32-byte word so EIP-8141 `verify()` reads only 2 cold slots per signature slot.
    struct EmbeddedSlot {
        address frameVerifier;
        IHybridAgileValidator.AlgoFamily family;
        IHybridAgileValidator.SlotStatus status;
        bytes32 frameKey;
        bytes signer;
    }

    /// @custom:storage-location erc7201:pq.agile.storage.EmbeddedHybridFrameAccount
    struct EmbeddedAccountStorage {
        EmbeddedSlot[] slots;
        bytes emergencySigner;
        IHybridAgileValidator.AlgoFamily emergencyFamily;
        bool classicalRetired;
        bool initialized;
        uint64 policyEpoch;
        uint64 ownerNonce;
        uint64 emergencyNonce;
        uint64 timelockDelay;
        IHybridAgileValidator.SwapProposal pendingSwap;
        IHybridAgileValidator.UnconfirmedSwap unconfirmed;
        IHybridAgileValidator.PendingDelayChange pendingDelay;
        address verifierRegistry;
    }

    function _getStorage() internal pure returns (EmbeddedAccountStorage storage s) {
        assembly ("memory-safe") {
            s.slot := EMBEDDED_HYBRID_FRAME_ACCOUNT_STORAGE_LOCATION
        }
    }

    // -------------------------------------------------------------------------
    // Constructor & One-Time Initialization
    // -------------------------------------------------------------------------

    /// @param frameEnv_ Deployed `IFrameEnv` address (`MockFrameEnv` in Foundry tests, `FrameEnvReal.yul` on Hegotá).
    /// @param useDelegateApprove_ Set `true` for `FrameEnvReal.yul` (`DELEGATECALL`), `false` for `MockFrameEnv` (`CALL`).
    /// @param entryPoint_ Optional ERC-4337 EntryPoint override (`address(0)` defaults to `ERC4337Utils.ENTRYPOINT_V09`).
    constructor(address frameEnv_, bool useDelegateApprove_, address entryPoint_)
        EIP712("EmbeddedHybridFrameAccount", "1")
    {
        if (frameEnv_ == address(0) || frameEnv_.code.length == 0 || HybridSigLib.isEip7702Delegated(frameEnv_)) {
            revert IHybridAgileValidator.InvalidFrameEnv(frameEnv_);
        }
        if (entryPoint_ == FrameConstants.ENTRY_POINT) {
            revert InvalidEntryPoint(entryPoint_);
        }
        FRAME_ENV = frameEnv_;
        USE_DELEGATE_APPROVE = useDelegateApprove_;
        _ENTRY_POINT = entryPoint_ == address(0) ? ERC4337Utils.ENTRYPOINT_V09 : IEntryPoint(entryPoint_);
        _DEPLOYER = msg.sender;
    }

    /// @notice Accepts native ETH transfers (e.g., prefunding gas for ERC-4337 or EIP-8141 transactions).
    receive() external payable {}

    /// @notice One-time initialization configuring the embedded hybrid policy and optional verifier registry.
    /// @dev Restricted to `_DEPLOYER` or `address(this)` and permanently sealed once initialized. Deployment and
    ///      initialization MUST be executed atomically (e.g., via a factory or ERC-4337 `initCode`).
    /// @param cfg Initial slot set, dedicated SLH-DSA emergency key, and timelock delay.
    /// @param verifierRegistry_ Optional `IVerifierFamilyRegistry` (`address(0)` disables strict registry checks).
    function initialize(IHybridAgileValidator.InitConfig calldata cfg, address verifierRegistry_) external {
        EmbeddedAccountStorage storage s = _getStorage();
        if (s.initialized) {
            revert AlreadyInitialized();
        }
        if (msg.sender != _DEPLOYER && msg.sender != address(this)) {
            revert AccountUnauthorized(msg.sender);
        }
        if (
            verifierRegistry_ != address(0)
                && (verifierRegistry_.code.length == 0 || HybridSigLib.isEip7702Delegated(verifierRegistry_))
        ) {
            revert IHybridAgileValidator.InvalidVerifierRegistry(verifierRegistry_);
        }

        HybridPolicyLib.validateSlotSet(cfg.slots, s.classicalRetired);
        HybridPolicyLib.validateEmergencyConfig(cfg.emergencySigner, cfg.emergencyFamily);
        HybridPolicyLib.validateEmergencyDistinctFromSlots(cfg.slots, cfg.emergencySigner);
        HybridSigLib.requireNotPqEoa(cfg.emergencySigner, cfg.emergencyFamily);
        HybridSigLib.requireSignerAttested(verifierRegistry_, cfg.emergencySigner, cfg.emergencyFamily);
        uint64 resolvedDelay = HybridPolicyLib.resolveTimelockDelay(cfg.timelockDelay);
        _checkedExecutableAfter(resolvedDelay);

        uint256 slotCount = cfg.slots.length;
        for (uint256 i = 0; i < slotCount; ++i) {
            IHybridAgileValidator.SlotConfig memory slotCfg = cfg.slots[i];
            HybridSigLib.requireValidPqSlot(slotCfg);
            HybridSigLib.requireSlotAttested(verifierRegistry_, slotCfg);
            s.slots
                .push(
                    EmbeddedSlot({
                        frameVerifier: slotCfg.frameVerifier,
                        family: slotCfg.family,
                        status: IHybridAgileValidator.SlotStatus.ACTIVE,
                        frameKey: slotCfg.frameKey,
                        signer: slotCfg.signer
                    })
                );
        }

        s.emergencySigner = cfg.emergencySigner;
        s.emergencyFamily = cfg.emergencyFamily;
        s.timelockDelay = resolvedDelay;
        s.verifierRegistry = verifierRegistry_;
        s.initialized = true;

        // Safe: `HybridPolicyLib.validateSlotSet` bounds `slotCount <= MAX_SLOTS (4)`.
        // forge-lint: disable-next-line(unsafe-typecast)
        emit ValidatorInstalled(address(this), s.policyEpoch, uint8(slotCount), resolvedDelay);
        if (verifierRegistry_ != address(0)) {
            emit VerifierRegistryUpdated(address(this), address(0), verifierRegistry_);
        }
        _maybeRetireClassical(s);
    }

    // -------------------------------------------------------------------------
    // Account Configuration & Execution
    // -------------------------------------------------------------------------

    /// @notice Returns the configured ERC-4337 EntryPoint contract.
    function entryPoint() public view virtual returns (IEntryPoint) {
        return _ENTRY_POINT;
    }

    /// @notice Returns the human-readable account implementation identifier.
    function accountId() external view virtual returns (string memory) {
        return "pq-agile-modules.embedded-hybrid-frame-account.v0.1.0";
    }

    /// @notice Returns the ERC-8286 execution route (`0x01` = contract-dispatched self SENDER frames).
    function executionRoute() external pure virtual returns (uint8) {
        return FrameConstants.EXECUTION_ROUTE_CONTRACT;
    }

    /// @notice Returns whether this account supports granting `approvalMode` (`0x1..0x3`).
    function supportsApprovalMode(uint8 approvalMode) public view virtual returns (bool) {
        return
            approvalMode >= FrameConstants.APPROVE_PAYMENT
                && approvalMode <= FrameConstants.APPROVE_EXECUTION_AND_PAYMENT;
    }

    /// @notice Returns whether `encodedMode` is a supported ERC-7579 (single/batch default/try) or ERC-8286 frame mode.
    function supportsExecutionMode(bytes32 encodedMode) public view virtual returns (bool) {
        if (
            encodedMode == FrameConstants.FRAME_MODE_SINGLE || encodedMode == FrameConstants.FRAME_MODE_SINGLE_ATOMIC
                || encodedMode == FrameConstants.FRAME_MODE_BATCH
                || encodedMode == FrameConstants.FRAME_MODE_BATCH_ATOMIC
        ) {
            return _supportsFrameMode(encodedMode);
        }
        (CallType callType, ExecType execType,,) = Mode.wrap(encodedMode).decodeMode();
        return (callType == ERC7579Utils.CALLTYPE_SINGLE || callType == ERC7579Utils.CALLTYPE_BATCH)
            && (execType == ERC7579Utils.EXECTYPE_DEFAULT || execType == ERC7579Utils.EXECTYPE_TRY);
    }

    /// @notice Executes single or batch calls authorized strictly by the configured ERC-4337 EntryPoint or `address(this)`.
    /// @dev Rejects EIP-8141's unauthenticated `0xaa` caller (S7) and validates both `callType` and `execType` upfront.
    function execute(bytes32 mode, bytes calldata executionCalldata) external payable virtual {
        if (msg.sender != address(_ENTRY_POINT) && msg.sender != address(this)) {
            revert AccountUnauthorized(msg.sender);
        }
        (CallType callType, ExecType execType,,) = Mode.wrap(mode).decodeMode();
        if (!(execType == ERC7579Utils.EXECTYPE_DEFAULT || execType == ERC7579Utils.EXECTYPE_TRY)) {
            revert ERC7579Utils.ERC7579UnsupportedExecType(execType);
        }
        if (callType == ERC7579Utils.CALLTYPE_SINGLE) {
            executionCalldata.execSingle(execType);
            return;
        }
        if (callType == ERC7579Utils.CALLTYPE_BATCH) {
            executionCalldata.execBatch(execType);
            return;
        }
        revert ERC7579Utils.ERC7579UnsupportedCallType(callType);
    }

    // -------------------------------------------------------------------------
    // EIP-8141 Public-Mempool-Compatible Frame Verification (S1, S7, S8, S10)
    // -------------------------------------------------------------------------

    /// @notice Validates the active EIP-8141 VERIFY frame using ONLY packed own-account storage reads and stateless
    ///         `FrameEnvLib` introspection, then invokes `APPROVE`.
    /// @dev Follows ERC-8286 check ordering (`MODE == VERIFY` -> `RESOLVED_TARGET == self` -> `TXPARAM_SENDER == self`
    ///      -> `data` narrowing -> hybrid `HASCLAIM` check -> SENDER-frame target/mode check -> `APPROVE`).
    /// @param data Optional 0-byte (full allowed scope) or 1-byte narrowing approval mask (`0x1..0x3`).
    function verify(bytes calldata data) external virtual returns (uint8 approvalMode) {
        address frameEnv = FRAME_ENV;
        uint256 frameIndex = FrameEnvLib.txParam(frameEnv, FrameConstants.TXPARAM_CURRENT_FRAME_INDEX);
        uint256 frameMode = FrameEnvLib.frameParam(frameEnv, frameIndex, FrameConstants.FRAMEPARAM_MODE);
        if (frameMode != FrameConstants.FRAME_MODE_VERIFY) {
            revert NotVerifyFrame(frameMode);
        }

        uint256 selfWord = uint256(uint160(address(this)));
        uint256 resolvedTargetWord =
            FrameEnvLib.frameParam(frameEnv, frameIndex, FrameConstants.FRAMEPARAM_RESOLVED_TARGET);
        if (resolvedTargetWord != selfWord) {
            // Safe: `FRAMEPARAM_RESOLVED_TARGET` is a 20-byte address word.
            // forge-lint: disable-next-line(unsafe-typecast)
            revert InvalidVerifyTarget(address(uint160(resolvedTargetWord)), address(this));
        }

        uint256 txSenderWord = FrameEnvLib.txParam(frameEnv, FrameConstants.TXPARAM_SENDER);
        if (txSenderWord != selfWord) {
            // Safe: `TXPARAM_SENDER` is a 20-byte address word.
            // forge-lint: disable-next-line(unsafe-typecast)
            revert InvalidVerifySender(address(uint160(txSenderWord)), address(this));
        }

        if (data.length > 1) {
            revert InvalidVerifyDataLength(data.length);
        }
        uint8 requestedMask = FrameConstants.APPROVE_SCOPE_MASK;
        if (data.length == 1) {
            requestedMask = uint8(data[0]);
            if (requestedMask == FrameConstants.APPROVE_NONE || requestedMask > FrameConstants.APPROVE_SCOPE_MASK) {
                revert VerificationFailed(FrameConstants.APPROVE_NONE);
            }
        }

        EmbeddedAccountStorage storage s = _getStorage();
        uint256 slotCount = s.slots.length;
        if (!s.initialized || slotCount == 0) {
            revert VerificationFailed(FrameConstants.APPROVE_NONE);
        }

        bytes32 sigHash = bytes32(FrameEnvLib.txParam(frameEnv, FrameConstants.TXPARAM_SIG_HASH));
        for (uint256 i = 0; i < slotCount; ++i) {
            EmbeddedSlot storage slot = s.slots[i];
            // Single SLOAD reads packed `frameVerifier` (20 B) + `family` (1 B) + `status` (1 B).
            address verifier = slot.frameVerifier;
            IHybridAgileValidator.SlotStatus st = slot.status;
            if (st != IHybridAgileValidator.SlotStatus.ACTIVE || verifier == address(0)) {
                // Bounded loop (slotCount <= MAX_SLOTS == 4).
                // forge-lint: disable-next-line(require-revert-in-loop)
                revert VerificationFailed(FrameConstants.APPROVE_NONE);
            }
            bytes32 frameKey = slot.frameKey;
            if (frameKey == bytes32(0) || !FrameEnvLib.hasClaim(frameEnv, verifier, frameKey, sigHash)) {
                // Bounded loop (slotCount <= MAX_SLOTS == 4).
                // forge-lint: disable-next-line(require-revert-in-loop)
                revert VerificationFailed(FrameConstants.APPROVE_NONE);
            }
        }

        uint256 maskedScope = FrameEnvLib.frameParam(frameEnv, frameIndex, FrameConstants.FRAMEPARAM_ALLOWED_SCOPE)
            & FrameConstants.APPROVE_SCOPE_MASK;
        // Safe: masked to 2-bit `APPROVE_SCOPE_MASK (0x3)` directly above.
        // forge-lint: disable-next-line(unsafe-typecast)
        approvalMode = uint8(maskedScope) & requestedMask;

        if ((approvalMode & FrameConstants.APPROVE_EXECUTION) != 0) {
            uint256 frameCount = FrameEnvLib.txParam(frameEnv, FrameConstants.TXPARAM_FRAME_COUNT);
            bool checkModes = _checkFrameModes();
            uint256 senderCount = 0;
            bool hasAtomic = false;
            bool hasNonAtomic = false;
            bool allSelfTargets = true;

            for (uint256 i = 0; i < frameCount; ++i) {
                if (
                    FrameEnvLib.frameParam(frameEnv, i, FrameConstants.FRAMEPARAM_MODE)
                        != FrameConstants.FRAME_MODE_SENDER
                ) {
                    continue;
                }
                if (FrameEnvLib.frameParam(frameEnv, i, FrameConstants.FRAMEPARAM_RESOLVED_TARGET) != selfWord) {
                    allSelfTargets = false;
                    break;
                }
                if (checkModes) {
                    unchecked {
                        ++senderCount;
                    }
                    bool inAtomicBatch = FrameEnvLib.frameParam(frameEnv, i, FrameConstants.FRAMEPARAM_ATOMIC_BATCH)
                            != 0
                        || (i > 0
                            && FrameEnvLib.frameParam(frameEnv, i - 1, FrameConstants.FRAMEPARAM_ATOMIC_BATCH) != 0);
                    if (inAtomicBatch) {
                        hasAtomic = true;
                    } else {
                        hasNonAtomic = true;
                    }
                }
            }

            if (!allSelfTargets) {
                approvalMode &= FrameConstants.APPROVE_PAYMENT;
            } else if (checkModes && senderCount > 0) {
                bytes32 atomicMode =
                    senderCount == 1 ? FrameConstants.FRAME_MODE_SINGLE_ATOMIC : FrameConstants.FRAME_MODE_BATCH_ATOMIC;
                bytes32 nonAtomicMode =
                    senderCount == 1 ? FrameConstants.FRAME_MODE_SINGLE : FrameConstants.FRAME_MODE_BATCH;
                if (
                    (hasAtomic && !supportsExecutionMode(atomicMode))
                        || (hasNonAtomic && !supportsExecutionMode(nonAtomicMode))
                ) {
                    approvalMode &= FrameConstants.APPROVE_PAYMENT;
                }
            }
        }

        if (approvalMode == FrameConstants.APPROVE_NONE || !supportsApprovalMode(approvalMode)) {
            revert VerificationFailed(approvalMode);
        }

        FrameEnvLib.approve(frameEnv, USE_DELEGATE_APPROVE, approvalMode);
        return approvalMode;
    }

    // -------------------------------------------------------------------------
    // ERC-4337 & ERC-1271 Validation (S1, S8, S9, S10)
    // -------------------------------------------------------------------------

    /// @inheritdoc IAccount
    function validateUserOp(PackedUserOperation calldata userOp, bytes32 userOpHash, uint256 missingAccountFunds)
        external
        override
        returns (uint256 validationData)
    {
        if (msg.sender != address(_ENTRY_POINT)) {
            revert AccountUnauthorized(msg.sender);
        }

        EmbeddedAccountStorage storage s = _getStorage();
        if (userOp.sender != address(this) || !s.initialized) {
            validationData = ERC4337Utils.SIG_VALIDATION_FAILED;
        } else {
            bytes32 digest = _userOpDigest(s.policyEpoch, userOpHash);
            validationData = _verifySlots(s, digest, userOp.signature, true, false)
                ? ERC4337Utils.SIG_VALIDATION_SUCCESS
                : ERC4337Utils.SIG_VALIDATION_FAILED;
        }

        if (missingAccountFunds > 0) {
            assembly ("memory-safe") {
                pop(call(gas(), caller(), missingAccountFunds, 0, 0, 0, 0))
            }
        }
    }

    /// @inheritdoc IERC1271
    function isValidSignature(bytes32 hash, bytes calldata signature) external view override returns (bytes4) {
        EmbeddedAccountStorage storage s = _getStorage();
        if (!s.initialized) {
            return ERC1271_INVALID;
        }
        bytes32 digest = _erc1271Digest(s.policyEpoch, msg.sender, hash);
        return _verifySlots(s, digest, signature, true, false) ? IERC1271.isValidSignature.selector : ERC1271_INVALID;
    }

    // -------------------------------------------------------------------------
    // Crypto-Agility Control Plane State Machine (S3, S4, S5, S6)
    // -------------------------------------------------------------------------

    /// @notice Immediately freezes `slotIndex`, halting daily 4337/1271/8141 transactions (S1).
    function freeze(uint8 slotIndex, IHybridAgileValidator.AuthKind auth, bytes calldata signatures) external {
        EmbeddedAccountStorage storage s = _requireInitialized();
        _requireValidSlotIndex(s, slotIndex);

        IHybridAgileValidator.SlotStatus st = s.slots[slotIndex].status;
        if (st == IHybridAgileValidator.SlotStatus.FROZEN) {
            revert IHybridAgileValidator.SlotAlreadyFrozen(slotIndex);
        }
        if (st != IHybridAgileValidator.SlotStatus.ACTIVE) {
            revert IHybridAgileValidator.SlotNotActive(slotIndex, st);
        }

        uint8 authMode;
        if (auth == IHybridAgileValidator.AuthKind.EMERGENCY) {
            authMode = AUTH_MODE_EMERGENCY;
        } else {
            if (s.unconfirmed.active) {
                revert IHybridAgileValidator.UnconfirmedSwapExists();
            }
            authMode = AUTH_MODE_ALL_ALLOW_SELF;
        }

        _authorizeControl(s, actionHashFreeze(slotIndex, auth), authMode, signatures);

        s.slots[slotIndex].status = IHybridAgileValidator.SlotStatus.FROZEN;
        emit SlotFrozen(address(this), slotIndex, auth);
    }

    /// @notice Immediately unfreezes `slotIndex` using explicit signatures from all original slots (S5).
    function unfreeze(uint8 slotIndex, bytes calldata signatures) external {
        EmbeddedAccountStorage storage s = _requireInitialized();
        if (s.unconfirmed.active) {
            revert IHybridAgileValidator.UnconfirmedSwapExists();
        }
        _requireValidSlotIndex(s, slotIndex);
        if (s.slots[slotIndex].status != IHybridAgileValidator.SlotStatus.FROZEN) {
            revert IHybridAgileValidator.SlotNotFrozen(slotIndex);
        }

        _authorizeControl(s, actionHashUnfreeze(slotIndex), AUTH_MODE_ALL_EXPLICIT, signatures);

        s.slots[slotIndex].status = IHybridAgileValidator.SlotStatus.ACTIVE;
        emit SlotUnfrozen(address(this), slotIndex);
    }

    /// @notice Proposes a timelocked replacement of `slotIndex` with `newSlot` (S2/S3/S4/S6 + optional registry).
    function proposeSwap(
        uint8 slotIndex,
        IHybridAgileValidator.SlotConfig calldata newSlot,
        IHybridAgileValidator.AuthKind auth,
        bytes calldata signatures
    ) external {
        EmbeddedAccountStorage storage s = _requireInitialized();
        if (s.pendingSwap.active) {
            revert IHybridAgileValidator.SwapAlreadyPending();
        }
        if (s.unconfirmed.active) {
            revert IHybridAgileValidator.UnconfirmedSwapExists();
        }
        _requireValidSlotIndex(s, slotIndex);

        _buildCandidateAndValidate(s, slotIndex, newSlot);
        uint64 executableAfter = _checkedExecutableAfter(s.timelockDelay);

        bool byEmergency = (auth == IHybridAgileValidator.AuthKind.EMERGENCY);
        _authorizeControl(
            s,
            actionHashProposeSwap(slotIndex, newSlot, auth),
            byEmergency ? AUTH_MODE_EMERGENCY : AUTH_MODE_ALL_ALLOW_SELF,
            signatures
        );

        IHybridAgileValidator.SwapProposal storage p = s.pendingSwap;
        p.slotIndex = slotIndex;
        p.newSlot = newSlot;
        p.executableAfter = executableAfter;
        p.byEmergency = byEmergency;
        p.active = true;

        emit SwapProposed(address(this), slotIndex, newSlot.family, executableAfter, byEmergency);
    }

    /// @notice Cancels the currently pending swap proposal using explicit signatures from all original slots (S5).
    function cancelSwap(bytes calldata signatures) external {
        EmbeddedAccountStorage storage s = _requireInitialized();
        if (!s.pendingSwap.active) {
            revert IHybridAgileValidator.NoPendingSwap();
        }
        if (s.unconfirmed.active) {
            revert IHybridAgileValidator.UnconfirmedSwapExists();
        }

        _authorizeControl(s, actionHashCancelSwap(), AUTH_MODE_ALL_EXPLICIT, signatures);

        uint8 slotIndex = s.pendingSwap.slotIndex;
        delete s.pendingSwap;
        emit SwapCancelled(address(this), slotIndex);
    }

    /// @notice Permissionlessly executes a matured swap proposal once `block.timestamp >= executableAfter` (S4).
    function executeSwap() external {
        EmbeddedAccountStorage storage s = _requireInitialized();
        IHybridAgileValidator.SwapProposal storage p = s.pendingSwap;
        if (!p.active) {
            revert IHybridAgileValidator.NoPendingSwap();
        }
        if (s.unconfirmed.active) {
            revert IHybridAgileValidator.UnconfirmedSwapExists();
        }

        _requireTimelockExpired(p.executableAfter);

        uint8 idx = p.slotIndex;
        bool byEmergency = p.byEmergency;
        IHybridAgileValidator.SlotConfig memory newSlot = p.newSlot;

        _buildCandidateAndValidate(s, idx, newSlot);

        EmbeddedSlot storage targetSlot = s.slots[idx];
        if (byEmergency) {
            IHybridAgileValidator.UnconfirmedSwap storage u = s.unconfirmed;
            u.slotIndex = idx;
            u.previousSlot = _readSlotConfig(targetSlot);
            u.active = true;
            targetSlot.status = IHybridAgileValidator.SlotStatus.UNCONFIRMED;
        }

        targetSlot.frameVerifier = newSlot.frameVerifier;
        targetSlot.family = newSlot.family;
        targetSlot.frameKey = newSlot.frameKey;
        targetSlot.signer = newSlot.signer;

        uint64 newEpoch = ++s.policyEpoch;
        delete s.pendingSwap;

        if (!byEmergency) {
            _maybeRetireClassical(s);
        }

        emit SwapExecuted(address(this), idx, newSlot.family, newEpoch, byEmergency);
    }

    /// @notice Confirms an `UNCONFIRMED` emergency swap with explicit signatures from all current slots (S3/S6).
    function confirmSwap(bytes calldata signatures) external {
        EmbeddedAccountStorage storage s = _requireInitialized();
        if (!s.unconfirmed.active) {
            revert IHybridAgileValidator.NoUnconfirmedSwap();
        }

        _authorizeControl(s, actionHashConfirmSwap(), AUTH_MODE_ALL_EXPLICIT, signatures);

        uint8 idx = s.unconfirmed.slotIndex;
        s.slots[idx].status = IHybridAgileValidator.SlotStatus.ACTIVE;
        delete s.unconfirmed;

        _maybeRetireClassical(s);

        emit SwapConfirmed(address(this), idx, s.classicalRetired);
    }

    /// @notice Rolls back an `UNCONFIRMED` emergency swap to its `previousSlot` (`ACTIVE`) using original keys (S3).
    /// @dev Any other slots that were `FROZEN` remain `FROZEN` until explicit `unfreeze`.
    function revertSwap(bytes calldata signatures) external {
        EmbeddedAccountStorage storage s = _requireInitialized();
        if (!s.unconfirmed.active) {
            revert IHybridAgileValidator.NoUnconfirmedSwap();
        }

        _authorizeControl(s, actionHashRevertSwap(), AUTH_MODE_REVERT_EXPLICIT, signatures);

        uint8 idx = s.unconfirmed.slotIndex;
        IHybridAgileValidator.SlotConfig storage prev = s.unconfirmed.previousSlot;
        EmbeddedSlot storage targetSlot = s.slots[idx];
        targetSlot.frameVerifier = prev.frameVerifier;
        targetSlot.family = prev.family;
        targetSlot.frameKey = prev.frameKey;
        targetSlot.signer = prev.signer;
        targetSlot.status = IHybridAgileValidator.SlotStatus.ACTIVE;

        uint64 newEpoch = ++s.policyEpoch;
        delete s.unconfirmed;

        emit SwapReverted(address(this), idx, newEpoch);
    }

    /// @notice Immediately rotates the dedicated SLH-DSA emergency key.
    function rotateEmergencyKey(
        bytes calldata newEmergencySigner,
        IHybridAgileValidator.AlgoFamily family,
        bytes calldata signatures
    ) external {
        EmbeddedAccountStorage storage s = _requireInitialized();
        if (s.unconfirmed.active) {
            revert IHybridAgileValidator.UnconfirmedSwapExists();
        }
        HybridPolicyLib.validateEmergencyConfig(newEmergencySigner, family);
        HybridSigLib.requireNotPqEoa(newEmergencySigner, family);
        HybridSigLib.requireSignerAttested(s.verifierRegistry, newEmergencySigner, family);

        bytes32 newEmergHash = keccak256(newEmergencySigner);
        uint256 slotCount = s.slots.length;
        for (uint8 i = 0; i < slotCount; ++i) {
            if (keccak256(s.slots[i].signer) == newEmergHash) {
                // Bounded loop (slotCount <= MAX_SLOTS == 4).
                // forge-lint: disable-next-line(require-revert-in-loop)
                revert IHybridAgileValidator.EmergencySignerMatchesSlot(i);
            }
        }

        _authorizeControl(
            s, actionHashRotateEmergencyKey(newEmergencySigner, family), AUTH_MODE_ALL_ALLOW_SELF, signatures
        );

        s.emergencySigner = newEmergencySigner;
        s.emergencyFamily = family;
        emit EmergencyKeyRotated(address(this), newEmergHash, family);
    }

    /// @notice Updates the swap timelock delay (lengthen applies immediately; shorten queues behind current delay).
    function setTimelockDelay(uint64 newDelay, bytes calldata signatures) external {
        EmbeddedAccountStorage storage s = _requireInitialized();
        if (s.unconfirmed.active) {
            revert IHybridAgileValidator.UnconfirmedSwapExists();
        }
        HybridPolicyLib.validateTimelockDelay(newDelay);

        uint64 oldDelay = s.timelockDelay;
        uint64 executableAfter = _checkedExecutableAfter(newDelay < oldDelay ? oldDelay : newDelay);

        _authorizeControl(s, actionHashSetTimelockDelay(newDelay), AUTH_MODE_ALL_ALLOW_SELF, signatures);

        if (newDelay >= oldDelay) {
            s.timelockDelay = newDelay;
            delete s.pendingDelay;
            emit TimelockDelayUpdated(address(this), oldDelay, newDelay);
        } else {
            IHybridAgileValidator.PendingDelayChange storage pd = s.pendingDelay;
            pd.newDelay = newDelay;
            pd.executableAfter = executableAfter;
            pd.active = true;
            emit TimelockDelayProposed(address(this), newDelay, executableAfter);
        }
    }

    /// @notice Permissionlessly applies a queued timelock shortening once `block.timestamp >= executableAfter`.
    function executeTimelockDelay() external {
        EmbeddedAccountStorage storage s = _requireInitialized();
        IHybridAgileValidator.PendingDelayChange storage pd = s.pendingDelay;
        if (!pd.active) {
            revert IHybridAgileValidator.NoPendingDelayChange();
        }

        _requireTimelockExpired(pd.executableAfter);

        uint64 oldDelay = s.timelockDelay;
        uint64 newDelay = pd.newDelay;
        s.timelockDelay = newDelay;
        delete s.pendingDelay;

        emit TimelockDelayUpdated(address(this), oldDelay, newDelay);
    }

    /// @notice Enables, updates, or clears (`address(0)`) this account's optional `IVerifierFamilyRegistry`.
    function setVerifierRegistry(address registry, bytes calldata signatures) external {
        EmbeddedAccountStorage storage s = _requireInitialized();
        if (s.unconfirmed.active) {
            revert IHybridAgileValidator.UnconfirmedSwapExists();
        }
        if (registry != address(0)) {
            if (registry.code.length == 0 || HybridSigLib.isEip7702Delegated(registry)) {
                revert IHybridAgileValidator.InvalidVerifierRegistry(registry);
            }
            uint256 slotCount = s.slots.length;
            for (uint256 i = 0; i < slotCount; ++i) {
                HybridSigLib.requireSlotAttested(registry, _readSlotConfig(s.slots[i]));
            }
            HybridSigLib.requireSignerAttested(registry, s.emergencySigner, s.emergencyFamily);
        }

        _authorizeControl(s, actionHashSetVerifierRegistry(registry), AUTH_MODE_ALL_ALLOW_SELF, signatures);

        address previous = s.verifierRegistry;
        s.verifierRegistry = registry;
        emit VerifierRegistryUpdated(address(this), previous, registry);
    }

    // -------------------------------------------------------------------------
    // Digest, View & Action-Hash Helpers
    // -------------------------------------------------------------------------

    function userOpDigest(bytes32 userOpHash) external view returns (bytes32) {
        return _userOpDigest(_getStorage().policyEpoch, userOpHash);
    }

    function erc1271Digest(address sender, bytes32 hash) external view returns (bytes32) {
        return _erc1271Digest(_getStorage().policyEpoch, sender, hash);
    }

    function controlDigest(IHybridAgileValidator.AuthKind auth, bytes32 actionHash) external view returns (bytes32) {
        return _controlDigest(_getStorage(), auth, actionHash);
    }

    function domainSeparator() external view returns (bytes32) {
        return _domainSeparatorV4();
    }

    function getPolicy() external view returns (IHybridAgileValidator.PolicyView memory) {
        EmbeddedAccountStorage storage s = _getStorage();
        // Safe: `s.slots.length <= MAX_SLOTS (4)` is enforced on init and never grows.
        // forge-lint: disable-next-line(unsafe-typecast)
        uint8 slotCount = uint8(s.slots.length);
        return IHybridAgileValidator.PolicyView({
            policyEpoch: s.policyEpoch,
            ownerNonce: s.ownerNonce,
            emergencyNonce: s.emergencyNonce,
            timelockDelay: s.timelockDelay,
            classicalRetired: s.classicalRetired,
            installCount: s.initialized ? 1 : 0,
            slotCount: slotCount,
            emergencySigner: s.emergencySigner,
            emergencyFamily: s.emergencyFamily,
            pendingSwap: s.pendingSwap,
            unconfirmed: s.unconfirmed,
            pendingDelay: s.pendingDelay
        });
    }

    function getSlot(uint8 index) external view returns (IHybridAgileValidator.SlotState memory) {
        EmbeddedAccountStorage storage s = _getStorage();
        _requireValidSlotIndex(s, index);
        EmbeddedSlot storage slot = s.slots[index];
        return IHybridAgileValidator.SlotState({config: _readSlotConfig(slot), status: slot.status});
    }

    function isInitialized() external view returns (bool) {
        return _getStorage().initialized;
    }

    function verifierRegistry() external view returns (address) {
        return _getStorage().verifierRegistry;
    }

    function actionHashFreeze(uint8 slotIndex, IHybridAgileValidator.AuthKind auth) public pure returns (bytes32) {
        return keccak256(abi.encode(ACTION_FREEZE_TYPEHASH, slotIndex, uint8(auth)));
    }

    function actionHashUnfreeze(uint8 slotIndex) public pure returns (bytes32) {
        return keccak256(abi.encode(ACTION_UNFREEZE_TYPEHASH, slotIndex));
    }

    function actionHashProposeSwap(
        uint8 slotIndex,
        IHybridAgileValidator.SlotConfig calldata newSlot,
        IHybridAgileValidator.AuthKind auth
    ) public pure returns (bytes32) {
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

    function actionHashCancelSwap() public pure returns (bytes32) {
        return keccak256(abi.encode(ACTION_CANCEL_SWAP_TYPEHASH));
    }

    function actionHashConfirmSwap() public pure returns (bytes32) {
        return keccak256(abi.encode(ACTION_CONFIRM_SWAP_TYPEHASH));
    }

    function actionHashRevertSwap() public pure returns (bytes32) {
        return keccak256(abi.encode(ACTION_REVERT_SWAP_TYPEHASH));
    }

    function actionHashRotateEmergencyKey(bytes calldata newEmergencySigner, IHybridAgileValidator.AlgoFamily family)
        public
        pure
        returns (bytes32)
    {
        return keccak256(abi.encode(ACTION_ROTATE_EMERGENCY_KEY_TYPEHASH, keccak256(newEmergencySigner), uint8(family)));
    }

    function actionHashSetTimelockDelay(uint64 newDelay) public pure returns (bytes32) {
        return keccak256(abi.encode(ACTION_SET_TIMELOCK_DELAY_TYPEHASH, newDelay));
    }

    function actionHashSetVerifierRegistry(address registry) public pure returns (bytes32) {
        return keccak256(abi.encode(ACTION_SET_VERIFIER_REGISTRY_TYPEHASH, registry));
    }

    // -------------------------------------------------------------------------
    // Internal Virtual Hooks & Verification / Control-Plane Helpers
    // -------------------------------------------------------------------------

    /// @dev Virtual hook controlling supported ERC-8286 SENDER frame execution modes (`0x0201`, `0x0200`, `0x0301`, `0x0300`).
    ///      Subclasses that restrict any frame mode MUST also override `_checkFrameModes()` to return `true`.
    function _supportsFrameMode(bytes32) internal view virtual returns (bool) {
        return true;
    }

    /// @dev Returns `false` on the default implementation (which supports all 4 ERC-8286 frame modes), avoiding
    ///      redundant `FRAMEPARAM_ATOMIC_BATCH` `STATICCALL`s per SENDER frame inside `verify()`.
    function _checkFrameModes() internal view virtual returns (bool) {
        return false;
    }

    function _readSlotConfig(EmbeddedSlot storage slot) private view returns (IHybridAgileValidator.SlotConfig memory) {
        return IHybridAgileValidator.SlotConfig({
            signer: slot.signer, frameVerifier: slot.frameVerifier, frameKey: slot.frameKey, family: slot.family
        });
    }

    function _requireInitialized() private view returns (EmbeddedAccountStorage storage s) {
        s = _getStorage();
        if (!s.initialized) {
            revert IHybridAgileValidator.NotInitialized(address(this));
        }
    }

    function _requireValidSlotIndex(EmbeddedAccountStorage storage s, uint8 slotIndex) private view {
        // Safe: `s.slots.length <= MAX_SLOTS (4)` is enforced on init and never grows.
        // forge-lint: disable-next-line(unsafe-typecast)
        uint8 slotCount = uint8(s.slots.length);
        if (slotIndex >= slotCount) {
            revert IHybridAgileValidator.InvalidSlotIndex(slotIndex, slotCount);
        }
    }

    function _allSlotsActive(EmbeddedAccountStorage storage s) private view returns (bool) {
        uint256 slotCount = s.slots.length;
        for (uint256 i = 0; i < slotCount; ++i) {
            if (s.slots[i].status != IHybridAgileValidator.SlotStatus.ACTIVE) {
                return false;
            }
        }
        return true;
    }

    function _checkedExecutableAfter(uint64 delay) private view returns (uint64) {
        // Overflow guard only; multi-hour timelocks (>= 1 hours) are unaffected by block timestamp drift.
        // forge-lint: disable-next-line(block-timestamp,unsafe-typecast)
        if (block.timestamp > type(uint64).max || uint64(block.timestamp) > type(uint64).max - delay) {
            revert IHybridAgileValidator.TimelockOverflow(block.timestamp, delay);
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
            revert IHybridAgileValidator.TimelockNotExpired(executableAfter, uint64(block.timestamp));
        }
    }

    function _buildCandidateAndValidate(
        EmbeddedAccountStorage storage s,
        uint8 slotIndex,
        IHybridAgileValidator.SlotConfig memory newSlot
    ) private view {
        uint256 slotCount = s.slots.length;
        IHybridAgileValidator.SlotConfig[] memory candidate = new IHybridAgileValidator.SlotConfig[](slotCount);
        for (uint256 i = 0; i < slotCount; ++i) {
            candidate[i] = (i == slotIndex) ? newSlot : _readSlotConfig(s.slots[i]);
        }
        HybridPolicyLib.validateSlotSet(candidate, s.classicalRetired);
        HybridPolicyLib.validateEmergencyDistinctFromSlots(candidate, s.emergencySigner);
        HybridSigLib.requireValidPqSlot(newSlot);
        HybridSigLib.requireSlotAttested(s.verifierRegistry, newSlot);
    }

    function _maybeRetireClassical(EmbeddedAccountStorage storage s) private {
        if (s.classicalRetired) {
            return;
        }
        uint256 slotCount = s.slots.length;
        for (uint256 i = 0; i < slotCount; ++i) {
            if (HybridPolicyLib.assumptionClass(s.slots[i].family) == IHybridAgileValidator.AssumptionClass.ECC) {
                return;
            }
        }
        s.classicalRetired = true;
        emit ClassicalPermanentlyRetired(address(this), s.policyEpoch);
    }

    function _userOpDigest(uint64 policyEpoch, bytes32 userOpHash) private view returns (bytes32) {
        return _hashTypedDataV4(keccak256(abi.encode(USER_OP_AUTH_TYPEHASH, address(this), policyEpoch, userOpHash)));
    }

    function _erc1271Digest(uint64 policyEpoch, address sender, bytes32 hash) private view returns (bytes32) {
        return _hashTypedDataV4(keccak256(abi.encode(ERC1271_AUTH_TYPEHASH, address(this), policyEpoch, sender, hash)));
    }

    function _controlDigest(EmbeddedAccountStorage storage s, IHybridAgileValidator.AuthKind auth, bytes32 actionHash)
        private
        view
        returns (bytes32)
    {
        uint64 nonce = (auth == IHybridAgileValidator.AuthKind.EMERGENCY) ? s.emergencyNonce : s.ownerNonce;
        return _hashTypedDataV4(
            keccak256(abi.encode(CONTROL_ACTION_TYPEHASH, address(this), s.policyEpoch, uint8(auth), nonce, actionHash))
        );
    }

    function _verifySlots(
        EmbeddedAccountStorage storage s,
        bytes32 digest,
        bytes calldata encodedSignatures,
        bool requireAllActive,
        bool usePreviousForUnconfirmed
    ) private view returns (bool) {
        uint256 slotCount = s.slots.length;
        if (slotCount == 0 || (requireAllActive && !_allSlotsActive(s))) {
            return false;
        }

        (bool decodedOk, uint256[4] memory starts, uint256[4] memory ends) =
            HybridSigLib.trySliceSignatures(encodedSignatures, slotCount);
        if (!decodedOk) {
            return false;
        }

        uint8 unconfIdx = usePreviousForUnconfirmed ? s.unconfirmed.slotIndex : 0;
        for (uint256 i = 0; i < slotCount; ++i) {
            bytes memory signer =
                (usePreviousForUnconfirmed && i == unconfIdx) ? s.unconfirmed.previousSlot.signer : s.slots[i].signer;
            if (!HybridSigLib.isValidSignerSignature(signer, digest, encodedSignatures[starts[i]:ends[i]])) {
                return false;
            }
        }

        return true;
    }

    function _authorizeControl(
        EmbeddedAccountStorage storage s,
        bytes32 actionHash,
        uint8 authMode,
        bytes calldata signatures
    ) private {
        bool isEmergency = (authMode == AUTH_MODE_EMERGENCY);
        if (msg.sender == address(this) && signatures.length == 0) {
            if (authMode != AUTH_MODE_ALL_ALLOW_SELF || !_allSlotsActive(s)) {
                revert IHybridAgileValidator.SelfCallNotAllowed();
            }
        } else {
            IHybridAgileValidator.AuthKind authKind =
                isEmergency ? IHybridAgileValidator.AuthKind.EMERGENCY : IHybridAgileValidator.AuthKind.ALL_ORIGINAL;
            bytes32 digest = _controlDigest(s, authKind, actionHash);
            bool ok = isEmergency
                ? (signatures.length > 0 && HybridSigLib.isValidSignerSignature(s.emergencySigner, digest, signatures))
                : _verifySlots(s, digest, signatures, false, authMode == AUTH_MODE_REVERT_EXPLICIT);
            if (!ok) {
                revert IHybridAgileValidator.UnauthorizedControlAction();
            }
        }

        if (isEmergency) {
            ++s.emergencyNonce;
        } else {
            ++s.ownerNonce;
        }
    }
}
