// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Account} from "@openzeppelin/contracts/account/Account.sol";
import {AccountERC7579} from "@openzeppelin/contracts/account/extensions/draft-AccountERC7579.sol";
import {AccountERC7579Hooked} from "@openzeppelin/contracts/account/extensions/draft-AccountERC7579Hooked.sol";
import {ERC4337Utils} from "@openzeppelin/contracts/account/utils/ERC4337Utils.sol";
import {ERC7579Utils} from "@openzeppelin/contracts/account/utils/draft-ERC7579Utils.sol";
import {IEntryPoint} from "@openzeppelin/contracts/interfaces/IERC4337.sol";
import {
    IERC7579Module,
    IERC7579AccountConfig,
    IERC7579ModuleConfig,
    MODULE_TYPE_VALIDATOR
} from "@openzeppelin/contracts/interfaces/draft-IERC7579.sol";
import {Calldata} from "@openzeppelin/contracts/utils/Calldata.sol";
import {EnumerableSet} from "@openzeppelin/contracts/utils/structs/EnumerableSet.sol";

import {FrameConstants} from "../frame/FrameConstants.sol";
import {FrameEnvLib} from "../frame/FrameEnvLib.sol";
import {IERC8286FrameAccount, IFrameValidator} from "../interfaces/IERC8286FrameAccount.sol";
import {HybridSigLib} from "../modules/HybridSigLib.sol";

// Pinned to EIP-8141: ethereum/EIPs@2a8d5a46622e01fe04eb602965c33fdd1cc6d57f (2026-12-11)
// Pinned to ERC-8286: ethereum/ERCs@30bfdf9cd3c6c31eb180dded09c2e162a2c248e2 (2026-09-13)

/// @title ReferenceFrameAccount
/// @notice Minimal per-instance, factory-deployed contract-dispatched (`executionRoute() == 0x01`) ERC-8286
///         modular frame account built on OpenZeppelin `AccountERC7579Hooked` with support for ERC-7579 Type 11
///         (`MODULE_TYPE_FRAME_VALIDATOR`).
/// @dev Reference implementation for testing and upstream ERC-8286 discussion. Unaudited; not for production use.
///      MUST be deployed per account instance (e.g., via a factory or ERC-4337 `initCode`) and is NOT safe as a
///      shared EIP-7702 singleton delegate because `_DEPLOYER` is immutable and OpenZeppelin `AccountERC7579Hooked`
///      uses sequential storage slots rather than ERC-7201 namespaced storage.
contract ReferenceFrameAccount is AccountERC7579Hooked, IERC8286FrameAccount {
    using EnumerableSet for EnumerableSet.AddressSet;

    // -------------------------------------------------------------------------
    // Errors
    // -------------------------------------------------------------------------

    /// @dev Thrown at construction if `frameEnv_` is the zero address, has no deployed code, or is an EIP-7702 EOA.
    error InvalidFrameEnv();

    /// @dev Thrown at construction if `entryPoint_` is set to EIP-8141's unauthenticated `0xaa` caller (S7).
    error InvalidEntryPoint(address entryPoint);

    /// @dev Thrown when `initialize` is invoked more than once.
    error AlreadyInitialized();

    /// @dev Thrown when `initialize` is given a zero validator address.
    error InvalidValidator();

    /// @dev Thrown by `verify` when the active frame's mode is not `FRAME_MODE_VERIFY` (S7).
    error NotVerifyFrame(uint256 mode);

    /// @dev Thrown by `verify` when the active VERIFY frame's resolved target is not this account (S7).
    error InvalidVerifyTarget(address resolvedTarget, address account);

    /// @dev Thrown by `verify` when `data` is shorter than the 20-byte validator address prefix.
    error InvalidVerifyDataLength(uint256 length);

    /// @dev Thrown by `verify` when the final approval mode is `APPROVE_NONE` or unsupported by the account.
    error VerificationFailed(uint8 approvalMode);

    // -------------------------------------------------------------------------
    // Immutables & Storage
    // -------------------------------------------------------------------------

    /// @notice Immutable `IFrameEnv` contract isolating EIP-8141 opcode interactions.
    address public immutable FRAME_ENV;

    /// @notice Whether `APPROVE` is invoked via `DELEGATECALL` (`FrameEnvReal.yul`) or `CALL` (`MockFrameEnv`).
    bool public immutable USE_DELEGATE_APPROVE;

    /// @dev Configured ERC-4337 EntryPoint (defaults to `ERC4337Utils.ENTRYPOINT_V09`).
    IEntryPoint private immutable _ENTRY_POINT;

    /// @dev Address that deployed this account instance (authorized alongside `address(this)` to call `initialize`).
    address private immutable _DEPLOYER;

    /// @dev Guards one-time `initialize`; permanently sealed by either `initialize` or any `_installModule` call.
    bool private _initialized;

    /// @dev Installed ERC-8286 Frame Validator modules (ERC-7579 module type ID 11).
    EnumerableSet.AddressSet private _frameValidators;

    // -------------------------------------------------------------------------
    // Constructor & One-Time Initialization
    // -------------------------------------------------------------------------

    /// @param frameEnv_ Deployed `IFrameEnv` address (`MockFrameEnv` in Foundry tests, `FrameEnvReal.yul` on Hegotá).
    /// @param useDelegateApprove_ Set `true` for `FrameEnvReal.yul` (`DELEGATECALL`), `false` for `MockFrameEnv` (`CALL`).
    /// @param entryPoint_ Optional ERC-4337 EntryPoint override (`address(0)` defaults to `ERC4337Utils.ENTRYPOINT_V09`).
    constructor(address frameEnv_, bool useDelegateApprove_, address entryPoint_) {
        if (frameEnv_ == address(0) || frameEnv_.code.length == 0 || HybridSigLib.isEip7702Delegated(frameEnv_)) {
            revert InvalidFrameEnv();
        }
        if (entryPoint_ == FrameConstants.ENTRY_POINT) {
            revert InvalidEntryPoint(entryPoint_);
        }
        FRAME_ENV = frameEnv_;
        USE_DELEGATE_APPROVE = useDelegateApprove_;
        _ENTRY_POINT = entryPoint_ == address(0) ? ERC4337Utils.ENTRYPOINT_V09 : IEntryPoint(entryPoint_);
        _DEPLOYER = msg.sender;
    }

    /// @notice One-time bootstrap installing `validator` as both ERC-7579 Type 1 and ERC-8286 Type 11.
    /// @dev Intended strictly for per-instance factory/direct deployments (NOT as a shared EIP-7702 singleton
    ///      delegate). Restricted to `_DEPLOYER` or `address(this)` and permanently sealed once either `initialize`
    ///      or any `installModule` call succeeds. Deployment and initialization MUST be performed atomically (e.g.,
    ///      via a factory or ERC-4337 `initCode`) to avoid leaving an uninitialized account between deploy and setup.
    /// @param validator Dual-type validator contract (e.g. `HybridAgileValidator`).
    /// @param validatorInitData Initialization calldata forwarded to Type 1 `onInstall` (Type 11 receives `""`).
    function initialize(address validator, bytes calldata validatorInitData) external {
        if (_initialized) {
            revert AlreadyInitialized();
        }
        if (msg.sender != _DEPLOYER && msg.sender != address(this)) {
            revert AccountUnauthorized(msg.sender);
        }
        if (validator == address(0)) {
            revert InvalidValidator();
        }
        _initialized = true;
        _installModule(MODULE_TYPE_VALIDATOR, validator, validatorInitData);
        _installModule(FrameConstants.MODULE_TYPE_FRAME_VALIDATOR, validator, "");
    }

    // -------------------------------------------------------------------------
    // ERC-4337 / ERC-7579 / ERC-8286 Configuration
    // -------------------------------------------------------------------------

    /// @inheritdoc Account
    function entryPoint() public view virtual override returns (IEntryPoint) {
        return _ENTRY_POINT;
    }

    /// @inheritdoc AccountERC7579Hooked
    function accountId()
        public
        view
        virtual
        override(AccountERC7579Hooked, IERC7579AccountConfig)
        returns (string memory)
    {
        return "pq-agile-modules.reference-frame-account.v0.1.0";
    }

    /// @inheritdoc IERC8286FrameAccount
    function executionRoute() external pure virtual override returns (uint8) {
        return FrameConstants.EXECUTION_ROUTE_CONTRACT;
    }

    /// @inheritdoc IERC8286FrameAccount
    function supportsApprovalMode(uint8 approvalMode) public view virtual override returns (bool) {
        return
            approvalMode >= FrameConstants.APPROVE_PAYMENT
                && approvalMode <= FrameConstants.APPROVE_EXECUTION_AND_PAYMENT;
    }

    /// @inheritdoc AccountERC7579
    function supportsExecutionMode(bytes32 encodedMode)
        public
        view
        virtual
        override(AccountERC7579, IERC7579AccountConfig)
        returns (bool)
    {
        if (
            encodedMode == FrameConstants.FRAME_MODE_SINGLE || encodedMode == FrameConstants.FRAME_MODE_SINGLE_ATOMIC
                || encodedMode == FrameConstants.FRAME_MODE_BATCH
                || encodedMode == FrameConstants.FRAME_MODE_BATCH_ATOMIC
        ) {
            return _supportsFrameMode(encodedMode);
        }
        return super.supportsExecutionMode(encodedMode);
    }

    /// @inheritdoc AccountERC7579Hooked
    function supportsModule(uint256 moduleTypeId)
        public
        view
        virtual
        override(AccountERC7579Hooked, IERC7579AccountConfig)
        returns (bool)
    {
        return moduleTypeId == FrameConstants.MODULE_TYPE_FRAME_VALIDATOR || super.supportsModule(moduleTypeId);
    }

    /// @inheritdoc AccountERC7579Hooked
    function isModuleInstalled(uint256 moduleTypeId, address module, bytes calldata additionalContext)
        public
        view
        virtual
        override(AccountERC7579Hooked, IERC7579ModuleConfig)
        returns (bool)
    {
        if (moduleTypeId == FrameConstants.MODULE_TYPE_FRAME_VALIDATOR) {
            return _frameValidators.contains(module);
        }
        return super.isModuleInstalled(moduleTypeId, module, additionalContext);
    }

    // -------------------------------------------------------------------------
    // ERC-8286 Frame Verification (S7, S10, Review Focus #4)
    // -------------------------------------------------------------------------

    /// @inheritdoc IERC8286FrameAccount
    /// @dev Implements ERC-8286 contract-dispatched `verify` steps 1–7:
    ///      1. Verify `FRAMEPARAM(cur, MODE) == FRAME_MODE_VERIFY` and `RESOLVED_TARGET == address(this)` (S7).
    ///      2. Parse leading 20-byte `validator` address and confirm Type 11 installation.
    ///      3. `STATICCALL` `IFrameValidator(validator).validateFrame(data[20:])` (S10) and mask with `allowedScope`.
    ///      4. If execution approval (bit 1) is set, inspect ALL frames `0..frameCount-1` for `MODE == SENDER`,
    ///         clearing bit 1 if any SENDER frame targets non-self or presents an unsupported ERC-8286 mode.
    ///      5. Revert without calling `APPROVE` if `approvalMode == 0` or `!supportsApprovalMode(approvalMode)`.
    ///      6. Invoke `FrameEnvLib.approve` and return `approvalMode`.
    function verify(bytes calldata data) external override returns (uint8 approvalMode) {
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

        if (data.length < 20) {
            revert InvalidVerifyDataLength(data.length);
        }
        // Safe: `data.length >= 20` is checked directly above.
        // forge-lint: disable-next-line(unsafe-typecast)
        address validator = address(bytes20(data[:20]));
        if (!isModuleInstalled(FrameConstants.MODULE_TYPE_FRAME_VALIDATOR, validator, Calldata.emptyBytes())) {
            revert ERC7579Utils.ERC7579UninstalledModule(FrameConstants.MODULE_TYPE_FRAME_VALIDATOR, validator);
        }

        uint8 rawMode = IFrameValidator(validator).validateFrame(data[20:]);
        uint256 maskedScope = FrameEnvLib.frameParam(frameEnv, frameIndex, FrameConstants.FRAMEPARAM_ALLOWED_SCOPE)
            & FrameConstants.APPROVE_SCOPE_MASK;
        // Safe: masked to 2-bit `APPROVE_SCOPE_MASK (0x3)` directly above.
        // forge-lint: disable-next-line(unsafe-typecast)
        uint8 allowedScope = uint8(maskedScope);
        approvalMode = rawMode & allowedScope;

        if ((approvalMode & FrameConstants.APPROVE_EXECUTION) != 0) {
            uint256 frameCount = FrameEnvLib.txParam(frameEnv, FrameConstants.TXPARAM_FRAME_COUNT);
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
                unchecked {
                    ++senderCount;
                }
                if (FrameEnvLib.frameParam(frameEnv, i, FrameConstants.FRAMEPARAM_RESOLVED_TARGET) != selfWord) {
                    allSelfTargets = false;
                    break;
                }
                bool inAtomicBatch = FrameEnvLib.frameParam(frameEnv, i, FrameConstants.FRAMEPARAM_ATOMIC_BATCH) != 0
                    || (i > 0 && FrameEnvLib.frameParam(frameEnv, i - 1, FrameConstants.FRAMEPARAM_ATOMIC_BATCH) != 0);
                if (inAtomicBatch) {
                    hasAtomic = true;
                } else {
                    hasNonAtomic = true;
                }
            }

            if (!allSelfTargets) {
                approvalMode &= FrameConstants.APPROVE_PAYMENT;
            } else if (senderCount > 0) {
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
    // Internal Hooks & Type 11 Module Lifecycle
    // -------------------------------------------------------------------------

    /// @dev Virtual hook controlling supported ERC-8286 SENDER frame execution modes (`0x0201`, `0x0200`, `0x0301`, `0x0300`).
    function _supportsFrameMode(bytes32) internal view virtual returns (bool) {
        return true;
    }

    /// @inheritdoc AccountERC7579Hooked
    function _installModule(uint256 moduleTypeId, address module, bytes memory initData) internal virtual override {
        if (!_initialized) {
            _initialized = true;
        }
        if (moduleTypeId == FrameConstants.MODULE_TYPE_FRAME_VALIDATOR) {
            _installFrameValidator(module, initData);
            return;
        }
        super._installModule(moduleTypeId, module, initData);
    }

    /// @inheritdoc AccountERC7579Hooked
    function _uninstallModule(uint256 moduleTypeId, address module, bytes memory deInitData) internal virtual override {
        if (moduleTypeId == FrameConstants.MODULE_TYPE_FRAME_VALIDATOR) {
            _uninstallFrameValidator(module, deInitData);
            return;
        }
        super._uninstallModule(moduleTypeId, module, deInitData);
    }

    function _installFrameValidator(address module, bytes memory initData) private withHook {
        require(
            IERC7579Module(module).isModuleType(FrameConstants.MODULE_TYPE_FRAME_VALIDATOR),
            ERC7579Utils.ERC7579MismatchedModuleTypeId(FrameConstants.MODULE_TYPE_FRAME_VALIDATOR, module)
        );
        require(
            _frameValidators.add(module),
            ERC7579Utils.ERC7579AlreadyInstalledModule(FrameConstants.MODULE_TYPE_FRAME_VALIDATOR, module)
        );
        IERC7579Module(module).onInstall(initData);
        // Matches OpenZeppelin AccountERC7579 event ordering; module is explicitly installed under `onlyEntryPointOrSelf`.
        // forge-lint: disable-next-line(reentrancy-events)
        emit ModuleInstalled(FrameConstants.MODULE_TYPE_FRAME_VALIDATOR, module);
    }

    function _uninstallFrameValidator(address module, bytes memory deInitData) private withHook {
        require(
            _frameValidators.remove(module),
            ERC7579Utils.ERC7579UninstalledModule(FrameConstants.MODULE_TYPE_FRAME_VALIDATOR, module)
        );
        IERC7579Module(module).onUninstall(deInitData);
        // Matches OpenZeppelin AccountERC7579 event ordering; module is explicitly uninstalled under `onlyEntryPointOrSelf`.
        // forge-lint: disable-next-line(reentrancy-events)
        emit ModuleUninstalled(FrameConstants.MODULE_TYPE_FRAME_VALIDATOR, module);
    }
}
