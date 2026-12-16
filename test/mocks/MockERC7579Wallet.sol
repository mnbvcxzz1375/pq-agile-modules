// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {IAccount, PackedUserOperation} from "@openzeppelin/contracts/interfaces/IERC4337.sol";
import {IERC1271} from "@openzeppelin/contracts/interfaces/IERC1271.sol";
import {
    IERC7579AccountConfig,
    IERC7579Execution,
    IERC7579Module,
    IERC7579ModuleConfig,
    IERC7579Validator,
    MODULE_TYPE_VALIDATOR
} from "@openzeppelin/contracts/interfaces/draft-IERC7579.sol";
import {ERC4337Utils} from "@openzeppelin/contracts/account/utils/ERC4337Utils.sol";
import {ERC7579Utils, Mode, CallType, ExecType} from "@openzeppelin/contracts/account/utils/draft-ERC7579Utils.sol";
import {LowLevelCall} from "@openzeppelin/contracts/utils/LowLevelCall.sol";

/// @title MockERC7579Wallet
/// @notice Minimal standalone ERC-7579 smart account with a distinct validator-routing architecture from
///         OpenZeppelin's `AccountERC7579`:
///         - Single fixed installed validator slot (no multi-validator set).
///         - Plain `userOp.nonce` routing (does NOT pack the validator address into the upper 20 bytes of `nonce`).
///         - Direct ERC-1271 routing (forwards `signature` straight to `validator.isValidSignatureWithSender`
///           without stripping a 20-byte validator prefix).
/// @dev Test-only mock proving `HybridAgileValidator` is genuinely wallet-agnostic across heterogeneous ERC-7579
///      implementations (modeling Kernel/Safe7579/OZ routing differences).
contract MockERC7579Wallet is IAccount, IERC1271, IERC7579Execution, IERC7579AccountConfig, IERC7579ModuleConfig {
    using ERC7579Utils for *;

    error InvalidEntryPoint();
    error UnauthorizedCaller(address caller);
    error AlreadyInitialized();
    error InvalidValidator();
    error ExecutorsNotSupported();

    /// @notice Configured ERC-4337 EntryPoint authorized to call `validateUserOp` and `execute`.
    address public immutable ENTRY_POINT;

    /// @dev Deployer permitted to call one-time `initialize` alongside `address(this)`.
    address private immutable _DEPLOYER;

    /// @dev One-time initialization seal.
    bool private _initialized;

    /// @notice Currently installed ERC-7579 Type 1 validator module (`address(0)` when uninstalled).
    address public validator;

    modifier onlyEntryPoint() {
        if (msg.sender != ENTRY_POINT) {
            revert UnauthorizedCaller(msg.sender);
        }
        _;
    }

    modifier onlyEntryPointOrSelf() {
        if (msg.sender != ENTRY_POINT && msg.sender != address(this)) {
            revert UnauthorizedCaller(msg.sender);
        }
        _;
    }

    constructor(address entryPoint_) {
        if (entryPoint_ == address(0)) {
            revert InvalidEntryPoint();
        }
        ENTRY_POINT = entryPoint_;
        _DEPLOYER = msg.sender;
    }

    /// @notice One-time bootstrap installing `validator_` as this wallet's single ERC-7579 Type 1 validator.
    function initialize(address validator_, bytes calldata initData) external {
        if (_initialized) {
            revert AlreadyInitialized();
        }
        if (msg.sender != _DEPLOYER && msg.sender != address(this)) {
            revert UnauthorizedCaller(msg.sender);
        }
        _initialized = true;
        _installValidator(validator_, initData);
    }

    /// @inheritdoc IAccount
    /// @dev Routes directly to the single installed `validator` without interpreting `userOp.nonce`.
    function validateUserOp(PackedUserOperation calldata userOp, bytes32 userOpHash, uint256 missingAccountFunds)
        external
        override
        onlyEntryPoint
        returns (uint256 validationData)
    {
        address activeValidator = validator;
        if (activeValidator == address(0)) {
            validationData = ERC4337Utils.SIG_VALIDATION_FAILED;
        } else {
            validationData = IERC7579Validator(activeValidator).validateUserOp(userOp, userOpHash);
        }
        if (missingAccountFunds > 0) {
            LowLevelCall.callNoReturn(msg.sender, missingAccountFunds, "");
        }
    }

    /// @inheritdoc IERC1271
    /// @dev Forwards `signature` verbatim (no 20-byte validator prefix) to the single installed `validator`.
    function isValidSignature(bytes32 hash, bytes calldata signature) external view override returns (bytes4) {
        address activeValidator = validator;
        if (activeValidator == address(0)) {
            return bytes4(0xffffffff);
        }
        try IERC7579Validator(activeValidator).isValidSignatureWithSender(msg.sender, hash, signature) returns (
            bytes4 magic
        ) {
            return magic;
        } catch {
            return bytes4(0xffffffff);
        }
    }

    /// @inheritdoc IERC7579Execution
    function execute(bytes32 mode, bytes calldata executionCalldata) external payable override onlyEntryPointOrSelf {
        (CallType callType, ExecType execType,,) = Mode.wrap(mode).decodeMode();
        if (callType == ERC7579Utils.CALLTYPE_SINGLE) {
            executionCalldata.execSingle(execType);
        } else if (callType == ERC7579Utils.CALLTYPE_BATCH) {
            executionCalldata.execBatch(execType);
        } else {
            revert ERC7579Utils.ERC7579UnsupportedCallType(callType);
        }
    }

    /// @inheritdoc IERC7579Execution
    function executeFromExecutor(bytes32, bytes calldata) external payable override returns (bytes[] memory) {
        revert ExecutorsNotSupported();
    }

    /// @inheritdoc IERC7579AccountConfig
    function accountId() external pure override returns (string memory) {
        return "pq-agile-modules.mock-erc7579-wallet.v0.1.0";
    }

    /// @inheritdoc IERC7579AccountConfig
    function supportsExecutionMode(bytes32 encodedMode) external pure override returns (bool) {
        (CallType callType, ExecType execType,,) = Mode.wrap(encodedMode).decodeMode();
        return (callType == ERC7579Utils.CALLTYPE_SINGLE || callType == ERC7579Utils.CALLTYPE_BATCH)
            && (execType == ERC7579Utils.EXECTYPE_DEFAULT || execType == ERC7579Utils.EXECTYPE_TRY);
    }

    /// @inheritdoc IERC7579AccountConfig
    function supportsModule(uint256 moduleTypeId) external pure override returns (bool) {
        return moduleTypeId == MODULE_TYPE_VALIDATOR;
    }

    /// @inheritdoc IERC7579ModuleConfig
    function installModule(uint256 moduleTypeId, address module, bytes calldata initData)
        external
        override
        onlyEntryPointOrSelf
    {
        if (moduleTypeId != MODULE_TYPE_VALIDATOR) {
            revert ERC7579Utils.ERC7579UnsupportedModuleType(moduleTypeId);
        }
        _initialized = true;
        _installValidator(module, initData);
    }

    /// @inheritdoc IERC7579ModuleConfig
    function uninstallModule(uint256 moduleTypeId, address module, bytes calldata deInitData)
        external
        override
        onlyEntryPointOrSelf
    {
        if (moduleTypeId != MODULE_TYPE_VALIDATOR) {
            revert ERC7579Utils.ERC7579UnsupportedModuleType(moduleTypeId);
        }
        if (module == address(0) || validator != module) {
            revert ERC7579Utils.ERC7579UninstalledModule(moduleTypeId, module);
        }
        validator = address(0);
        IERC7579Module(module).onUninstall(deInitData);
        // Matches OZ AccountERC7579 event ordering; guarded by `onlyEntryPointOrSelf`.
        // forge-lint: disable-next-line(reentrancy-events)
        emit ModuleUninstalled(MODULE_TYPE_VALIDATOR, module);
    }

    /// @inheritdoc IERC7579ModuleConfig
    function isModuleInstalled(uint256 moduleTypeId, address module, bytes calldata)
        external
        view
        override
        returns (bool)
    {
        return moduleTypeId == MODULE_TYPE_VALIDATOR && module != address(0) && validator == module;
    }

    receive() external payable {}

    function _installValidator(address module, bytes calldata initData) private {
        if (module == address(0)) {
            revert InvalidValidator();
        }
        if (validator != address(0)) {
            revert ERC7579Utils.ERC7579AlreadyInstalledModule(MODULE_TYPE_VALIDATOR, validator);
        }
        if (!IERC7579Module(module).isModuleType(MODULE_TYPE_VALIDATOR)) {
            revert ERC7579Utils.ERC7579MismatchedModuleTypeId(MODULE_TYPE_VALIDATOR, module);
        }
        validator = module;
        IERC7579Module(module).onInstall(initData);
        // Matches OZ AccountERC7579 event ordering; guarded by one-time `initialize` or `onlyEntryPointOrSelf`.
        // forge-lint: disable-next-line(reentrancy-events)
        emit ModuleInstalled(MODULE_TYPE_VALIDATOR, module);
    }
}
