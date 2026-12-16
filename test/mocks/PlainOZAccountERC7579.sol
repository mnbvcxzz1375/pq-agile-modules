// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {AccountERC7579} from "@openzeppelin/contracts/account/extensions/draft-AccountERC7579.sol";
import {ERC4337Utils} from "@openzeppelin/contracts/account/utils/ERC4337Utils.sol";
import {IEntryPoint} from "@openzeppelin/contracts/interfaces/IERC4337.sol";
import {MODULE_TYPE_VALIDATOR} from "@openzeppelin/contracts/interfaces/draft-IERC7579.sol";

/// @title PlainOZAccountERC7579
/// @notice Minimal concrete wrapper around unmodified OpenZeppelin `AccountERC7579` (Type 1 only, no ERC-8286 /
///         `ReferenceFrameAccount` extensions) for cross-wallet interoperability testing.
contract PlainOZAccountERC7579 is AccountERC7579 {
    error AlreadyInitialized();
    error InvalidValidator();

    IEntryPoint private immutable _ENTRY_POINT;
    address private immutable _DEPLOYER;
    bool private _initialized;

    constructor(address entryPoint_) {
        _ENTRY_POINT = entryPoint_ == address(0) ? ERC4337Utils.ENTRYPOINT_V09 : IEntryPoint(entryPoint_);
        _DEPLOYER = msg.sender;
    }

    function entryPoint() public view virtual override returns (IEntryPoint) {
        return _ENTRY_POINT;
    }

    function initialize(address validator, bytes calldata validatorInitData) external {
        if (_initialized) revert AlreadyInitialized();
        if (msg.sender != _DEPLOYER && msg.sender != address(this)) revert AccountUnauthorized(msg.sender);
        if (validator == address(0)) revert InvalidValidator();
        _initialized = true;
        _installModule(MODULE_TYPE_VALIDATOR, validator, validatorInitData);
    }

    /// @dev Permanently seals `initialize` if any module is installed through `installModule` directly (M7).
    function _installModule(uint256 moduleTypeId, address module, bytes memory initData) internal virtual override {
        _initialized = true;
        super._installModule(moduleTypeId, module, initData);
    }
}
