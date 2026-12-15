// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

/// @title MockTarget
/// @notice Minimal stateful target contract for exercising ERC-7579 `execute` calls across ERC-4337 and EIP-8141 tests.
contract MockTarget {
    error MockTargetReverted();

    uint256 public value;
    address public lastCaller;
    uint256 public lastEthValue;
    uint256 public callCount;

    event ValueSet(address indexed caller, uint256 newValue, uint256 ethValue);

    /// @notice Updates `value` and records caller and forwarded ETH metadata.
    function setValue(uint256 newValue) external payable {
        value = newValue;
        lastCaller = msg.sender;
        lastEthValue = msg.value;
        unchecked {
            ++callCount;
        }
        emit ValueSet(msg.sender, newValue, msg.value);
    }

    /// @notice Always reverts to exercise default vs try execution modes.
    function alwaysRevert() external pure {
        revert MockTargetReverted();
    }

    receive() external payable {
        lastCaller = msg.sender;
        lastEthValue = msg.value;
        unchecked {
            ++callCount;
        }
    }
}
