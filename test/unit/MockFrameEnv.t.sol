// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Test} from "forge-std/Test.sol";
import {FrameConstants} from "../../src/frame/FrameConstants.sol";
import {FrameEnvLib} from "../../src/frame/FrameEnvLib.sol";
import {IFrameEnv} from "../../src/interfaces/IFrameEnv.sol";
import {IFrameValidator, IERC8286FrameAccount} from "../../src/interfaces/IERC8286FrameAccount.sol";
import {MockFrameEnv} from "../mocks/MockFrameEnv.sol";

/// @dev Helper contract to exercise `FrameEnvLib.approve` with both `useDelegate = false` and `useDelegate = true`.
contract FrameEnvLibCaller {
    uint8 public delegatedScope;

    function callApprove(address env, bool useDelegate, uint8 scope) external {
        FrameEnvLib.approve(env, useDelegate, scope);
    }

    function readTxParam(address env, uint256 param) external view returns (uint256) {
        return FrameEnvLib.txParam(env, param);
    }

    function readFrameParam(address env, uint256 frameIndex, uint256 param) external view returns (uint256) {
        return FrameEnvLib.frameParam(env, frameIndex, param);
    }

    function readHasClaim(address env, address verifier, bytes32 key, bytes32 msgHash) external view returns (bool) {
        return FrameEnvLib.hasClaim(env, verifier, key, msgHash);
    }
}

/// @dev Minimal delegate target mirroring `FrameEnvLibCaller`'s slot 0 to verify `DELEGATECALL` dispatch & revert bubbling.
contract MockDelegateApproveTarget {
    uint8 public delegatedScope;
    error DelegateBoom(uint8 scope);

    function approve(uint8 scope) external {
        if (scope == 0) revert DelegateBoom(scope);
        delegatedScope = scope;
    }
}

contract MockFrameEnvTest is Test {
    MockFrameEnv internal env;
    address internal sender = address(0xA11CE);
    address internal paymaster = address(0xBEEF);
    address internal otherTarget = address(0xCAFE);
    bytes32 internal sigHash = keccak256("eip8141-canonical-sig-hash");

    function setUp() public {
        env = new MockFrameEnv();
    }

    function test_txParamAndFrameParam_returnConfiguredValues() public {
        MockFrameEnv.FrameDesc[] memory frames = new MockFrameEnv.FrameDesc[](3);
        // Frame 0: completed PROOF frame
        frames[0] = MockFrameEnv.FrameDesc({
            mode: FrameConstants.FRAME_MODE_PROOF,
            flags: 0,
            target: FrameConstants.SECP256K1_VERIFIER,
            value: 0,
            dataLength: 129,
            status: 1
        });
        // Frame 1: current VERIFY frame with target == address(0) -> resolves to txSender
        frames[1] = MockFrameEnv.FrameDesc({
            mode: FrameConstants.FRAME_MODE_VERIFY,
            flags: FrameConstants.APPROVE_EXECUTION_AND_PAYMENT,
            target: address(0),
            value: 0,
            dataLength: 64,
            status: 1
        });
        // Frame 2: future SENDER frame inside an atomic batch with explicit target and value
        frames[2] = MockFrameEnv.FrameDesc({
            mode: FrameConstants.FRAME_MODE_SENDER,
            flags: FrameConstants.ATOMIC_BATCH_FLAG,
            target: otherTarget,
            value: 1 ether,
            dataLength: 36,
            status: 0
        });

        env.setTxContext(sender, sigHash, 1);
        env.setTxMeta(7, 2 gwei, 50 gwei, 2, 123_456);
        env.setFrames(frames);
        env.setFrameGas(0, 3_000, 0, 3_000, 0);
        env.setFrameGas(1, 50_000, 10_000, 12_000, 0);
        env.setFrameGas(2, 100_000, 20_000, 0, 0);

        // TXPARAM checks (via both direct call and FrameEnvLib)
        assertEq(FrameEnvLib.txParam(address(env), FrameConstants.TXPARAM_TYPE), FrameConstants.FRAME_TX_TYPE);
        assertEq(FrameEnvLib.txParam(address(env), FrameConstants.TXPARAM_NONCE), 7);
        assertEq(FrameEnvLib.txParam(address(env), FrameConstants.TXPARAM_SENDER), uint256(uint160(sender)));
        assertEq(FrameEnvLib.txParam(address(env), FrameConstants.TXPARAM_MAX_PRIORITY_FEE_PER_GAS), 2 gwei);
        assertEq(FrameEnvLib.txParam(address(env), FrameConstants.TXPARAM_MAX_FEE), 50 gwei);
        assertEq(FrameEnvLib.txParam(address(env), FrameConstants.TXPARAM_BLOB_COUNT), 2);
        assertEq(FrameEnvLib.txParam(address(env), FrameConstants.TXPARAM_SIG_HASH), uint256(sigHash));
        assertEq(FrameEnvLib.txParam(address(env), FrameConstants.TXPARAM_FRAME_COUNT), 3);
        assertEq(FrameEnvLib.txParam(address(env), FrameConstants.TXPARAM_CURRENT_FRAME_INDEX), 1);
        assertEq(FrameEnvLib.txParam(address(env), FrameConstants.TXPARAM_STATE_GAS_LEFT), 123_456);

        // Undefined TXPARAM IDs (0x05, 0x06, 0x0C) must revert per EIP-8141
        vm.expectRevert(abi.encodeWithSelector(MockFrameEnv.UnknownTxParam.selector, uint256(0x05)));
        env.txParam(0x05);
        vm.expectRevert(abi.encodeWithSelector(MockFrameEnv.UnknownTxParam.selector, uint256(0x06)));
        env.txParam(0x06);
        vm.expectRevert(abi.encodeWithSelector(MockFrameEnv.UnknownTxParam.selector, uint256(0x0C)));
        env.txParam(0x0C);

        // Frame 0 (completed past frame): RESOLVED_TARGET, MODE, FLAGS, DATA_LENGTH, STATUS, GAS_USED
        assertEq(
            FrameEnvLib.frameParam(address(env), 0, FrameConstants.FRAMEPARAM_RESOLVED_TARGET),
            uint256(uint160(FrameConstants.SECP256K1_VERIFIER))
        );
        assertEq(FrameEnvLib.frameParam(address(env), 0, FrameConstants.FRAMEPARAM_EXECUTION_GAS_LIMIT), 3_000);
        assertEq(
            FrameEnvLib.frameParam(address(env), 0, FrameConstants.FRAMEPARAM_MODE), FrameConstants.FRAME_MODE_PROOF
        );
        assertEq(FrameEnvLib.frameParam(address(env), 0, FrameConstants.FRAMEPARAM_FLAGS), 0);
        assertEq(FrameEnvLib.frameParam(address(env), 0, FrameConstants.FRAMEPARAM_DATA_LENGTH), 129);
        assertEq(FrameEnvLib.frameParam(address(env), 0, FrameConstants.FRAMEPARAM_STATUS), 1);
        assertEq(FrameEnvLib.frameParam(address(env), 0, FrameConstants.FRAMEPARAM_ALLOWED_SCOPE), 0);
        assertEq(FrameEnvLib.frameParam(address(env), 0, FrameConstants.FRAMEPARAM_ATOMIC_BATCH), 0);
        assertEq(FrameEnvLib.frameParam(address(env), 0, FrameConstants.FRAMEPARAM_VALUE), 0);
        assertEq(FrameEnvLib.frameParam(address(env), 0, FrameConstants.FRAMEPARAM_STATE_GAS_LIMIT), 0);
        assertEq(FrameEnvLib.frameParam(address(env), 0, FrameConstants.FRAMEPARAM_EXECUTION_GAS_USED), 3_000);
        assertEq(FrameEnvLib.frameParam(address(env), 0, FrameConstants.FRAMEPARAM_STATE_GAS_USED), 0);

        // Frame 1 (current frame): target == address(0) MUST resolve to txSender
        assertEq(
            FrameEnvLib.frameParam(address(env), 1, FrameConstants.FRAMEPARAM_RESOLVED_TARGET), uint256(uint160(sender))
        );
        assertEq(
            FrameEnvLib.frameParam(address(env), 1, FrameConstants.FRAMEPARAM_MODE), FrameConstants.FRAME_MODE_VERIFY
        );
        assertEq(
            FrameEnvLib.frameParam(address(env), 1, FrameConstants.FRAMEPARAM_FLAGS),
            FrameConstants.APPROVE_EXECUTION_AND_PAYMENT
        );
        assertEq(
            FrameEnvLib.frameParam(address(env), 1, FrameConstants.FRAMEPARAM_ALLOWED_SCOPE),
            FrameConstants.APPROVE_EXECUTION_AND_PAYMENT
        );
        assertEq(FrameEnvLib.frameParam(address(env), 1, FrameConstants.FRAMEPARAM_ATOMIC_BATCH), 0);
        assertEq(FrameEnvLib.frameParam(address(env), 1, FrameConstants.FRAMEPARAM_STATE_GAS_LIMIT), 10_000);

        // Frame 2 (future SENDER frame): explicit target, ATOMIC_BATCH == 1, ALLOWED_SCOPE == 0, VALUE == 1 ether
        assertEq(
            FrameEnvLib.frameParam(address(env), 2, FrameConstants.FRAMEPARAM_RESOLVED_TARGET),
            uint256(uint160(otherTarget))
        );
        assertEq(
            FrameEnvLib.frameParam(address(env), 2, FrameConstants.FRAMEPARAM_MODE), FrameConstants.FRAME_MODE_SENDER
        );
        assertEq(
            FrameEnvLib.frameParam(address(env), 2, FrameConstants.FRAMEPARAM_FLAGS), FrameConstants.ATOMIC_BATCH_FLAG
        );
        assertEq(FrameEnvLib.frameParam(address(env), 2, FrameConstants.FRAMEPARAM_ALLOWED_SCOPE), 0);
        assertEq(FrameEnvLib.frameParam(address(env), 2, FrameConstants.FRAMEPARAM_ATOMIC_BATCH), 1);
        assertEq(FrameEnvLib.frameParam(address(env), 2, FrameConstants.FRAMEPARAM_VALUE), 1 ether);

        // STATUS, EXECUTION_GAS_USED, STATE_GAS_USED revert for current (i == 1) and future (i == 2) frames per EIP-8141
        vm.expectRevert(abi.encodeWithSelector(MockFrameEnv.FrameNotCompleted.selector, 1, 1));
        env.frameParam(1, FrameConstants.FRAMEPARAM_STATUS);
        vm.expectRevert(abi.encodeWithSelector(MockFrameEnv.FrameNotCompleted.selector, 2, 1));
        env.frameParam(2, FrameConstants.FRAMEPARAM_STATUS);
        vm.expectRevert(abi.encodeWithSelector(MockFrameEnv.FrameNotCompleted.selector, 1, 1));
        env.frameParam(1, FrameConstants.FRAMEPARAM_EXECUTION_GAS_USED);
        vm.expectRevert(abi.encodeWithSelector(MockFrameEnv.FrameNotCompleted.selector, 2, 1));
        env.frameParam(2, FrameConstants.FRAMEPARAM_STATE_GAS_USED);

        // Out-of-bounds frameIndex and unknown FRAMEPARAM revert
        vm.expectRevert(abi.encodeWithSelector(MockFrameEnv.FrameIndexOutOfBounds.selector, 3, 3));
        env.frameParam(3, FrameConstants.FRAMEPARAM_MODE);
        vm.expectRevert(abi.encodeWithSelector(MockFrameEnv.UnknownFrameParam.selector, uint256(0x0C)));
        env.frameParam(0, 0x0C);
    }

    function test_hasClaim_requiresExactMsgMatch() public {
        bytes32 key = bytes32(uint256(uint160(sender)));
        bytes32 otherKey = keccak256("lean-sphincs-pk");

        assertFalse(FrameEnvLib.hasClaim(address(env), FrameConstants.SECP256K1_VERIFIER, key, sigHash));

        env.addClaim(FrameConstants.SECP256K1_VERIFIER, key, sigHash);

        // Exact (verifier, key, sigHash) matches
        assertTrue(FrameEnvLib.hasClaim(address(env), FrameConstants.SECP256K1_VERIFIER, key, sigHash));

        // EIP-8141 HASCLAIM: zero msg operand checks digest zero, NOT sig_hash!
        assertFalse(FrameEnvLib.hasClaim(address(env), FrameConstants.SECP256K1_VERIFIER, key, bytes32(0)));

        // Wrong verifier or wrong key does not match
        assertFalse(FrameEnvLib.hasClaim(address(env), FrameConstants.LEANSPHINCS_VERIFIER, key, sigHash));
        assertFalse(FrameEnvLib.hasClaim(address(env), FrameConstants.SECP256K1_VERIFIER, otherKey, sigHash));

        // Adding a second claim and then clearClaims() clears all claims
        env.addClaim(FrameConstants.LEANSPHINCS_VERIFIER, otherKey, sigHash);
        assertTrue(FrameEnvLib.hasClaim(address(env), FrameConstants.LEANSPHINCS_VERIFIER, otherKey, sigHash));

        env.clearClaims();
        assertFalse(FrameEnvLib.hasClaim(address(env), FrameConstants.SECP256K1_VERIFIER, key, sigHash));
        assertFalse(FrameEnvLib.hasClaim(address(env), FrameConstants.LEANSPHINCS_VERIFIER, otherKey, sigHash));
    }

    function test_approve_enforcesScopeTargetAndSingleExecution() public {
        MockFrameEnv.FrameDesc[] memory frames = new MockFrameEnv.FrameDesc[](3);
        // Frame 0: sender VERIFY with allowedScope = APPROVE_EXECUTION (0x2), target = address(0) -> sender
        frames[0] = MockFrameEnv.FrameDesc({
            mode: FrameConstants.FRAME_MODE_VERIFY,
            flags: FrameConstants.APPROVE_EXECUTION,
            target: address(0),
            value: 0,
            dataLength: 0,
            status: 0
        });
        // Frame 1: paymaster VERIFY with allowedScope = APPROVE_EXECUTION_AND_PAYMENT (0x3), target = paymaster (!= txSender)
        frames[1] = MockFrameEnv.FrameDesc({
            mode: FrameConstants.FRAME_MODE_VERIFY,
            flags: FrameConstants.APPROVE_EXECUTION_AND_PAYMENT,
            target: paymaster,
            value: 0,
            dataLength: 0,
            status: 0
        });
        // Frame 2: sender VERIFY with allowedScope = APPROVE_EXECUTION_AND_PAYMENT (0x3), target = sender
        frames[2] = MockFrameEnv.FrameDesc({
            mode: FrameConstants.FRAME_MODE_VERIFY,
            flags: FrameConstants.APPROVE_EXECUTION_AND_PAYMENT,
            target: sender,
            value: 0,
            dataLength: 0,
            status: 0
        });

        env.setTxContext(sender, sigHash, 0);
        env.setFrames(frames);

        // 1. approve(0) reverts
        vm.prank(sender);
        vm.expectRevert(
            abi.encodeWithSelector(
                MockFrameEnv.InvalidApprovalScope.selector,
                FrameConstants.APPROVE_NONE,
                FrameConstants.APPROVE_EXECUTION
            )
        );
        env.approve(FrameConstants.APPROVE_NONE);

        // 2. approve outside allowedScope reverts (0x3 when allowedScope == 0x2, and 0x4 invalid flag)
        vm.prank(sender);
        vm.expectRevert(
            abi.encodeWithSelector(
                MockFrameEnv.InvalidApprovalScope.selector,
                FrameConstants.APPROVE_EXECUTION_AND_PAYMENT,
                FrameConstants.APPROVE_EXECUTION
            )
        );
        env.approve(FrameConstants.APPROVE_EXECUTION_AND_PAYMENT);

        vm.prank(sender);
        vm.expectRevert(
            abi.encodeWithSelector(
                MockFrameEnv.InvalidApprovalScope.selector, uint8(0x04), FrameConstants.APPROVE_EXECUTION
            )
        );
        env.approve(0x04);

        // 3. approve when msg.sender != resolvedTarget reverts
        vm.prank(otherTarget);
        vm.expectRevert(abi.encodeWithSelector(MockFrameEnv.CallerNotResolvedTarget.selector, otherTarget, sender));
        env.approve(FrameConstants.APPROVE_EXECUTION);

        // 4. approve(APPROVE_EXECUTION) and approve(APPROVE_EXECUTION_AND_PAYMENT) when resolvedTarget != txSender revert
        env.setCurrentFrameIndex(1);
        vm.prank(paymaster);
        vm.expectRevert(abi.encodeWithSelector(MockFrameEnv.InvalidExecutionApprover.selector, paymaster, sender));
        env.approve(FrameConstants.APPROVE_EXECUTION);

        vm.prank(paymaster);
        vm.expectRevert(abi.encodeWithSelector(MockFrameEnv.InvalidExecutionApprover.selector, paymaster, sender));
        env.approve(FrameConstants.APPROVE_EXECUTION_AND_PAYMENT);

        // 5. approve(APPROVE_PAYMENT) before senderApproved is set reverts per EIP-8141
        vm.prank(paymaster);
        vm.expectRevert(MockFrameEnv.SenderNotApproved.selector);
        env.approve(FrameConstants.APPROVE_PAYMENT);

        // 6. Valid approve(APPROVE_EXECUTION) on frame 0 sets senderApproved == true, payer remains address(0)
        env.setCurrentFrameIndex(0);
        vm.prank(sender);
        env.approve(FrameConstants.APPROVE_EXECUTION);
        assertTrue(env.senderApproved());
        assertEq(env.payer(), address(0));
        assertEq(env.lastApprovedScope(), FrameConstants.APPROVE_EXECUTION);

        // 7. Calling approve(APPROVE_EXECUTION) twice reverts
        vm.prank(sender);
        vm.expectRevert(MockFrameEnv.AlreadySenderApproved.selector);
        env.approve(FrameConstants.APPROVE_EXECUTION);

        // 8. Paymaster approves payment on frame 1 after senderApproved == true
        env.setCurrentFrameIndex(1);
        vm.prank(paymaster);
        env.approve(FrameConstants.APPROVE_PAYMENT);
        assertTrue(env.senderApproved());
        assertEq(env.payer(), paymaster);
        assertEq(env.lastApprovedScope(), FrameConstants.APPROVE_PAYMENT);

        // 9. Calling approve(APPROVE_PAYMENT) twice reverts
        vm.prank(paymaster);
        vm.expectRevert(MockFrameEnv.AlreadyPayerApproved.selector);
        env.approve(FrameConstants.APPROVE_PAYMENT);

        // 10. Fresh tx context resets approvals; valid approve(APPROVE_EXECUTION_AND_PAYMENT) sets both atomically
        env.setTxContext(sender, sigHash, 2);
        assertFalse(env.senderApproved());
        assertEq(env.payer(), address(0));
        assertEq(env.lastApprovedScope(), 0);

        vm.prank(sender);
        env.approve(FrameConstants.APPROVE_EXECUTION_AND_PAYMENT);
        assertTrue(env.senderApproved());
        assertEq(env.payer(), sender);
        assertEq(env.lastApprovedScope(), FrameConstants.APPROVE_EXECUTION_AND_PAYMENT);

        // 11. Calling approve(APPROVE_EXECUTION_AND_PAYMENT) a second time reverts
        vm.prank(sender);
        vm.expectRevert(MockFrameEnv.AlreadySenderApproved.selector);
        env.approve(FrameConstants.APPROVE_EXECUTION_AND_PAYMENT);

        // 12. Calling approve inside a PROOF frame reverts (EIP-8141 pure context)
        MockFrameEnv.FrameDesc[] memory proofFrames = new MockFrameEnv.FrameDesc[](1);
        proofFrames[0] = MockFrameEnv.FrameDesc({
            mode: FrameConstants.FRAME_MODE_PROOF,
            flags: FrameConstants.APPROVE_EXECUTION_AND_PAYMENT,
            target: sender,
            value: 0,
            dataLength: 129,
            status: 0
        });
        env.setTxContext(sender, sigHash, 0);
        env.setFrames(proofFrames);
        vm.prank(sender);
        vm.expectRevert(MockFrameEnv.ApproveInProofFrame.selector);
        env.approve(FrameConstants.APPROVE_EXECUTION);
    }

    function test_frameConstants_specValuesAndSelectors() public pure {
        // Core protocol addresses
        assertEq(FrameConstants.ENTRY_POINT, address(0xaa));
        assertEq(FrameConstants.SECP256K1_VERIFIER, address(0x81a1));
        assertEq(FrameConstants.LEANSPHINCS_VERIFIER, address(0x81a3));

        // ERC-8286 module type & execution routes
        assertEq(FrameConstants.MODULE_TYPE_FRAME_VALIDATOR, 11);
        assertEq(FrameConstants.EXECUTION_ROUTE_PROTOCOL, 0x00);
        assertEq(FrameConstants.EXECUTION_ROUTE_CONTRACT, 0x01);

        // ERC-8286 SENDER frame execution modes (left-aligned in bytes32 per ERC-7579)
        assertEq(
            FrameConstants.FRAME_MODE_SINGLE,
            bytes32(0x0201000000000000000000000000000000000000000000000000000000000000)
        );
        assertEq(
            FrameConstants.FRAME_MODE_SINGLE_ATOMIC,
            bytes32(0x0200000000000000000000000000000000000000000000000000000000000000)
        );
        assertEq(
            FrameConstants.FRAME_MODE_BATCH, bytes32(0x0301000000000000000000000000000000000000000000000000000000000000)
        );
        assertEq(
            FrameConstants.FRAME_MODE_BATCH_ATOMIC,
            bytes32(0x0300000000000000000000000000000000000000000000000000000000000000)
        );

        // Pin IFrameEnv selectors matching FrameEnvReal.yul dispatch table
        assertEq(IFrameEnv.txParam.selector, bytes4(0x16525c7f));
        assertEq(IFrameEnv.frameParam.selector, bytes4(0xff846610));
        assertEq(IFrameEnv.hasClaim.selector, bytes4(0xc371ae11));
        assertEq(IFrameEnv.approve.selector, bytes4(0xfca0025d));

        // Verify ERC-8286 interface selectors compile and match pinned spec signatures
        assertEq(IFrameValidator.validateFrame.selector, bytes4(keccak256("validateFrame(bytes)")));
        assertEq(IERC8286FrameAccount.verify.selector, bytes4(keccak256("verify(bytes)")));
        assertEq(IERC8286FrameAccount.supportsApprovalMode.selector, bytes4(keccak256("supportsApprovalMode(uint8)")));
        assertEq(IERC8286FrameAccount.executionRoute.selector, bytes4(keccak256("executionRoute()")));
    }

    function test_frameEnvLib_callAndDelegateApprovePaths() public {
        FrameEnvLibCaller caller = new FrameEnvLibCaller();

        MockFrameEnv.FrameDesc[] memory frames = new MockFrameEnv.FrameDesc[](1);
        frames[0] = MockFrameEnv.FrameDesc({
            mode: FrameConstants.FRAME_MODE_VERIFY,
            flags: FrameConstants.APPROVE_EXECUTION_AND_PAYMENT,
            target: address(caller),
            value: 0,
            dataLength: 0,
            status: 0
        });
        env.setTxContext(address(caller), sigHash, 0);
        env.setFrames(frames);

        // useDelegate == false invokes MockFrameEnv via CALL (msg.sender == caller == resolvedTarget)
        caller.callApprove(address(env), false, FrameConstants.APPROVE_EXECUTION_AND_PAYMENT);
        assertTrue(env.senderApproved());
        assertEq(env.payer(), address(caller));
        assertEq(env.lastApprovedScope(), FrameConstants.APPROVE_EXECUTION_AND_PAYMENT);

        // useDelegate == true against an address with no code MUST revert (prevents silent no-op DELEGATECALL)
        address emptyAddr = address(0xDEAD);
        vm.expectRevert(abi.encodeWithSelector(FrameEnvLib.FrameEnvNoCode.selector, emptyAddr));
        caller.callApprove(emptyAddr, true, FrameConstants.APPROVE_EXECUTION);

        // useDelegate == true invokes target via DELEGATECALL in caller's own context
        MockDelegateApproveTarget delegateTarget = new MockDelegateApproveTarget();
        caller.callApprove(address(delegateTarget), true, FrameConstants.APPROVE_EXECUTION);
        assertEq(caller.delegatedScope(), FrameConstants.APPROVE_EXECUTION);
        assertEq(delegateTarget.delegatedScope(), 0);

        // useDelegate == true bubbles target revert data verbatim
        vm.expectRevert(abi.encodeWithSelector(MockDelegateApproveTarget.DelegateBoom.selector, uint8(0)));
        caller.callApprove(address(delegateTarget), true, 0);
    }
}
