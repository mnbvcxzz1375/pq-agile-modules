// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Test} from "forge-std/Test.sol";
import {
    ERC7579Utils,
    Mode,
    ModeSelector,
    ModePayload
} from "@openzeppelin/contracts/account/utils/draft-ERC7579Utils.sol";
import {MODULE_TYPE_VALIDATOR} from "@openzeppelin/contracts/interfaces/draft-IERC7579.sol";

import {FrameConstants} from "../../src/frame/FrameConstants.sol";
import {IHybridAgileValidator} from "../../src/interfaces/IHybridAgileValidator.sol";
import {HybridAgileValidator} from "../../src/modules/HybridAgileValidator.sol";
import {ReferenceFrameAccount} from "../../src/reference/ReferenceFrameAccount.sol";
import {MockFrameEnv} from "../mocks/MockFrameEnv.sol";
import {MockERC7913Verifier} from "../mocks/MockERC7913Verifier.sol";
import {MockTarget} from "../mocks/MockTarget.sol";

/// @dev Non-zero contract verifier address modeling a future EIP-8141 lattice protocol/frame verifier for Scenario 5.
contract MockLatticeFrameVerifier {}

/// @title Scenarios8141Test
/// @notice End-to-end EIP-8141 / ERC-8286 threat-model Scenarios 1-5 on `ReferenceFrameAccount` +
///         `HybridAgileValidator` + `MockFrameEnv` using `SECP256K1_VERIFIER (0x81a1)` +
///         `LEANSPHINCS_VERIFIER (0x81a3)`, verifying `verify()` -> `APPROVE(0x3)` -> SENDER `execute()`
///         state transitions on `MockTarget`.
contract Scenarios8141Test is Test {
    bytes32 internal immutable SINGLE_DEFAULT_MODE = Mode.unwrap(
        ERC7579Utils.encodeMode(
            ERC7579Utils.CALLTYPE_SINGLE,
            ERC7579Utils.EXECTYPE_DEFAULT,
            ModeSelector.wrap(bytes4(0)),
            ModePayload.wrap(bytes22(0))
        )
    );

    MockFrameEnv internal frameEnv;
    MockERC7913Verifier internal mockVerifier;
    MockLatticeFrameVerifier internal latticeFrameVerifier;
    HybridAgileValidator internal validator;
    ReferenceFrameAccount internal account;
    MockTarget internal mockTarget;

    address internal relayer = makeAddr("relayer");

    uint256 internal constant ECC_PK = 0xA11CE;
    address internal eccSigner;

    uint256 internal constant BOGUS_ECC_PK = 0xDEAD1;

    uint256 internal constant SPHINCS_V1_PK = 0xB0B1;
    address internal sphincsV1Signer;

    uint256 internal constant SPHINCS_V2_PK = 0xB0B2;
    address internal sphincsV2Signer;

    uint256 internal constant ATTACKER_SPHINCS_PK = 0xBAD1;
    address internal attackerSphincsSigner;

    uint256 internal constant LATTICE_PK = 0xC0C1;
    address internal latticeSigner;

    uint256 internal constant EMERGENCY1_PK = 0xE0E1;
    address internal emergency1Addr;

    uint256 internal constant EMERGENCY2_PK = 0xE0E2;
    address internal emergency2Addr;

    bytes32 internal secpFrameKey;
    bytes32 internal constant SPHINCS_V1_FRAME_KEY = keccak256("leanSPHINCS-pk-v1");
    bytes32 internal constant SPHINCS_V2_FRAME_KEY = keccak256("leanSPHINCS-pk-v2");
    bytes32 internal constant ATTACKER_SPHINCS_FRAME_KEY = keccak256("leanSPHINCS-pk-attacker");
    bytes32 internal constant LATTICE_FRAME_KEY = keccak256("mldsa-frame-pk-v1");

    function setUp() public {
        vm.warp(1_700_000_000);

        frameEnv = new MockFrameEnv();
        mockVerifier = new MockERC7913Verifier();
        latticeFrameVerifier = new MockLatticeFrameVerifier();
        validator = new HybridAgileValidator(address(frameEnv));
        mockTarget = new MockTarget();

        eccSigner = vm.addr(ECC_PK);
        sphincsV1Signer = vm.addr(SPHINCS_V1_PK);
        sphincsV2Signer = vm.addr(SPHINCS_V2_PK);
        attackerSphincsSigner = vm.addr(ATTACKER_SPHINCS_PK);
        latticeSigner = vm.addr(LATTICE_PK);
        emergency1Addr = vm.addr(EMERGENCY1_PK);
        emergency2Addr = vm.addr(EMERGENCY2_PK);
        secpFrameKey = bytes32(uint256(uint160(eccSigner)));

        account = new ReferenceFrameAccount(address(frameEnv), false, address(0));
        account.initialize(address(validator), abi.encode(_initialConfig()));
        vm.deal(address(account), 10 ether);
    }

    // -------------------------------------------------------------------------
    // Helpers
    // -------------------------------------------------------------------------

    function _erc7913Signer(address keySigner, bytes12 tag) internal view returns (bytes memory) {
        return abi.encodePacked(address(mockVerifier), keySigner, tag);
    }

    function _eccSlot() internal view returns (IHybridAgileValidator.SlotConfig memory) {
        return IHybridAgileValidator.SlotConfig({
            signer: abi.encodePacked(eccSigner),
            frameVerifier: FrameConstants.SECP256K1_VERIFIER,
            frameKey: secpFrameKey,
            family: IHybridAgileValidator.AlgoFamily.CLASSICAL_ECC
        });
    }

    function _sphincsSlot(address keySigner, bytes12 tag, bytes32 frameKey)
        internal
        view
        returns (IHybridAgileValidator.SlotConfig memory)
    {
        return IHybridAgileValidator.SlotConfig({
            signer: _erc7913Signer(keySigner, tag),
            frameVerifier: FrameConstants.LEANSPHINCS_VERIFIER,
            frameKey: frameKey,
            family: IHybridAgileValidator.AlgoFamily.HASH_LEANSPHINCS
        });
    }

    function _latticeFrameSlot() internal view returns (IHybridAgileValidator.SlotConfig memory) {
        return IHybridAgileValidator.SlotConfig({
            signer: _erc7913Signer(latticeSigner, bytes12("mldsa-frame1")),
            frameVerifier: address(latticeFrameVerifier),
            frameKey: LATTICE_FRAME_KEY,
            family: IHybridAgileValidator.AlgoFamily.LATTICE_MLDSA
        });
    }

    function _initialConfig() internal view returns (IHybridAgileValidator.InitConfig memory) {
        IHybridAgileValidator.SlotConfig[] memory slots = new IHybridAgileValidator.SlotConfig[](2);
        slots[0] = _eccSlot();
        slots[1] = _sphincsSlot(sphincsV1Signer, bytes12("sphincs-0001"), SPHINCS_V1_FRAME_KEY);
        return IHybridAgileValidator.InitConfig({
            slots: slots,
            emergencySigner: _erc7913Signer(emergency1Addr, bytes12("slh-emerg-01")),
            emergencyFamily: IHybridAgileValidator.AlgoFamily.HASH_SLHDSA,
            timelockDelay: 48 hours
        });
    }

    function _signEcdsa(uint256 pk, bytes32 digest) internal pure returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(pk, digest);
        return abi.encodePacked(r, s, v);
    }

    function _signTwoSlots(uint256 pk0, uint256 pk1, bytes32 digest) internal pure returns (bytes memory) {
        bytes[] memory sigs = new bytes[](2);
        sigs[0] = _signEcdsa(pk0, digest);
        sigs[1] = _signEcdsa(pk1, digest);
        return abi.encode(sigs);
    }

    /// @dev Configures a canonical 4-frame EIP-8141 tx:
    ///      `[PROOF(verifier0), PROOF(verifier1), VERIFY(account, 0x3), SENDER(account, 0x0)]`.
    function _configureFrameTx(address verifier0, address verifier1, bytes32 sigHash) internal {
        frameEnv.clearClaims();

        MockFrameEnv.FrameDesc[] memory frames = new MockFrameEnv.FrameDesc[](4);
        frames[0] = MockFrameEnv.FrameDesc({
            mode: FrameConstants.FRAME_MODE_PROOF, flags: 0, target: verifier0, value: 0, dataLength: 96, status: 1
        });
        frames[1] = MockFrameEnv.FrameDesc({
            mode: FrameConstants.FRAME_MODE_PROOF, flags: 0, target: verifier1, value: 0, dataLength: 1024, status: 1
        });
        frames[2] = MockFrameEnv.FrameDesc({
            mode: FrameConstants.FRAME_MODE_VERIFY,
            flags: FrameConstants.APPROVE_EXECUTION_AND_PAYMENT,
            target: address(0), // resolves to tx.sender (account)
            value: 0,
            dataLength: 20,
            status: 0
        });
        frames[3] = MockFrameEnv.FrameDesc({
            mode: FrameConstants.FRAME_MODE_SENDER,
            flags: 0,
            target: address(0), // resolves to tx.sender (account)
            value: 0,
            dataLength: 128,
            status: 0
        });

        frameEnv.setFrames(frames);
        frameEnv.setTxContext(address(account), sigHash, 2);
    }

    /// @dev Runs VERIFY frame (`0xaa` -> `account.verify`) -> asserts `APPROVE(0x3)` -> runs simulated SENDER frame
    ///      self-call (`account.execute` -> `mockTarget.setValue(targetVal)`).
    function _executeApprovedFrameTx(
        address verifier0,
        bytes32 key0,
        address verifier1,
        bytes32 key1,
        bytes32 sigHash,
        uint256 targetVal
    ) internal {
        _configureFrameTx(verifier0, verifier1, sigHash);
        frameEnv.addClaim(verifier0, key0, sigHash);
        frameEnv.addClaim(verifier1, key1, sigHash);

        vm.prank(FrameConstants.ENTRY_POINT);
        uint8 approved = account.verify(abi.encodePacked(address(validator)));
        assertEq(approved, FrameConstants.APPROVE_EXECUTION_AND_PAYMENT);
        assertTrue(frameEnv.senderApproved());
        assertEq(frameEnv.payer(), address(account));
        assertEq(frameEnv.lastApprovedScope(), FrameConstants.APPROVE_EXECUTION_AND_PAYMENT);

        // Advance into the SENDER frame (index 3) and execute via ERC-7579 contract-dispatched route.
        frameEnv.setCurrentFrameIndex(3);
        bytes memory execCalldata =
            abi.encodePacked(address(mockTarget), uint256(0), abi.encodeCall(MockTarget.setValue, (targetVal)));
        vm.prank(address(account));
        account.execute(SINGLE_DEFAULT_MODE, execCalldata);

        assertEq(mockTarget.value(), targetVal);
        assertEq(mockTarget.lastCaller(), address(account));
    }

    // -------------------------------------------------------------------------
    // Scenario 1: Compromised / Missing PQ Key -> Freeze, Swap, Confirm, Approve & Execute
    // -------------------------------------------------------------------------

    function test_8141_scenario1_hashSwapAndApproveFlow() public {
        bytes32 sigHash0 = keccak256("8141-s1-tx-0");

        // 1. Missing leanSPHINCS claim (only secp256k1 claim present) fails verify() without approving (S1).
        _configureFrameTx(FrameConstants.SECP256K1_VERIFIER, FrameConstants.LEANSPHINCS_VERIFIER, sigHash0);
        frameEnv.addClaim(FrameConstants.SECP256K1_VERIFIER, secpFrameKey, sigHash0);

        vm.prank(FrameConstants.ENTRY_POINT);
        vm.expectRevert(
            abi.encodeWithSelector(ReferenceFrameAccount.VerificationFailed.selector, FrameConstants.APPROVE_NONE)
        );
        account.verify(abi.encodePacked(address(validator)));
        assertFalse(frameEnv.senderApproved());
        assertEq(mockTarget.value(), 0);

        // 2. Emergency key freezes Slot 1 immediately -> even with BOTH original claims, verify() fails (S1).
        bytes32 freezeDigest = validator.controlDigest(
            address(account),
            IHybridAgileValidator.AuthKind.EMERGENCY,
            validator.actionHashFreeze(1, IHybridAgileValidator.AuthKind.EMERGENCY)
        );
        vm.prank(relayer);
        validator.freeze(
            address(account), 1, IHybridAgileValidator.AuthKind.EMERGENCY, _signEcdsa(EMERGENCY1_PK, freezeDigest)
        );
        assertEq(uint8(validator.getSlot(address(account), 1).status), uint8(IHybridAgileValidator.SlotStatus.FROZEN));

        frameEnv.addClaim(FrameConstants.LEANSPHINCS_VERIFIER, SPHINCS_V1_FRAME_KEY, sigHash0);
        vm.prank(FrameConstants.ENTRY_POINT);
        vm.expectRevert(
            abi.encodeWithSelector(ReferenceFrameAccount.VerificationFailed.selector, FrameConstants.APPROVE_NONE)
        );
        account.verify(abi.encodePacked(address(validator)));

        // 3. Emergency key proposes swapping Slot 1 to new leanSPHINCS key.
        IHybridAgileValidator.SlotConfig memory newSphincsSlot =
            _sphincsSlot(sphincsV2Signer, bytes12("sphincs-0002"), SPHINCS_V2_FRAME_KEY);
        bytes32 proposeDigest = validator.controlDigest(
            address(account),
            IHybridAgileValidator.AuthKind.EMERGENCY,
            validator.actionHashProposeSwap(1, newSphincsSlot, IHybridAgileValidator.AuthKind.EMERGENCY)
        );
        vm.prank(relayer);
        validator.proposeSwap(
            address(account),
            1,
            newSphincsSlot,
            IHybridAgileValidator.AuthKind.EMERGENCY,
            _signEcdsa(EMERGENCY1_PK, proposeDigest)
        );

        // 4. Warp 48 hours and executeSwap -> Slot 1 enters UNCONFIRMED (daily frame tx still blocked!).
        vm.warp(block.timestamp + 48 hours);
        validator.executeSwap(address(account));
        assertEq(
            uint8(validator.getSlot(address(account), 1).status), uint8(IHybridAgileValidator.SlotStatus.UNCONFIRMED)
        );
        assertEq(validator.getPolicy(address(account)).policyEpoch, 1);

        bytes32 sigHash1 = keccak256("8141-s1-tx-1");
        _configureFrameTx(FrameConstants.SECP256K1_VERIFIER, FrameConstants.LEANSPHINCS_VERIFIER, sigHash1);
        frameEnv.addClaim(FrameConstants.SECP256K1_VERIFIER, secpFrameKey, sigHash1);
        frameEnv.addClaim(FrameConstants.LEANSPHINCS_VERIFIER, SPHINCS_V2_FRAME_KEY, sigHash1);
        vm.prank(FrameConstants.ENTRY_POINT);
        vm.expectRevert(
            abi.encodeWithSelector(ReferenceFrameAccount.VerificationFailed.selector, FrameConstants.APPROVE_NONE)
        );
        account.verify(abi.encodePacked(address(validator)));

        // 5. Owner confirms swap with ECDSA + new leanSPHINCS slot key -> Slot 1 becomes ACTIVE.
        bytes32 confirmDigest = validator.controlDigest(
            address(account), IHybridAgileValidator.AuthKind.ALL_ORIGINAL, validator.actionHashConfirmSwap()
        );
        vm.prank(relayer);
        validator.confirmSwap(address(account), _signTwoSlots(ECC_PK, SPHINCS_V2_PK, confirmDigest));
        assertEq(uint8(validator.getSlot(address(account), 1).status), uint8(IHybridAgileValidator.SlotStatus.ACTIVE));

        // 6. Old leanSPHINCS claim fails verify(); new leanSPHINCS claim + secp256k1 claim approves 0x3 & executes!
        _configureFrameTx(FrameConstants.SECP256K1_VERIFIER, FrameConstants.LEANSPHINCS_VERIFIER, sigHash1);
        frameEnv.addClaim(FrameConstants.SECP256K1_VERIFIER, secpFrameKey, sigHash1);
        frameEnv.addClaim(FrameConstants.LEANSPHINCS_VERIFIER, SPHINCS_V1_FRAME_KEY, sigHash1);
        vm.prank(FrameConstants.ENTRY_POINT);
        vm.expectRevert(
            abi.encodeWithSelector(ReferenceFrameAccount.VerificationFailed.selector, FrameConstants.APPROVE_NONE)
        );
        account.verify(abi.encodePacked(address(validator)));

        _executeApprovedFrameTx(
            FrameConstants.SECP256K1_VERIFIER,
            secpFrameKey,
            FrameConstants.LEANSPHINCS_VERIFIER,
            SPHINCS_V2_FRAME_KEY,
            sigHash1,
            101
        );
    }

    // -------------------------------------------------------------------------
    // Scenario 2: Stolen Emergency Key -> Owner Responds in Time
    // -------------------------------------------------------------------------

    function test_8141_scenario2_stolenEmergencyKey_ownerCancels() public {
        // 1. Stolen emergency key freezes Slot 1 and proposes swapping Slot 1 to attacker's leanSPHINCS key.
        bytes32 freezeDigest = validator.controlDigest(
            address(account),
            IHybridAgileValidator.AuthKind.EMERGENCY,
            validator.actionHashFreeze(1, IHybridAgileValidator.AuthKind.EMERGENCY)
        );
        vm.prank(relayer);
        validator.freeze(
            address(account), 1, IHybridAgileValidator.AuthKind.EMERGENCY, _signEcdsa(EMERGENCY1_PK, freezeDigest)
        );

        IHybridAgileValidator.SlotConfig memory attackerSlot =
            _sphincsSlot(attackerSphincsSigner, bytes12("sphincs-bad1"), ATTACKER_SPHINCS_FRAME_KEY);
        bytes32 proposeDigest = validator.controlDigest(
            address(account),
            IHybridAgileValidator.AuthKind.EMERGENCY,
            validator.actionHashProposeSwap(1, attackerSlot, IHybridAgileValidator.AuthKind.EMERGENCY)
        );
        vm.prank(relayer);
        validator.proposeSwap(
            address(account),
            1,
            attackerSlot,
            IHybridAgileValidator.AuthKind.EMERGENCY,
            _signEcdsa(EMERGENCY1_PK, proposeDigest)
        );

        // 2. Owner cancels swap, unfreezes Slot 1, and rotates emergency key to emergency2 (all original slots).
        bytes32 cancelDigest = validator.controlDigest(
            address(account), IHybridAgileValidator.AuthKind.ALL_ORIGINAL, validator.actionHashCancelSwap()
        );
        vm.prank(relayer);
        validator.cancelSwap(address(account), _signTwoSlots(ECC_PK, SPHINCS_V1_PK, cancelDigest));

        bytes32 unfreezeDigest = validator.controlDigest(
            address(account), IHybridAgileValidator.AuthKind.ALL_ORIGINAL, validator.actionHashUnfreeze(1)
        );
        vm.prank(relayer);
        validator.unfreeze(address(account), 1, _signTwoSlots(ECC_PK, SPHINCS_V1_PK, unfreezeDigest));

        bytes memory newEmergSigner = _erc7913Signer(emergency2Addr, bytes12("slh-emerg-02"));
        bytes32 rotateDigest = validator.controlDigest(
            address(account),
            IHybridAgileValidator.AuthKind.ALL_ORIGINAL,
            validator.actionHashRotateEmergencyKey(newEmergSigner, IHybridAgileValidator.AlgoFamily.HASH_SLHDSA)
        );
        vm.prank(relayer);
        validator.rotateEmergencyKey(
            address(account),
            newEmergSigner,
            IHybridAgileValidator.AlgoFamily.HASH_SLHDSA,
            _signTwoSlots(ECC_PK, SPHINCS_V1_PK, rotateDigest)
        );
        assertEq(keccak256(validator.getPolicy(address(account)).emergencySigner), keccak256(newEmergSigner));

        // 3. Old emergency key is rejected.
        bytes32 oldEmergDigest = validator.controlDigest(
            address(account),
            IHybridAgileValidator.AuthKind.EMERGENCY,
            validator.actionHashFreeze(1, IHybridAgileValidator.AuthKind.EMERGENCY)
        );
        vm.prank(relayer);
        vm.expectRevert(IHybridAgileValidator.UnauthorizedControlAction.selector);
        validator.freeze(
            address(account), 1, IHybridAgileValidator.AuthKind.EMERGENCY, _signEcdsa(EMERGENCY1_PK, oldEmergDigest)
        );

        // 4. Normal EIP-8141 frame tx with original secp256k1 + leanSPHINCS claims approves & executes.
        _executeApprovedFrameTx(
            FrameConstants.SECP256K1_VERIFIER,
            secpFrameKey,
            FrameConstants.LEANSPHINCS_VERIFIER,
            SPHINCS_V1_FRAME_KEY,
            keccak256("8141-s2-normal-tx"),
            202
        );
    }

    // -------------------------------------------------------------------------
    // Scenario 3: Stolen Emergency Key + Missed Timelock -> Owner Reverts Swap (S3)
    // -------------------------------------------------------------------------

    function test_8141_scenario3_stolenEmergencyKey_missedTimelock_ownerReverts() public {
        // 1. Stolen emergency key proposes swapping Slot 1 to attacker's leanSPHINCS key.
        IHybridAgileValidator.SlotConfig memory attackerSlot =
            _sphincsSlot(attackerSphincsSigner, bytes12("sphincs-bad1"), ATTACKER_SPHINCS_FRAME_KEY);
        bytes32 proposeDigest = validator.controlDigest(
            address(account),
            IHybridAgileValidator.AuthKind.EMERGENCY,
            validator.actionHashProposeSwap(1, attackerSlot, IHybridAgileValidator.AuthKind.EMERGENCY)
        );
        vm.prank(relayer);
        validator.proposeSwap(
            address(account),
            1,
            attackerSlot,
            IHybridAgileValidator.AuthKind.EMERGENCY,
            _signEcdsa(EMERGENCY1_PK, proposeDigest)
        );

        // 2. Timelock expires and attacker executes swap -> Slot 1 is UNCONFIRMED.
        vm.warp(block.timestamp + 48 hours);
        validator.executeSwap(address(account));
        assertEq(
            uint8(validator.getSlot(address(account), 1).status), uint8(IHybridAgileValidator.SlotStatus.UNCONFIRMED)
        );

        // 3. Attacker's frame tx fails verify() (Slot 1 is UNCONFIRMED, S1) even if both claims were present.
        bytes32 attackerSigHash = keccak256("8141-s3-attacker-tx");
        _configureFrameTx(FrameConstants.SECP256K1_VERIFIER, FrameConstants.LEANSPHINCS_VERIFIER, attackerSigHash);
        frameEnv.addClaim(FrameConstants.SECP256K1_VERIFIER, secpFrameKey, attackerSigHash);
        frameEnv.addClaim(FrameConstants.LEANSPHINCS_VERIFIER, ATTACKER_SPHINCS_FRAME_KEY, attackerSigHash);
        vm.prank(FrameConstants.ENTRY_POINT);
        vm.expectRevert(
            abi.encodeWithSelector(ReferenceFrameAccount.VerificationFailed.selector, FrameConstants.APPROVE_NONE)
        );
        account.verify(abi.encodePacked(address(validator)));
        assertEq(mockTarget.value(), 0);

        // 4. Attacker cannot propose a 2nd swap to take over Slot 0 while an unconfirmed swap exists (S3).
        IHybridAgileValidator.SlotConfig memory secondSwapSlot = _latticeFrameSlot();
        bytes32 secondProposeDigest = validator.controlDigest(
            address(account),
            IHybridAgileValidator.AuthKind.EMERGENCY,
            validator.actionHashProposeSwap(0, secondSwapSlot, IHybridAgileValidator.AuthKind.EMERGENCY)
        );
        vm.prank(relayer);
        vm.expectRevert(IHybridAgileValidator.UnconfirmedSwapExists.selector);
        validator.proposeSwap(
            address(account),
            0,
            secondSwapSlot,
            IHybridAgileValidator.AuthKind.EMERGENCY,
            _signEcdsa(EMERGENCY1_PK, secondProposeDigest)
        );

        // 5. Owner returns, calls revertSwap with ECDSA + original Slot 1 key, and rotates emergency key.
        bytes32 revertDigest = validator.controlDigest(
            address(account), IHybridAgileValidator.AuthKind.ALL_ORIGINAL, validator.actionHashRevertSwap()
        );
        vm.prank(relayer);
        validator.revertSwap(address(account), _signTwoSlots(ECC_PK, SPHINCS_V1_PK, revertDigest));
        assertEq(validator.getPolicy(address(account)).policyEpoch, 2);
        assertEq(validator.getSlot(address(account), 1).config.frameKey, SPHINCS_V1_FRAME_KEY);
        assertEq(uint8(validator.getSlot(address(account), 1).status), uint8(IHybridAgileValidator.SlotStatus.ACTIVE));

        bytes memory newEmergSigner = _erc7913Signer(emergency2Addr, bytes12("slh-emerg-02"));
        bytes32 rotateDigest = validator.controlDigest(
            address(account),
            IHybridAgileValidator.AuthKind.ALL_ORIGINAL,
            validator.actionHashRotateEmergencyKey(newEmergSigner, IHybridAgileValidator.AlgoFamily.HASH_SLHDSA)
        );
        vm.prank(relayer);
        validator.rotateEmergencyKey(
            address(account),
            newEmergSigner,
            IHybridAgileValidator.AlgoFamily.HASH_SLHDSA,
            _signTwoSlots(ECC_PK, SPHINCS_V1_PK, rotateDigest)
        );
        assertEq(keccak256(validator.getPolicy(address(account)).emergencySigner), keccak256(newEmergSigner));

        // 5b. Old emergency key is immediately rejected post-rotation.
        bytes32 oldEmergDigest = validator.controlDigest(
            address(account),
            IHybridAgileValidator.AuthKind.EMERGENCY,
            validator.actionHashFreeze(1, IHybridAgileValidator.AuthKind.EMERGENCY)
        );
        vm.prank(relayer);
        vm.expectRevert(IHybridAgileValidator.UnauthorizedControlAction.selector);
        validator.freeze(
            address(account), 1, IHybridAgileValidator.AuthKind.EMERGENCY, _signEcdsa(EMERGENCY1_PK, oldEmergDigest)
        );

        // 6. Normal EIP-8141 frame tx with restored original keys approves & executes.
        _executeApprovedFrameTx(
            FrameConstants.SECP256K1_VERIFIER,
            secpFrameKey,
            FrameConstants.LEANSPHINCS_VERIFIER,
            SPHINCS_V1_FRAME_KEY,
            keccak256("8141-s3-normal-tx"),
            303
        );
    }

    // -------------------------------------------------------------------------
    // Scenario 4: Single Compromised Family Cannot Cancel Legitimate Swap (S5)
    // -------------------------------------------------------------------------

    function test_8141_scenario4_singleCompromisedFamilyCannotCancel() public {
        // 1. Owner freezes Slot 1 and proposes swapping Slot 1 to new leanSPHINCS key.
        bytes32 freezeDigest = validator.controlDigest(
            address(account),
            IHybridAgileValidator.AuthKind.EMERGENCY,
            validator.actionHashFreeze(1, IHybridAgileValidator.AuthKind.EMERGENCY)
        );
        vm.prank(relayer);
        validator.freeze(
            address(account), 1, IHybridAgileValidator.AuthKind.EMERGENCY, _signEcdsa(EMERGENCY1_PK, freezeDigest)
        );

        IHybridAgileValidator.SlotConfig memory newSphincsSlot =
            _sphincsSlot(sphincsV2Signer, bytes12("sphincs-0002"), SPHINCS_V2_FRAME_KEY);
        bytes32 proposeDigest = validator.controlDigest(
            address(account),
            IHybridAgileValidator.AuthKind.EMERGENCY,
            validator.actionHashProposeSwap(1, newSphincsSlot, IHybridAgileValidator.AuthKind.EMERGENCY)
        );
        vm.prank(relayer);
        validator.proposeSwap(
            address(account),
            1,
            newSphincsSlot,
            IHybridAgileValidator.AuthKind.EMERGENCY,
            _signEcdsa(EMERGENCY1_PK, proposeDigest)
        );

        // 2. Attacker with compromised Slot 1 key alone (bogus ECDSA) cannot cancelSwap or unfreeze(1) (S5).
        bytes32 cancelDigest = validator.controlDigest(
            address(account), IHybridAgileValidator.AuthKind.ALL_ORIGINAL, validator.actionHashCancelSwap()
        );
        vm.prank(relayer);
        vm.expectRevert(IHybridAgileValidator.UnauthorizedControlAction.selector);
        validator.cancelSwap(address(account), _signTwoSlots(BOGUS_ECC_PK, SPHINCS_V1_PK, cancelDigest));

        bytes32 unfreezeDigest = validator.controlDigest(
            address(account), IHybridAgileValidator.AuthKind.ALL_ORIGINAL, validator.actionHashUnfreeze(1)
        );
        vm.prank(relayer);
        vm.expectRevert(IHybridAgileValidator.UnauthorizedControlAction.selector);
        validator.unfreeze(address(account), 1, _signTwoSlots(BOGUS_ECC_PK, SPHINCS_V1_PK, unfreezeDigest));

        // 3. Attacker with compromised ECDSA key alone (bogus Slot 1 key) also cannot cancelSwap (S5).
        vm.prank(relayer);
        vm.expectRevert(IHybridAgileValidator.UnauthorizedControlAction.selector);
        validator.cancelSwap(address(account), _signTwoSlots(ECC_PK, BOGUS_ECC_PK, cancelDigest));

        assertTrue(validator.getPolicy(address(account)).pendingSwap.active);
        assertEq(uint8(validator.getSlot(address(account), 1).status), uint8(IHybridAgileValidator.SlotStatus.FROZEN));
    }

    // -------------------------------------------------------------------------
    // Scenario 5: Q-Day Retire Classical -> Two PQ Frame Claims & S6 Blocks ECC Re-Add
    // -------------------------------------------------------------------------

    function test_8141_scenario5_qDayRetireClassical_twoPqFrameClaims() public {
        // 1. Owner proposes replacing Slot 0 (SECP256K1_VERIFIER) with a second PQ class verifier (LATTICE_MLDSA).
        IHybridAgileValidator.SlotConfig memory latticeSlot = _latticeFrameSlot();
        bytes32 proposeDigest = validator.controlDigest(
            address(account),
            IHybridAgileValidator.AuthKind.ALL_ORIGINAL,
            validator.actionHashProposeSwap(0, latticeSlot, IHybridAgileValidator.AuthKind.ALL_ORIGINAL)
        );
        vm.prank(relayer);
        validator.proposeSwap(
            address(account),
            0,
            latticeSlot,
            IHybridAgileValidator.AuthKind.ALL_ORIGINAL,
            _signTwoSlots(ECC_PK, SPHINCS_V1_PK, proposeDigest)
        );

        // 2. Warp 48 hours and executeSwap -> classicalRetired permanently latches to true, both slots ACTIVE.
        vm.warp(block.timestamp + 48 hours);
        validator.executeSwap(address(account));

        IHybridAgileValidator.PolicyView memory policy = validator.getPolicy(address(account));
        assertTrue(policy.classicalRetired);
        assertEq(policy.policyEpoch, 1);
        assertFalse(policy.unconfirmed.active);
        assertEq(uint8(validator.getSlot(address(account), 0).status), uint8(IHybridAgileValidator.SlotStatus.ACTIVE));
        assertEq(uint8(validator.getSlot(address(account), 1).status), uint8(IHybridAgileValidator.SlotStatus.ACTIVE));

        // 3. Old [secp256k1 + leanSPHINCS] claims no longer pass verify().
        bytes32 oldClaimHash = keccak256("8141-s5-old-claims");
        _configureFrameTx(FrameConstants.SECP256K1_VERIFIER, FrameConstants.LEANSPHINCS_VERIFIER, oldClaimHash);
        frameEnv.addClaim(FrameConstants.SECP256K1_VERIFIER, secpFrameKey, oldClaimHash);
        frameEnv.addClaim(FrameConstants.LEANSPHINCS_VERIFIER, SPHINCS_V1_FRAME_KEY, oldClaimHash);
        vm.prank(FrameConstants.ENTRY_POINT);
        vm.expectRevert(
            abi.encodeWithSelector(ReferenceFrameAccount.VerificationFailed.selector, FrameConstants.APPROVE_NONE)
        );
        account.verify(abi.encodePacked(address(validator)));

        // 4. Two PQ frame claims (LATTICE_MLDSA contract verifier + LEANSPHINCS_VERIFIER 0x81a3) succeed!
        _executeApprovedFrameTx(
            address(latticeFrameVerifier),
            LATTICE_FRAME_KEY,
            FrameConstants.LEANSPHINCS_VERIFIER,
            SPHINCS_V1_FRAME_KEY,
            keccak256("8141-s5-two-pq-tx"),
            505
        );

        // 5. Re-adding ECC via proposeSwap reverts ClassicalRetired() (S6).
        IHybridAgileValidator.SlotConfig memory eccSlot = _eccSlot();
        vm.prank(address(account));
        vm.expectRevert(IHybridAgileValidator.ClassicalRetired.selector);
        validator.proposeSwap(address(account), 0, eccSlot, IHybridAgileValidator.AuthKind.ALL_ORIGINAL, "");

        // 6. Uninstalling both Type 11 and Type 1 and trying to reinstall with ECC STILL reverts ClassicalRetired() (S6).
        vm.startPrank(address(account));
        account.uninstallModule(FrameConstants.MODULE_TYPE_FRAME_VALIDATOR, address(validator), "");
        account.uninstallModule(MODULE_TYPE_VALIDATOR, address(validator), "");
        assertFalse(validator.isInitialized(address(account)));
        assertTrue(validator.getPolicy(address(account)).classicalRetired);
        assertEq(validator.getPolicy(address(account)).policyEpoch, 2);

        vm.expectRevert(IHybridAgileValidator.ClassicalRetired.selector);
        account.installModule(MODULE_TYPE_VALIDATOR, address(validator), abi.encode(_initialConfig()));
        vm.stopPrank();
    }
}
