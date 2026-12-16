// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Test} from "forge-std/Test.sol";
import {IHybridAgileValidator} from "../../src/interfaces/IHybridAgileValidator.sol";
import {HybridPolicyLib} from "../../src/modules/HybridPolicyLib.sol";

/// @dev External harness exposing `HybridPolicyLib` internal functions for exact `vm.expectRevert` testing.
contract HybridPolicyLibHarness {
    function minSlots() external pure returns (uint256) {
        return HybridPolicyLib.MIN_SLOTS;
    }

    function maxSlots() external pure returns (uint256) {
        return HybridPolicyLib.MAX_SLOTS;
    }

    function defaultTimelockDelay() external pure returns (uint64) {
        return HybridPolicyLib.DEFAULT_TIMELOCK_DELAY;
    }

    function minTimelockDelay() external pure returns (uint64) {
        return HybridPolicyLib.MIN_TIMELOCK_DELAY;
    }

    function maxTimelockDelay() external pure returns (uint64) {
        return HybridPolicyLib.MAX_TIMELOCK_DELAY;
    }

    function assumptionClass(IHybridAgileValidator.AlgoFamily family)
        external
        pure
        returns (IHybridAgileValidator.AssumptionClass)
    {
        return HybridPolicyLib.assumptionClass(family);
    }

    function isPostQuantum(IHybridAgileValidator.AssumptionClass cls) external pure returns (bool) {
        return HybridPolicyLib.isPostQuantum(cls);
    }

    function validateSlotConfig(IHybridAgileValidator.SlotConfig memory slot) external pure {
        HybridPolicyLib.validateSlotConfig(slot);
    }

    function validateEmergencyConfig(bytes memory emergencySigner, IHybridAgileValidator.AlgoFamily family)
        external
        pure
    {
        HybridPolicyLib.validateEmergencyConfig(emergencySigner, family);
    }

    function validateEmergencyDistinctFromSlots(
        IHybridAgileValidator.SlotConfig[] memory slots,
        bytes memory emergencySigner
    ) external pure {
        HybridPolicyLib.validateEmergencyDistinctFromSlots(slots, emergencySigner);
    }

    function validateSlotSet(IHybridAgileValidator.SlotConfig[] memory slots, bool classicalRetired) external pure {
        HybridPolicyLib.validateSlotSet(slots, classicalRetired);
    }

    function hasClassicalSlot(IHybridAgileValidator.SlotConfig[] memory slots) external pure returns (bool) {
        return HybridPolicyLib.hasClassicalSlot(slots);
    }

    function validateTimelockDelay(uint64 delay) external pure {
        HybridPolicyLib.validateTimelockDelay(delay);
    }

    function resolveTimelockDelay(uint64 delay) external pure returns (uint64) {
        return HybridPolicyLib.resolveTimelockDelay(delay);
    }
}

contract HybridPolicyLibTest is Test {
    HybridPolicyLibHarness internal harness;

    address internal constant EOA_1 = address(0x1001);
    address internal constant EOA_2 = address(0x1002);
    address internal constant EOA_3 = address(0x1003);
    address internal constant EOA_4 = address(0x1004);
    address internal constant MLDSA_ADAPTER = address(0x2001);
    address internal constant FALCON_ADAPTER = address(0x2002);
    address internal constant SLHDSA_ADAPTER = address(0x2003);
    address internal constant LEANSPHINCS_ADAPTER = address(0x2004);

    address internal constant FRAME_SECP256K1 = address(0x81a1);
    address internal constant FRAME_LEANSPHINCS = address(0x81a3);

    function setUp() public {
        harness = new HybridPolicyLibHarness();
    }

    // -------------------------------------------------------------------------
    // Helpers
    // -------------------------------------------------------------------------

    function _erc7913Signer(address verifier, bytes32 key) internal pure returns (bytes memory) {
        return abi.encodePacked(verifier, key);
    }

    function _slot(
        bytes memory signer,
        address frameVerifier,
        bytes32 frameKey,
        IHybridAgileValidator.AlgoFamily family
    ) internal pure returns (IHybridAgileValidator.SlotConfig memory) {
        return IHybridAgileValidator.SlotConfig({
            signer: signer, frameVerifier: frameVerifier, frameKey: frameKey, family: family
        });
    }

    function _eccSlot(address eoa, address frameVerifier, bytes32 frameKey)
        internal
        pure
        returns (IHybridAgileValidator.SlotConfig memory)
    {
        return _slot(abi.encodePacked(eoa), frameVerifier, frameKey, IHybridAgileValidator.AlgoFamily.CLASSICAL_ECC);
    }

    function _pqSlot(
        address adapter,
        bytes32 keyTag,
        address frameVerifier,
        bytes32 frameKey,
        IHybridAgileValidator.AlgoFamily family
    ) internal pure returns (IHybridAgileValidator.SlotConfig memory) {
        return _slot(_erc7913Signer(adapter, keyTag), frameVerifier, frameKey, family);
    }

    // -------------------------------------------------------------------------
    // Constants & Class Mapping
    // -------------------------------------------------------------------------

    function test_constants() public view {
        assertEq(harness.minSlots(), 2);
        assertEq(harness.maxSlots(), 4);
        assertEq(harness.defaultTimelockDelay(), 48 hours);
        assertEq(harness.minTimelockDelay(), 1 hours);
        assertEq(harness.maxTimelockDelay(), 30 days);
    }

    function test_assumptionClassMapping() public view {
        assertEq(
            uint256(harness.assumptionClass(IHybridAgileValidator.AlgoFamily.NONE)),
            uint256(IHybridAgileValidator.AssumptionClass.NONE)
        );
        assertEq(
            uint256(harness.assumptionClass(IHybridAgileValidator.AlgoFamily.CLASSICAL_ECC)),
            uint256(IHybridAgileValidator.AssumptionClass.ECC)
        );
        assertEq(
            uint256(harness.assumptionClass(IHybridAgileValidator.AlgoFamily.LATTICE_MLDSA)),
            uint256(IHybridAgileValidator.AssumptionClass.LATTICE)
        );
        assertEq(
            uint256(harness.assumptionClass(IHybridAgileValidator.AlgoFamily.LATTICE_FALCON)),
            uint256(IHybridAgileValidator.AssumptionClass.LATTICE)
        );
        assertEq(
            uint256(harness.assumptionClass(IHybridAgileValidator.AlgoFamily.HASH_LEANSPHINCS)),
            uint256(IHybridAgileValidator.AssumptionClass.HASH)
        );
        assertEq(
            uint256(harness.assumptionClass(IHybridAgileValidator.AlgoFamily.HASH_SLHDSA)),
            uint256(IHybridAgileValidator.AssumptionClass.HASH)
        );

        assertFalse(harness.isPostQuantum(IHybridAgileValidator.AssumptionClass.NONE));
        assertFalse(harness.isPostQuantum(IHybridAgileValidator.AssumptionClass.ECC));
        assertTrue(harness.isPostQuantum(IHybridAgileValidator.AssumptionClass.LATTICE));
        assertTrue(harness.isPostQuantum(IHybridAgileValidator.AssumptionClass.HASH));
    }

    // -------------------------------------------------------------------------
    // Valid Slot Sets (S2 & S6)
    // -------------------------------------------------------------------------

    function test_validateSlotSet_acceptsValidHybridPairs() public view {
        // 1. ECC + ML-DSA (4337-only empty frame config)
        IHybridAgileValidator.SlotConfig[] memory eccMlDsa = new IHybridAgileValidator.SlotConfig[](2);
        eccMlDsa[0] = _eccSlot(EOA_1, address(0), bytes32(0));
        eccMlDsa[1] = _pqSlot(
            MLDSA_ADAPTER, keccak256("mldsa-1"), address(0), bytes32(0), IHybridAgileValidator.AlgoFamily.LATTICE_MLDSA
        );
        harness.validateSlotSet(eccMlDsa, false);
        assertTrue(harness.hasClassicalSlot(eccMlDsa));

        // 2. ECC + SLH-DSA
        IHybridAgileValidator.SlotConfig[] memory eccSlhDsa = new IHybridAgileValidator.SlotConfig[](2);
        eccSlhDsa[0] = _eccSlot(EOA_1, address(0), bytes32(0));
        eccSlhDsa[1] = _pqSlot(
            SLHDSA_ADAPTER, keccak256("slh-1"), address(0), bytes32(0), IHybridAgileValidator.AlgoFamily.HASH_SLHDSA
        );
        harness.validateSlotSet(eccSlhDsa, false);
        assertTrue(harness.hasClassicalSlot(eccSlhDsa));

        // 3. ECC + leanSPHINCS with 8141 frame verifiers
        IHybridAgileValidator.SlotConfig[] memory framePair = new IHybridAgileValidator.SlotConfig[](2);
        framePair[0] = _eccSlot(EOA_1, FRAME_SECP256K1, keccak256("frame-ecc-1"));
        framePair[1] = _pqSlot(
            LEANSPHINCS_ADAPTER,
            keccak256("sphincs-1"),
            FRAME_LEANSPHINCS,
            keccak256("frame-sphincs-1"),
            IHybridAgileValidator.AlgoFamily.HASH_LEANSPHINCS
        );
        harness.validateSlotSet(framePair, false);
        assertTrue(harness.hasClassicalSlot(framePair));

        // 4. Post-Q-Day ML-DSA + SLH-DSA with classicalRetired = true (and false)
        IHybridAgileValidator.SlotConfig[] memory pqBunker = new IHybridAgileValidator.SlotConfig[](2);
        pqBunker[0] = _pqSlot(
            MLDSA_ADAPTER, keccak256("mldsa-1"), address(0), bytes32(0), IHybridAgileValidator.AlgoFamily.LATTICE_MLDSA
        );
        pqBunker[1] = _pqSlot(
            SLHDSA_ADAPTER, keccak256("slh-1"), address(0), bytes32(0), IHybridAgileValidator.AlgoFamily.HASH_SLHDSA
        );
        harness.validateSlotSet(pqBunker, false);
        harness.validateSlotSet(pqBunker, true);
        assertFalse(harness.hasClassicalSlot(pqBunker));

        // 5. 4-slot ECC + ML-DSA + SLH-DSA + FALCON
        IHybridAgileValidator.SlotConfig[] memory fourSlots = new IHybridAgileValidator.SlotConfig[](4);
        fourSlots[0] = _eccSlot(EOA_1, FRAME_SECP256K1, keccak256("f-ecc"));
        fourSlots[1] = _pqSlot(
            MLDSA_ADAPTER, keccak256("mldsa-1"), address(0), bytes32(0), IHybridAgileValidator.AlgoFamily.LATTICE_MLDSA
        );
        fourSlots[2] = _pqSlot(
            SLHDSA_ADAPTER,
            keccak256("slh-1"),
            FRAME_LEANSPHINCS,
            keccak256("f-hash"),
            IHybridAgileValidator.AlgoFamily.HASH_SLHDSA
        );
        fourSlots[3] = _pqSlot(
            FALCON_ADAPTER,
            keccak256("falcon-1"),
            address(0),
            bytes32(0),
            IHybridAgileValidator.AlgoFamily.LATTICE_FALCON
        );
        harness.validateSlotSet(fourSlots, false);
        assertTrue(harness.hasClassicalSlot(fourSlots));
    }

    // -------------------------------------------------------------------------
    // S2: Cross-Assumption-Class Diversity
    // -------------------------------------------------------------------------

    function test_validateSlotSet_rejectsSameAssumptionClass() public {
        // 2x ECC -> classMask = 0b001 (0x01)
        IHybridAgileValidator.SlotConfig[] memory twoEcc = new IHybridAgileValidator.SlotConfig[](2);
        twoEcc[0] = _eccSlot(EOA_1, address(0), bytes32(0));
        twoEcc[1] = _eccSlot(EOA_2, address(0), bytes32(0));

        vm.expectRevert(abi.encodeWithSelector(IHybridAgileValidator.InsufficientClassDiversity.selector, uint8(0x01)));
        harness.validateSlotSet(twoEcc, false);

        // 4x ECC -> classMask = 0b001 (0x01)
        IHybridAgileValidator.SlotConfig[] memory fourEcc = new IHybridAgileValidator.SlotConfig[](4);
        fourEcc[0] = _eccSlot(EOA_1, address(0), bytes32(0));
        fourEcc[1] = _eccSlot(EOA_2, address(0), bytes32(0));
        fourEcc[2] = _eccSlot(EOA_3, address(0), bytes32(0));
        fourEcc[3] = _eccSlot(EOA_4, address(0), bytes32(0));

        vm.expectRevert(abi.encodeWithSelector(IHybridAgileValidator.InsufficientClassDiversity.selector, uint8(0x01)));
        harness.validateSlotSet(fourEcc, false);

        // ML-DSA + FALCON -> both LATTICE, classMask = 0b010 (0x02)
        IHybridAgileValidator.SlotConfig[] memory twoLattice = new IHybridAgileValidator.SlotConfig[](2);
        twoLattice[0] = _pqSlot(
            MLDSA_ADAPTER, keccak256("mldsa-1"), address(0), bytes32(0), IHybridAgileValidator.AlgoFamily.LATTICE_MLDSA
        );
        twoLattice[1] = _pqSlot(
            FALCON_ADAPTER,
            keccak256("falcon-1"),
            address(0),
            bytes32(0),
            IHybridAgileValidator.AlgoFamily.LATTICE_FALCON
        );

        vm.expectRevert(abi.encodeWithSelector(IHybridAgileValidator.InsufficientClassDiversity.selector, uint8(0x02)));
        harness.validateSlotSet(twoLattice, false);

        // SLH-DSA + leanSPHINCS -> both HASH, classMask = 0b100 (0x04)
        IHybridAgileValidator.SlotConfig[] memory twoHash = new IHybridAgileValidator.SlotConfig[](2);
        twoHash[0] = _pqSlot(
            SLHDSA_ADAPTER, keccak256("slh-1"), address(0), bytes32(0), IHybridAgileValidator.AlgoFamily.HASH_SLHDSA
        );
        twoHash[1] = _pqSlot(
            LEANSPHINCS_ADAPTER,
            keccak256("sphincs-1"),
            address(0),
            bytes32(0),
            IHybridAgileValidator.AlgoFamily.HASH_LEANSPHINCS
        );

        vm.expectRevert(abi.encodeWithSelector(IHybridAgileValidator.InsufficientClassDiversity.selector, uint8(0x04)));
        harness.validateSlotSet(twoHash, true);
    }

    // -------------------------------------------------------------------------
    // S6: Irreversible Classical Retirement
    // -------------------------------------------------------------------------

    function test_validateSlotSet_rejectsClassicalWhenRetired() public {
        // ECC + ML-DSA with classicalRetired = true
        IHybridAgileValidator.SlotConfig[] memory eccMlDsa = new IHybridAgileValidator.SlotConfig[](2);
        eccMlDsa[0] = _eccSlot(EOA_1, address(0), bytes32(0));
        eccMlDsa[1] = _pqSlot(
            MLDSA_ADAPTER, keccak256("mldsa-1"), address(0), bytes32(0), IHybridAgileValidator.AlgoFamily.LATTICE_MLDSA
        );

        vm.expectRevert(IHybridAgileValidator.ClassicalRetired.selector);
        harness.validateSlotSet(eccMlDsa, true);

        // Even with two PQ classes present, a third ECC slot must still be rejected when retired
        IHybridAgileValidator.SlotConfig[] memory pqPlusEcc = new IHybridAgileValidator.SlotConfig[](3);
        pqPlusEcc[0] = _pqSlot(
            MLDSA_ADAPTER, keccak256("mldsa-1"), address(0), bytes32(0), IHybridAgileValidator.AlgoFamily.LATTICE_MLDSA
        );
        pqPlusEcc[1] = _pqSlot(
            SLHDSA_ADAPTER, keccak256("slh-1"), address(0), bytes32(0), IHybridAgileValidator.AlgoFamily.HASH_SLHDSA
        );
        pqPlusEcc[2] = _eccSlot(EOA_1, address(0), bytes32(0));

        vm.expectRevert(IHybridAgileValidator.ClassicalRetired.selector);
        harness.validateSlotSet(pqPlusEcc, true);
    }

    // -------------------------------------------------------------------------
    // Review Focus #1: Slot Bounds & Malformed SlotConfig
    // -------------------------------------------------------------------------

    function test_validateSlotSet_rejectsInvalidBoundsAndMalformedSlot() public {
        // 0 slots
        IHybridAgileValidator.SlotConfig[] memory zeroSlots = new IHybridAgileValidator.SlotConfig[](0);
        vm.expectRevert(abi.encodeWithSelector(IHybridAgileValidator.InvalidSlotCount.selector, 0));
        harness.validateSlotSet(zeroSlots, false);

        // 1 slot
        IHybridAgileValidator.SlotConfig[] memory oneSlot = new IHybridAgileValidator.SlotConfig[](1);
        oneSlot[0] = _eccSlot(EOA_1, address(0), bytes32(0));
        vm.expectRevert(abi.encodeWithSelector(IHybridAgileValidator.InvalidSlotCount.selector, 1));
        harness.validateSlotSet(oneSlot, false);

        // 5 slots
        IHybridAgileValidator.SlotConfig[] memory fiveSlots = new IHybridAgileValidator.SlotConfig[](5);
        fiveSlots[0] = _eccSlot(EOA_1, address(0), bytes32(0));
        fiveSlots[1] = _pqSlot(
            MLDSA_ADAPTER, keccak256("mldsa-1"), address(0), bytes32(0), IHybridAgileValidator.AlgoFamily.LATTICE_MLDSA
        );
        fiveSlots[2] = _pqSlot(
            SLHDSA_ADAPTER, keccak256("slh-1"), address(0), bytes32(0), IHybridAgileValidator.AlgoFamily.HASH_SLHDSA
        );
        fiveSlots[3] = _pqSlot(
            FALCON_ADAPTER,
            keccak256("falcon-1"),
            address(0),
            bytes32(0),
            IHybridAgileValidator.AlgoFamily.LATTICE_FALCON
        );
        fiveSlots[4] = _pqSlot(
            LEANSPHINCS_ADAPTER,
            keccak256("sphincs-1"),
            address(0),
            bytes32(0),
            IHybridAgileValidator.AlgoFamily.HASH_LEANSPHINCS
        );
        vm.expectRevert(abi.encodeWithSelector(IHybridAgileValidator.InvalidSlotCount.selector, 5));
        harness.validateSlotSet(fiveSlots, false);

        // AlgoFamily.NONE
        IHybridAgileValidator.SlotConfig[] memory badFamily = new IHybridAgileValidator.SlotConfig[](2);
        badFamily[0] = _slot(abi.encodePacked(EOA_1), address(0), bytes32(0), IHybridAgileValidator.AlgoFamily.NONE);
        badFamily[1] = _pqSlot(
            MLDSA_ADAPTER, keccak256("mldsa-1"), address(0), bytes32(0), IHybridAgileValidator.AlgoFamily.LATTICE_MLDSA
        );
        vm.expectRevert(
            abi.encodeWithSelector(
                IHybridAgileValidator.InvalidAlgoFamily.selector, IHybridAgileValidator.AlgoFamily.NONE
            )
        );
        harness.validateSlotSet(badFamily, false);

        // signer.length < 20 (empty and 19 bytes)
        IHybridAgileValidator.SlotConfig memory emptySigner =
            _slot("", address(0), bytes32(0), IHybridAgileValidator.AlgoFamily.CLASSICAL_ECC);
        vm.expectRevert(abi.encodeWithSelector(IHybridAgileValidator.InvalidSignerLength.selector, 0));
        harness.validateSlotConfig(emptySigner);

        IHybridAgileValidator.SlotConfig memory shortSigner =
            _slot(new bytes(19), address(0), bytes32(0), IHybridAgileValidator.AlgoFamily.LATTICE_MLDSA);
        vm.expectRevert(abi.encodeWithSelector(IHybridAgileValidator.InvalidSignerLength.selector, 19));
        harness.validateSlotConfig(shortSigner);

        // Zero EOA / verifier address (20 zero bytes)
        IHybridAgileValidator.SlotConfig memory zeroEoa =
            _slot(abi.encodePacked(address(0)), address(0), bytes32(0), IHybridAgileValidator.AlgoFamily.CLASSICAL_ECC);
        vm.expectRevert(IHybridAgileValidator.ZeroSignerAddress.selector);
        harness.validateSlotConfig(zeroEoa);

        // Zero verifier prefix in 52-byte ERC-7913 signer with non-zero key tail
        IHybridAgileValidator.SlotConfig memory zeroVerifierPrefix = _slot(
            _erc7913Signer(address(0), keccak256("nonzero-key")),
            address(0),
            bytes32(0),
            IHybridAgileValidator.AlgoFamily.LATTICE_MLDSA
        );
        vm.expectRevert(IHybridAgileValidator.ZeroSignerAddress.selector);
        harness.validateSlotConfig(zeroVerifierPrefix);

        // Half-populated frame config: frameVerifier != 0 && frameKey == 0
        IHybridAgileValidator.SlotConfig memory verifierWithoutKey = _eccSlot(EOA_1, FRAME_SECP256K1, bytes32(0));
        vm.expectRevert(
            abi.encodeWithSelector(IHybridAgileValidator.MalformedFrameConfig.selector, FRAME_SECP256K1, bytes32(0))
        );
        harness.validateSlotConfig(verifierWithoutKey);

        // Half-populated frame config: frameVerifier == 0 && frameKey != 0
        bytes32 orphanKey = keccak256("orphan-key");
        IHybridAgileValidator.SlotConfig memory keyWithoutVerifier = _eccSlot(EOA_1, address(0), orphanKey);
        vm.expectRevert(
            abi.encodeWithSelector(IHybridAgileValidator.MalformedFrameConfig.selector, address(0), orphanKey)
        );
        harness.validateSlotConfig(keyWithoutVerifier);

        // Also rejected via validateSlotSet
        IHybridAgileValidator.SlotConfig[] memory malformedInSet = new IHybridAgileValidator.SlotConfig[](2);
        malformedInSet[0] = verifierWithoutKey;
        malformedInSet[1] = _pqSlot(
            MLDSA_ADAPTER, keccak256("mldsa-1"), address(0), bytes32(0), IHybridAgileValidator.AlgoFamily.LATTICE_MLDSA
        );
        vm.expectRevert(
            abi.encodeWithSelector(IHybridAgileValidator.MalformedFrameConfig.selector, FRAME_SECP256K1, bytes32(0))
        );
        harness.validateSlotSet(malformedInSet, false);
    }

    // -------------------------------------------------------------------------
    // Review Focus #1: Duplicate Signers & Duplicate Non-Zero Frame Keys
    // -------------------------------------------------------------------------

    function test_validateSlotSet_rejectsDuplicateSignerOrFrameKey() public {
        // Identical 20-byte signer across two different families (gaming S2)
        IHybridAgileValidator.SlotConfig[] memory dupEoa = new IHybridAgileValidator.SlotConfig[](2);
        dupEoa[0] =
            _slot(abi.encodePacked(EOA_1), address(0), bytes32(0), IHybridAgileValidator.AlgoFamily.CLASSICAL_ECC);
        dupEoa[1] =
            _slot(abi.encodePacked(EOA_1), address(0), bytes32(0), IHybridAgileValidator.AlgoFamily.LATTICE_MLDSA);
        vm.expectRevert(abi.encodeWithSelector(IHybridAgileValidator.DuplicateSigner.selector, uint8(0), uint8(1)));
        harness.validateSlotSet(dupEoa, false);

        // Identical 52-byte ERC-7913 signer in non-adjacent slots (0 and 2)
        bytes memory sharedPqSigner = _erc7913Signer(MLDSA_ADAPTER, keccak256("shared-key"));
        IHybridAgileValidator.SlotConfig[] memory dupPq = new IHybridAgileValidator.SlotConfig[](3);
        dupPq[0] = _slot(sharedPqSigner, address(0), bytes32(0), IHybridAgileValidator.AlgoFamily.LATTICE_MLDSA);
        dupPq[1] = _pqSlot(
            SLHDSA_ADAPTER, keccak256("slh-1"), address(0), bytes32(0), IHybridAgileValidator.AlgoFamily.HASH_SLHDSA
        );
        dupPq[2] = _slot(sharedPqSigner, address(0), bytes32(0), IHybridAgileValidator.AlgoFamily.LATTICE_FALCON);
        vm.expectRevert(abi.encodeWithSelector(IHybridAgileValidator.DuplicateSigner.selector, uint8(0), uint8(2)));
        harness.validateSlotSet(dupPq, true);

        // Identical non-zero (frameVerifier, frameKey) across distinct signers (gaming 8141 S2):
        // Case A: two HASH slots sharing enshrined (LEANSPHINCS_VERIFIER, sharedFrameKey) in a 3-slot hybrid set
        bytes32 sharedFrameKey = keccak256("shared-frame-key");
        IHybridAgileValidator.SlotConfig[] memory dupEnshrinedFrame = new IHybridAgileValidator.SlotConfig[](3);
        dupEnshrinedFrame[0] = _eccSlot(EOA_1, FRAME_SECP256K1, keccak256("ecc-frame-key"));
        dupEnshrinedFrame[1] = _pqSlot(
            LEANSPHINCS_ADAPTER,
            keccak256("sphincs-1"),
            FRAME_LEANSPHINCS,
            sharedFrameKey,
            IHybridAgileValidator.AlgoFamily.HASH_LEANSPHINCS
        );
        dupEnshrinedFrame[2] = _pqSlot(
            SLHDSA_ADAPTER,
            keccak256("slh-1"),
            FRAME_LEANSPHINCS,
            sharedFrameKey,
            IHybridAgileValidator.AlgoFamily.HASH_SLHDSA
        );
        vm.expectRevert(
            abi.encodeWithSelector(IHybridAgileValidator.DuplicateFrameKey.selector, FRAME_LEANSPHINCS, sharedFrameKey)
        );
        harness.validateSlotSet(dupEnshrinedFrame, false);

        // Case B: two cross-class slots sharing a custom/future non-enshrined (frameVerifier, frameKey)
        address customFrameVerifier = address(0x81b0);
        IHybridAgileValidator.SlotConfig[] memory dupCustomFrame = new IHybridAgileValidator.SlotConfig[](2);
        dupCustomFrame[0] = _eccSlot(EOA_1, customFrameVerifier, sharedFrameKey);
        dupCustomFrame[1] = _pqSlot(
            MLDSA_ADAPTER,
            keccak256("mldsa-1"),
            customFrameVerifier,
            sharedFrameKey,
            IHybridAgileValidator.AlgoFamily.LATTICE_MLDSA
        );
        vm.expectRevert(
            abi.encodeWithSelector(
                IHybridAgileValidator.DuplicateFrameKey.selector, customFrameVerifier, sharedFrameKey
            )
        );
        harness.validateSlotSet(dupCustomFrame, false);

        // Two slots both with empty (address(0), bytes32(0)) frame config MUST be allowed (4337-only)
        IHybridAgileValidator.SlotConfig[] memory bothEmptyFrame = new IHybridAgileValidator.SlotConfig[](2);
        bothEmptyFrame[0] = _pqSlot(
            MLDSA_ADAPTER, keccak256("mldsa-1"), address(0), bytes32(0), IHybridAgileValidator.AlgoFamily.LATTICE_MLDSA
        );
        bothEmptyFrame[1] = _pqSlot(
            SLHDSA_ADAPTER, keccak256("slh-1"), address(0), bytes32(0), IHybridAgileValidator.AlgoFamily.HASH_SLHDSA
        );
        harness.validateSlotSet(bothEmptyFrame, true);

        // Same frameKey across DIFFERENT non-zero frameVerifiers is distinct and allowed
        IHybridAgileValidator.SlotConfig[] memory diffVerifierSameKey = new IHybridAgileValidator.SlotConfig[](2);
        diffVerifierSameKey[0] = _eccSlot(EOA_1, FRAME_SECP256K1, sharedFrameKey);
        diffVerifierSameKey[1] = _pqSlot(
            LEANSPHINCS_ADAPTER,
            keccak256("sphincs-1"),
            FRAME_LEANSPHINCS,
            sharedFrameKey,
            IHybridAgileValidator.AlgoFamily.HASH_LEANSPHINCS
        );
        harness.validateSlotSet(diffVerifierSameKey, false);

        // Same non-zero frameVerifier with DIFFERENT frameKeys is distinct and allowed
        IHybridAgileValidator.SlotConfig[] memory sameVerifierDiffKeys = new IHybridAgileValidator.SlotConfig[](3);
        sameVerifierDiffKeys[0] = _eccSlot(EOA_1, FRAME_SECP256K1, keccak256("k-ecc"));
        sameVerifierDiffKeys[1] = _pqSlot(
            LEANSPHINCS_ADAPTER,
            keccak256("sphincs-1"),
            FRAME_LEANSPHINCS,
            keccak256("k-hash-1"),
            IHybridAgileValidator.AlgoFamily.HASH_LEANSPHINCS
        );
        sameVerifierDiffKeys[2] = _pqSlot(
            LEANSPHINCS_ADAPTER,
            keccak256("sphincs-2"),
            FRAME_LEANSPHINCS,
            keccak256("k-hash-2"),
            IHybridAgileValidator.AlgoFamily.HASH_LEANSPHINCS
        );
        harness.validateSlotSet(sameVerifierDiffKeys, false);
    }

    function test_validateSlotConfig_enforcesEnshrinedFrameVerifierFamilyMatch() public {
        bytes32 k1 = keccak256("k-1");
        bytes32 k2 = keccak256("k-2");

        // SECP256K1_VERIFIER (0x81a1) rejected on all PQ families
        IHybridAgileValidator.AlgoFamily[4] memory pqFamilies = [
            IHybridAgileValidator.AlgoFamily.LATTICE_MLDSA,
            IHybridAgileValidator.AlgoFamily.LATTICE_FALCON,
            IHybridAgileValidator.AlgoFamily.HASH_LEANSPHINCS,
            IHybridAgileValidator.AlgoFamily.HASH_SLHDSA
        ];
        for (uint256 i = 0; i < pqFamilies.length; ++i) {
            IHybridAgileValidator.SlotConfig memory badSecp =
                _pqSlot(MLDSA_ADAPTER, k1, FRAME_SECP256K1, k1, pqFamilies[i]);
            vm.expectRevert(
                abi.encodeWithSelector(
                    IHybridAgileValidator.FrameVerifierFamilyMismatch.selector, FRAME_SECP256K1, pqFamilies[i]
                )
            );
            harness.validateSlotConfig(badSecp);
        }

        // LEANSPHINCS_VERIFIER (0x81a3) rejected on ECC and LATTICE families
        IHybridAgileValidator.SlotConfig memory badEccOnSphincs = _eccSlot(EOA_1, FRAME_LEANSPHINCS, k1);
        vm.expectRevert(
            abi.encodeWithSelector(
                IHybridAgileValidator.FrameVerifierFamilyMismatch.selector,
                FRAME_LEANSPHINCS,
                IHybridAgileValidator.AlgoFamily.CLASSICAL_ECC
            )
        );
        harness.validateSlotConfig(badEccOnSphincs);

        IHybridAgileValidator.AlgoFamily[2] memory latticeFamilies =
            [IHybridAgileValidator.AlgoFamily.LATTICE_MLDSA, IHybridAgileValidator.AlgoFamily.LATTICE_FALCON];
        for (uint256 i = 0; i < latticeFamilies.length; ++i) {
            IHybridAgileValidator.SlotConfig memory badLatticeOnSphincs =
                _pqSlot(MLDSA_ADAPTER, k1, FRAME_LEANSPHINCS, k1, latticeFamilies[i]);
            vm.expectRevert(
                abi.encodeWithSelector(
                    IHybridAgileValidator.FrameVerifierFamilyMismatch.selector, FRAME_LEANSPHINCS, latticeFamilies[i]
                )
            );
            harness.validateSlotConfig(badLatticeOnSphincs);
        }

        // Rejected inside validateSlotSet too (blocks sneaking SECP256K1 into an 8141 PQ slot or post-retirement set)
        IHybridAgileValidator.SlotConfig[] memory sneakSecp = new IHybridAgileValidator.SlotConfig[](2);
        sneakSecp[0] = _eccSlot(EOA_1, FRAME_SECP256K1, k1);
        sneakSecp[1] =
            _pqSlot(LEANSPHINCS_ADAPTER, k2, FRAME_SECP256K1, k2, IHybridAgileValidator.AlgoFamily.HASH_LEANSPHINCS);
        vm.expectRevert(
            abi.encodeWithSelector(
                IHybridAgileValidator.FrameVerifierFamilyMismatch.selector,
                FRAME_SECP256K1,
                IHybridAgileValidator.AlgoFamily.HASH_LEANSPHINCS
            )
        );
        harness.validateSlotSet(sneakSecp, false);

        // Valid enshrined pairs & non-enshrined custom verifier pass
        harness.validateSlotConfig(_eccSlot(EOA_1, FRAME_SECP256K1, k1));
        harness.validateSlotConfig(
            _pqSlot(LEANSPHINCS_ADAPTER, k1, FRAME_LEANSPHINCS, k1, IHybridAgileValidator.AlgoFamily.HASH_LEANSPHINCS)
        );
        harness.validateSlotConfig(
            _pqSlot(SLHDSA_ADAPTER, k1, FRAME_LEANSPHINCS, k1, IHybridAgileValidator.AlgoFamily.HASH_SLHDSA)
        );
        harness.validateSlotConfig(
            _pqSlot(MLDSA_ADAPTER, k1, address(0x81b1), k1, IHybridAgileValidator.AlgoFamily.LATTICE_MLDSA)
        );
    }

    // -------------------------------------------------------------------------
    // Emergency Key Config Validation
    // -------------------------------------------------------------------------

    function test_validateEmergencyConfig_requiresHashSlhDsaAndValidSigner() public {
        bytes memory validSlhSigner = _erc7913Signer(SLHDSA_ADAPTER, keccak256("emergency-slh-pk"));
        assertEq(validSlhSigner.length, 52);

        // Accepts HASH_SLHDSA with 52-byte ERC-7913 signer
        harness.validateEmergencyConfig(validSlhSigner, IHybridAgileValidator.AlgoFamily.HASH_SLHDSA);

        // Accepts HASH_SLHDSA with 20-byte non-zero signer
        harness.validateEmergencyConfig(abi.encodePacked(SLHDSA_ADAPTER), IHybridAgileValidator.AlgoFamily.HASH_SLHDSA);

        // Rejects every non-HASH_SLHDSA family
        vm.expectRevert(
            abi.encodeWithSelector(
                IHybridAgileValidator.InvalidEmergencyFamily.selector, IHybridAgileValidator.AlgoFamily.NONE
            )
        );
        harness.validateEmergencyConfig(validSlhSigner, IHybridAgileValidator.AlgoFamily.NONE);

        vm.expectRevert(
            abi.encodeWithSelector(
                IHybridAgileValidator.InvalidEmergencyFamily.selector, IHybridAgileValidator.AlgoFamily.CLASSICAL_ECC
            )
        );
        harness.validateEmergencyConfig(validSlhSigner, IHybridAgileValidator.AlgoFamily.CLASSICAL_ECC);

        vm.expectRevert(
            abi.encodeWithSelector(
                IHybridAgileValidator.InvalidEmergencyFamily.selector, IHybridAgileValidator.AlgoFamily.LATTICE_MLDSA
            )
        );
        harness.validateEmergencyConfig(validSlhSigner, IHybridAgileValidator.AlgoFamily.LATTICE_MLDSA);

        vm.expectRevert(
            abi.encodeWithSelector(
                IHybridAgileValidator.InvalidEmergencyFamily.selector, IHybridAgileValidator.AlgoFamily.LATTICE_FALCON
            )
        );
        harness.validateEmergencyConfig(validSlhSigner, IHybridAgileValidator.AlgoFamily.LATTICE_FALCON);

        vm.expectRevert(
            abi.encodeWithSelector(
                IHybridAgileValidator.InvalidEmergencyFamily.selector, IHybridAgileValidator.AlgoFamily.HASH_LEANSPHINCS
            )
        );
        harness.validateEmergencyConfig(validSlhSigner, IHybridAgileValidator.AlgoFamily.HASH_LEANSPHINCS);

        // Rejects signer.length < 20
        vm.expectRevert(abi.encodeWithSelector(IHybridAgileValidator.InvalidSignerLength.selector, 0));
        harness.validateEmergencyConfig("", IHybridAgileValidator.AlgoFamily.HASH_SLHDSA);

        vm.expectRevert(abi.encodeWithSelector(IHybridAgileValidator.InvalidSignerLength.selector, 19));
        harness.validateEmergencyConfig(new bytes(19), IHybridAgileValidator.AlgoFamily.HASH_SLHDSA);

        // Rejects zero verifier/address prefix (20 B and 52 B)
        vm.expectRevert(IHybridAgileValidator.ZeroSignerAddress.selector);
        harness.validateEmergencyConfig(abi.encodePacked(address(0)), IHybridAgileValidator.AlgoFamily.HASH_SLHDSA);

        vm.expectRevert(IHybridAgileValidator.ZeroSignerAddress.selector);
        harness.validateEmergencyConfig(
            _erc7913Signer(address(0), keccak256("emergency-slh-pk")), IHybridAgileValidator.AlgoFamily.HASH_SLHDSA
        );
    }

    // -------------------------------------------------------------------------
    // Timelock Delay Validation & Resolution + Helpers
    // -------------------------------------------------------------------------

    function test_validateEmergencyDistinctFromSlots_rejectsMatchingSlot() public {
        IHybridAgileValidator.SlotConfig[] memory slots = new IHybridAgileValidator.SlotConfig[](2);
        slots[0] = _eccSlot(EOA_1, address(0), bytes32(0));
        slots[1] = _pqSlot(
            SLHDSA_ADAPTER,
            keccak256("slh-slot-1"),
            address(0),
            bytes32(0),
            IHybridAgileValidator.AlgoFamily.HASH_SLHDSA
        );

        // Distinct emergency signer passes
        harness.validateEmergencyDistinctFromSlots(slots, _erc7913Signer(SLHDSA_ADAPTER, keccak256("emerg-distinct")));

        // Matching slot 0 reverts EmergencySignerMatchesSlot(0)
        vm.expectRevert(abi.encodeWithSelector(IHybridAgileValidator.EmergencySignerMatchesSlot.selector, uint8(0)));
        harness.validateEmergencyDistinctFromSlots(slots, slots[0].signer);

        // Matching slot 1 reverts EmergencySignerMatchesSlot(1)
        vm.expectRevert(abi.encodeWithSelector(IHybridAgileValidator.EmergencySignerMatchesSlot.selector, uint8(1)));
        harness.validateEmergencyDistinctFromSlots(slots, slots[1].signer);
    }

    function test_timelockDelay_validationAndResolution() public {
        // validateTimelockDelay rejects < 1 hour (including 0)
        vm.expectRevert(
            abi.encodeWithSelector(IHybridAgileValidator.TimelockDelayTooShort.selector, uint64(0), uint64(1 hours))
        );
        harness.validateTimelockDelay(0);

        vm.expectRevert(
            abi.encodeWithSelector(
                IHybridAgileValidator.TimelockDelayTooShort.selector, uint64(1 hours - 1), uint64(1 hours)
            )
        );
        harness.validateTimelockDelay(1 hours - 1);

        // validateTimelockDelay rejects > 30 days
        vm.expectRevert(
            abi.encodeWithSelector(
                IHybridAgileValidator.TimelockDelayTooLong.selector, uint64(30 days + 1), uint64(30 days)
            )
        );
        harness.validateTimelockDelay(30 days + 1);

        vm.expectRevert(
            abi.encodeWithSelector(
                IHybridAgileValidator.TimelockDelayTooLong.selector, type(uint64).max, uint64(30 days)
            )
        );
        harness.validateTimelockDelay(type(uint64).max);

        // validateTimelockDelay accepts [1 hours, 30 days]
        harness.validateTimelockDelay(1 hours);
        harness.validateTimelockDelay(48 hours);
        harness.validateTimelockDelay(30 days);

        // resolveTimelockDelay maps 0 -> DEFAULT_TIMELOCK_DELAY (48 hours)
        assertEq(harness.resolveTimelockDelay(0), 48 hours);

        // resolveTimelockDelay rejects 0 < delay < 1 hour and delay > 30 days
        vm.expectRevert(
            abi.encodeWithSelector(IHybridAgileValidator.TimelockDelayTooShort.selector, uint64(1), uint64(1 hours))
        );
        harness.resolveTimelockDelay(1);

        vm.expectRevert(
            abi.encodeWithSelector(
                IHybridAgileValidator.TimelockDelayTooShort.selector, uint64(1 hours - 1), uint64(1 hours)
            )
        );
        harness.resolveTimelockDelay(1 hours - 1);

        vm.expectRevert(
            abi.encodeWithSelector(
                IHybridAgileValidator.TimelockDelayTooLong.selector, uint64(30 days + 1), uint64(30 days)
            )
        );
        harness.resolveTimelockDelay(30 days + 1);

        // resolveTimelockDelay passes through valid [1 hours, 30 days] values
        assertEq(harness.resolveTimelockDelay(1 hours), 1 hours);
        assertEq(harness.resolveTimelockDelay(72 hours), 72 hours);
        assertEq(harness.resolveTimelockDelay(30 days), 30 days);
    }

    function test_hasClassicalSlot_edgeCases() public view {
        IHybridAgileValidator.SlotConfig[] memory empty = new IHybridAgileValidator.SlotConfig[](0);
        assertFalse(harness.hasClassicalSlot(empty));

        IHybridAgileValidator.SlotConfig[] memory eccAtEnd = new IHybridAgileValidator.SlotConfig[](3);
        eccAtEnd[0] = _pqSlot(
            MLDSA_ADAPTER, keccak256("mldsa-1"), address(0), bytes32(0), IHybridAgileValidator.AlgoFamily.LATTICE_MLDSA
        );
        eccAtEnd[1] = _pqSlot(
            SLHDSA_ADAPTER, keccak256("slh-1"), address(0), bytes32(0), IHybridAgileValidator.AlgoFamily.HASH_SLHDSA
        );
        eccAtEnd[2] = _eccSlot(EOA_1, address(0), bytes32(0));
        assertTrue(harness.hasClassicalSlot(eccAtEnd));
    }

    function testFuzz_validateTimelockDelay(uint64 delay) public {
        if (delay < 1 hours) {
            vm.expectRevert(
                abi.encodeWithSelector(IHybridAgileValidator.TimelockDelayTooShort.selector, delay, uint64(1 hours))
            );
            harness.validateTimelockDelay(delay);

            if (delay == 0) {
                assertEq(harness.resolveTimelockDelay(delay), 48 hours);
            } else {
                vm.expectRevert(
                    abi.encodeWithSelector(IHybridAgileValidator.TimelockDelayTooShort.selector, delay, uint64(1 hours))
                );
                harness.resolveTimelockDelay(delay);
            }
        } else if (delay > 30 days) {
            vm.expectRevert(
                abi.encodeWithSelector(IHybridAgileValidator.TimelockDelayTooLong.selector, delay, uint64(30 days))
            );
            harness.validateTimelockDelay(delay);

            vm.expectRevert(
                abi.encodeWithSelector(IHybridAgileValidator.TimelockDelayTooLong.selector, delay, uint64(30 days))
            );
            harness.resolveTimelockDelay(delay);
        } else {
            harness.validateTimelockDelay(delay);
            assertEq(harness.resolveTimelockDelay(delay), delay);
        }
    }

    function testFuzz_validateSlotConfig_shortSignerReverts(uint8 len) public {
        len = uint8(bound(len, 0, 19));
        IHybridAgileValidator.SlotConfig memory slot =
            _slot(new bytes(len), address(0), bytes32(0), IHybridAgileValidator.AlgoFamily.LATTICE_MLDSA);
        vm.expectRevert(abi.encodeWithSelector(IHybridAgileValidator.InvalidSignerLength.selector, uint256(len)));
        harness.validateSlotConfig(slot);
    }

    function testFuzz_validateSlotConfig_signerAddressCheck(address prefix, bytes calldata tail) public {
        bytes memory signer = abi.encodePacked(prefix, tail);
        IHybridAgileValidator.SlotConfig memory slot =
            _slot(signer, address(0), bytes32(0), IHybridAgileValidator.AlgoFamily.LATTICE_MLDSA);
        if (prefix == address(0)) {
            vm.expectRevert(IHybridAgileValidator.ZeroSignerAddress.selector);
            harness.validateSlotConfig(slot);
        } else {
            harness.validateSlotConfig(slot);
        }
    }
}
