// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Test} from "forge-std/Test.sol";
import {EntryPoint} from "account-abstraction/core/EntryPoint.sol";
import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {
    ERC7579Utils,
    Mode,
    ModeSelector,
    ModePayload
} from "@openzeppelin/contracts/account/utils/draft-ERC7579Utils.sol";
import {IERC1271} from "@openzeppelin/contracts/interfaces/IERC1271.sol";
import {IERC7579Execution, MODULE_TYPE_VALIDATOR} from "@openzeppelin/contracts/interfaces/draft-IERC7579.sol";

import {IHybridAgileValidator} from "../../src/interfaces/IHybridAgileValidator.sol";
import {HybridAgileValidator} from "../../src/modules/HybridAgileValidator.sol";
import {ReferenceFrameAccount} from "../../src/reference/ReferenceFrameAccount.sol";
import {MockERC7579Wallet} from "../mocks/MockERC7579Wallet.sol";
import {PlainOZAccountERC7579} from "../mocks/PlainOZAccountERC7579.sol";
import {MockFrameEnv} from "../mocks/MockFrameEnv.sol";
import {MockERC7913Verifier} from "../mocks/MockERC7913Verifier.sol";
import {MockTarget} from "../mocks/MockTarget.sol";

/// @title WalletCompatTest
/// @notice Proves `HybridAgileValidator` is wallet-agnostic across heterogeneous ERC-7579 smart accounts:
///         installs the EXACT SAME deployed `HybridAgileValidator` instance simultaneously on:
///         - Wallet A: `ReferenceFrameAccount` (OpenZeppelin `AccountERC7579Hooked` + Type 11 frame support)
///         - Wallet B: `MockERC7579Wallet` (standalone single-validator ERC-7579 wallet — plain sequential nonce
///           routing + unprefixed ERC-1271 signatures, Type 1 installed)
///         - Wallet C: `PlainOZAccountERC7579` (unmodified upstream OpenZeppelin `AccountERC7579`, Type 1 only)
///         and verifies independent UserOp execution (real EntryPoint v0.9), ERC-1271 validation, and complete
///         per-account ERC-7201 storage isolation across freeze/swap/retire/uninstall operations.
contract WalletCompatTest is Test {
    bytes4 internal constant ERC1271_MAGIC = IERC1271.isValidSignature.selector;
    bytes4 internal constant ERC1271_INVALID = bytes4(0xffffffff);

    bytes32 internal immutable SINGLE_DEFAULT_MODE = Mode.unwrap(
        ERC7579Utils.encodeMode(
            ERC7579Utils.CALLTYPE_SINGLE,
            ERC7579Utils.EXECTYPE_DEFAULT,
            ModeSelector.wrap(bytes4(0)),
            ModePayload.wrap(bytes22(0))
        )
    );

    address internal constant BUNDLER = address(0xB01D1E4);
    address payable internal constant BENEFICIARY = payable(address(0xBEEF));
    address internal constant DAPP_SENDER = address(0x2222222222222222222222222222222222222222);

    EntryPoint internal entryPoint;
    MockFrameEnv internal frameEnv;
    MockERC7913Verifier internal mockVerifier;
    HybridAgileValidator internal sharedValidator;
    MockTarget internal mockTarget;

    ReferenceFrameAccount internal ozWallet;
    MockERC7579Wallet internal mockWallet;
    PlainOZAccountERC7579 internal plainOzWallet;

    // Wallet A (OZ ReferenceFrameAccount) keys
    uint256 internal constant A_ECC_PK = 0xA001;
    uint256 internal constant A_PQ_PK = 0xA002;
    uint256 internal constant A_SWAP_PQ_PK = 0xA003;
    uint256 internal constant A_EMERG_PK = 0xA004;

    // Wallet B (MockERC7579Wallet) keys
    uint256 internal constant B_ECC_PK = 0xB001;
    uint256 internal constant B_PQ_PK = 0xB002;
    uint256 internal constant B_SWAP_PQ_PK = 0xB003;
    uint256 internal constant B_EMERG_PK = 0xB004;

    // Wallet C (unmodified OZ AccountERC7579) keys
    uint256 internal constant C_ECC_PK = 0xC001;
    uint256 internal constant C_PQ_PK = 0xC002;
    uint256 internal constant C_EMERG_PK = 0xC004;

    function setUp() public {
        vm.warp(1_700_000_000);

        entryPoint = new EntryPoint();
        frameEnv = new MockFrameEnv();
        mockVerifier = new MockERC7913Verifier();
        sharedValidator = new HybridAgileValidator(address(frameEnv));
        mockTarget = new MockTarget();

        ozWallet = new ReferenceFrameAccount(address(frameEnv), false, address(entryPoint));
        ozWallet.initialize(
            address(sharedValidator),
            abi.encode(_initConfig(A_ECC_PK, A_PQ_PK, bytes12("walletA-pq-1"), A_EMERG_PK, bytes12("walletA-em-1")))
        );

        mockWallet = new MockERC7579Wallet(address(entryPoint));
        mockWallet.initialize(
            address(sharedValidator),
            abi.encode(_initConfig(B_ECC_PK, B_PQ_PK, bytes12("walletB-pq-1"), B_EMERG_PK, bytes12("walletB-em-1")))
        );

        plainOzWallet = new PlainOZAccountERC7579(address(entryPoint));
        plainOzWallet.initialize(
            address(sharedValidator),
            abi.encode(_initConfig(C_ECC_PK, C_PQ_PK, bytes12("walletC-pq-1"), C_EMERG_PK, bytes12("walletC-em-1")))
        );

        vm.deal(address(ozWallet), 10 ether);
        vm.deal(address(mockWallet), 10 ether);
        vm.deal(address(plainOzWallet), 10 ether);
    }

    // -------------------------------------------------------------------------
    // Helpers
    // -------------------------------------------------------------------------

    function _erc7913Signer(address keySigner, bytes12 tag) internal view returns (bytes memory) {
        return abi.encodePacked(address(mockVerifier), keySigner, tag);
    }

    function _initConfig(uint256 eccPk, uint256 pqPk, bytes12 pqTag, uint256 emergPk, bytes12 emergTag)
        internal
        view
        returns (IHybridAgileValidator.InitConfig memory)
    {
        IHybridAgileValidator.SlotConfig[] memory slots = new IHybridAgileValidator.SlotConfig[](2);
        slots[0] = IHybridAgileValidator.SlotConfig({
            signer: abi.encodePacked(vm.addr(eccPk)),
            frameVerifier: address(0),
            frameKey: bytes32(0),
            family: IHybridAgileValidator.AlgoFamily.CLASSICAL_ECC
        });
        slots[1] = IHybridAgileValidator.SlotConfig({
            signer: _erc7913Signer(vm.addr(pqPk), pqTag),
            frameVerifier: address(0),
            frameKey: bytes32(0),
            family: IHybridAgileValidator.AlgoFamily.LATTICE_MLDSA
        });

        return IHybridAgileValidator.InitConfig({
            slots: slots,
            emergencySigner: _erc7913Signer(vm.addr(emergPk), emergTag),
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

    function _ozNonce(uint64 seq) internal view returns (uint256) {
        return (uint256(uint160(address(sharedValidator))) << 96) | uint256(seq);
    }

    function _buildSignedUserOp(address sender, uint256 nonce, uint256 targetVal, uint256 pk0, uint256 pk1)
        internal
        view
        returns (PackedUserOperation memory op)
    {
        bytes memory execCalldata =
            abi.encodePacked(address(mockTarget), uint256(0), abi.encodeCall(MockTarget.setValue, (targetVal)));
        bytes memory callData = abi.encodeCall(IERC7579Execution.execute, (SINGLE_DEFAULT_MODE, execCalldata));

        op = PackedUserOperation({
            sender: sender,
            nonce: nonce,
            initCode: "",
            callData: callData,
            accountGasLimits: bytes32((uint256(1_000_000) << 128) | uint256(500_000)),
            preVerificationGas: 100_000,
            gasFees: bytes32((uint256(1 gwei) << 128) | uint256(1 gwei)),
            paymasterAndData: "",
            signature: ""
        });

        bytes32 userOpHash = entryPoint.getUserOpHash(op);
        bytes32 digest = sharedValidator.userOpDigest(sender, userOpHash);
        op.signature = _signTwoSlots(pk0, pk1, digest);
    }

    function _handleSingleOp(PackedUserOperation memory op) internal {
        PackedUserOperation[] memory ops = new PackedUserOperation[](1);
        ops[0] = op;
        vm.prank(BUNDLER, BUNDLER);
        entryPoint.handleOps(ops, BENEFICIARY);
    }

    // -------------------------------------------------------------------------
    // Compatibility & Isolation Tests
    // -------------------------------------------------------------------------

    function test_sameValidatorInstance_validatesUserOpsOnAllThreeWalletsSimultaneously() public {
        // Confirm distinct installation shapes & capabilities on the shared validator instance.
        assertEq(sharedValidator.getPolicy(address(ozWallet)).installCount, 2); // Type 1 + Type 11
        assertEq(sharedValidator.getPolicy(address(mockWallet)).installCount, 1); // Type 1 only
        assertEq(sharedValidator.getPolicy(address(plainOzWallet)).installCount, 1); // Type 1 only (upstream OZ)
        assertTrue(ozWallet.supportsModule(11));
        assertFalse(mockWallet.supportsModule(11));
        assertFalse(plainOzWallet.supportsModule(11));
        assertEq(mockWallet.validator(), address(sharedValidator));
        assertTrue(mockWallet.isModuleInstalled(MODULE_TYPE_VALIDATOR, address(sharedValidator), ""));
        assertTrue(ozWallet.isModuleInstalled(MODULE_TYPE_VALIDATOR, address(sharedValidator), ""));
        assertTrue(plainOzWallet.isModuleInstalled(MODULE_TYPE_VALIDATOR, address(sharedValidator), ""));

        // Wallet A & C use OZ validator-prefixed nonce; Wallet B uses plain nonce 0 (no validator address in nonce!).
        PackedUserOperation[] memory ops = new PackedUserOperation[](3);
        ops[0] = _buildSignedUserOp(address(ozWallet), _ozNonce(0), 111, A_ECC_PK, A_PQ_PK);
        ops[1] = _buildSignedUserOp(address(mockWallet), 0, 222, B_ECC_PK, B_PQ_PK);
        ops[2] = _buildSignedUserOp(address(plainOzWallet), _ozNonce(0), 333, C_ECC_PK, C_PQ_PK);

        // Execute all three heterogeneous wallets in a single real EntryPoint v0.9 handleOps bundle.
        vm.prank(BUNDLER, BUNDLER);
        entryPoint.handleOps(ops, BENEFICIARY);

        assertEq(mockTarget.callCount(), 3);
        assertEq(mockTarget.value(), 333);
        assertEq(mockTarget.lastCaller(), address(plainOzWallet));
    }

    function test_sameValidatorInstance_validatesERC1271WithDifferentRoutingConventions() public {
        bytes32 msgHash = keccak256("wallet-compat-1271-order");

        // Wallet A (OZ ReferenceFrameAccount): expects 20-byte validator prefix before inner signature.
        bytes32 digestA = sharedValidator.erc1271Digest(address(ozWallet), DAPP_SENDER, msgHash);
        bytes memory innerSigA = _signTwoSlots(A_ECC_PK, A_PQ_PK, digestA);
        bytes memory ozPrefixedSigA = abi.encodePacked(address(sharedValidator), innerSigA);

        vm.prank(DAPP_SENDER);
        assertEq(ozWallet.isValidSignature(msgHash, ozPrefixedSigA), ERC1271_MAGIC);
        // Unprefixed signature fails on OZ wallet.
        vm.prank(DAPP_SENDER);
        assertEq(ozWallet.isValidSignature(msgHash, innerSigA), ERC1271_INVALID);

        // Wallet C (unmodified upstream OZ AccountERC7579): expects 20-byte validator prefix too.
        bytes32 digestC = sharedValidator.erc1271Digest(address(plainOzWallet), DAPP_SENDER, msgHash);
        bytes memory innerSigC = _signTwoSlots(C_ECC_PK, C_PQ_PK, digestC);
        vm.prank(DAPP_SENDER);
        assertEq(
            plainOzWallet.isValidSignature(msgHash, abi.encodePacked(address(sharedValidator), innerSigC)),
            ERC1271_MAGIC
        );
        vm.prank(DAPP_SENDER);
        assertEq(plainOzWallet.isValidSignature(msgHash, innerSigC), ERC1271_INVALID);

        // Wallet B (MockERC7579Wallet): expects raw inner signature with NO 20-byte validator prefix.
        bytes32 digestB = sharedValidator.erc1271Digest(address(mockWallet), DAPP_SENDER, msgHash);
        bytes memory innerSigB = _signTwoSlots(B_ECC_PK, B_PQ_PK, digestB);

        vm.prank(DAPP_SENDER);
        assertEq(mockWallet.isValidSignature(msgHash, innerSigB), ERC1271_MAGIC);
        // Prefixed signature fails on MockERC7579Wallet.
        vm.prank(DAPP_SENDER);
        assertEq(
            mockWallet.isValidSignature(msgHash, abi.encodePacked(address(sharedValidator), innerSigB)), ERC1271_INVALID
        );

        // Even if a second MockERC7579Wallet installs the EXACT SAME keys as Wallet A, Wallet A's signature
        // cannot replay on it because EIP-712 ERC1271Auth binds `account` (S8).
        MockERC7579Wallet cloneKeysWallet = new MockERC7579Wallet(address(entryPoint));
        cloneKeysWallet.initialize(
            address(sharedValidator),
            abi.encode(_initConfig(A_ECC_PK, A_PQ_PK, bytes12("walletA-pq-1"), A_EMERG_PK, bytes12("walletA-em-1")))
        );

        vm.prank(DAPP_SENDER);
        assertEq(cloneKeysWallet.isValidSignature(msgHash, innerSigA), ERC1271_INVALID);
    }

    function test_freezeAndSwapOnWalletA_hasZeroEffectOnWalletB() public {
        bytes32 msgHash = keccak256("wallet-compat-isolation-hash");

        // 1. Freeze Slot 1 on Wallet A (ozWallet).
        bytes32 freezeDigestA = sharedValidator.controlDigest(
            address(ozWallet),
            IHybridAgileValidator.AuthKind.EMERGENCY,
            sharedValidator.actionHashFreeze(1, IHybridAgileValidator.AuthKind.EMERGENCY)
        );
        sharedValidator.freeze(
            address(ozWallet), 1, IHybridAgileValidator.AuthKind.EMERGENCY, _signEcdsa(A_EMERG_PK, freezeDigestA)
        );

        // Wallet A is halted: UserOp reverts AA24 and ERC-1271 returns 0xffffffff.
        PackedUserOperation memory frozenOpA =
            _buildSignedUserOp(address(ozWallet), _ozNonce(0), 999, A_ECC_PK, A_PQ_PK);
        PackedUserOperation[] memory opsA = new PackedUserOperation[](1);
        opsA[0] = frozenOpA;
        vm.prank(BUNDLER, BUNDLER);
        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA24 signature error"));
        entryPoint.handleOps(opsA, BENEFICIARY);

        bytes32 digestA0 = sharedValidator.erc1271Digest(address(ozWallet), DAPP_SENDER, msgHash);
        vm.prank(DAPP_SENDER);
        assertEq(
            ozWallet.isValidSignature(
                msgHash, abi.encodePacked(address(sharedValidator), _signTwoSlots(A_ECC_PK, A_PQ_PK, digestA0))
            ),
            ERC1271_INVALID
        );

        // Wallet B (mockWallet) and Wallet C (plainOzWallet) are completely unaffected: UserOp and ERC-1271 succeed!
        _handleSingleOp(_buildSignedUserOp(address(mockWallet), 0, 777, B_ECC_PK, B_PQ_PK));
        assertEq(mockTarget.value(), 777);
        assertEq(mockTarget.lastCaller(), address(mockWallet));

        _handleSingleOp(_buildSignedUserOp(address(plainOzWallet), _ozNonce(0), 778, C_ECC_PK, C_PQ_PK));
        assertEq(mockTarget.value(), 778);
        assertEq(mockTarget.lastCaller(), address(plainOzWallet));

        bytes32 digestB0 = sharedValidator.erc1271Digest(address(mockWallet), DAPP_SENDER, msgHash);
        vm.prank(DAPP_SENDER);
        assertEq(mockWallet.isValidSignature(msgHash, _signTwoSlots(B_ECC_PK, B_PQ_PK, digestB0)), ERC1271_MAGIC);

        bytes32 digestC0 = sharedValidator.erc1271Digest(address(plainOzWallet), DAPP_SENDER, msgHash);
        vm.prank(DAPP_SENDER);
        assertEq(
            plainOzWallet.isValidSignature(
                msgHash, abi.encodePacked(address(sharedValidator), _signTwoSlots(C_ECC_PK, C_PQ_PK, digestC0))
            ),
            ERC1271_MAGIC
        );

        // 2. Complete an emergency swap on Wallet A (Slot 1 -> HASH_SLHDSA).
        IHybridAgileValidator.SlotConfig memory swapSlotA = IHybridAgileValidator.SlotConfig({
            signer: _erc7913Signer(vm.addr(A_SWAP_PQ_PK), bytes12("walletA-slh1")),
            frameVerifier: address(0),
            frameKey: bytes32(0),
            family: IHybridAgileValidator.AlgoFamily.HASH_SLHDSA
        });
        bytes32 propDigestA = sharedValidator.controlDigest(
            address(ozWallet),
            IHybridAgileValidator.AuthKind.EMERGENCY,
            sharedValidator.actionHashProposeSwap(1, swapSlotA, IHybridAgileValidator.AuthKind.EMERGENCY)
        );
        sharedValidator.proposeSwap(
            address(ozWallet),
            1,
            swapSlotA,
            IHybridAgileValidator.AuthKind.EMERGENCY,
            _signEcdsa(A_EMERG_PK, propDigestA)
        );
        skip(48 hours);
        sharedValidator.executeSwap(address(ozWallet));
        bytes32 confirmDigestA = sharedValidator.controlDigest(
            address(ozWallet), IHybridAgileValidator.AuthKind.ALL_ORIGINAL, sharedValidator.actionHashConfirmSwap()
        );
        sharedValidator.confirmSwap(address(ozWallet), _signTwoSlots(A_ECC_PK, A_SWAP_PQ_PK, confirmDigestA));

        // Verify Wallet A advanced epoch=1, ownerNonce=1, emergencyNonce=2, while Wallets B & C remain at 0/0/0!
        assertEq(sharedValidator.getPolicy(address(ozWallet)).policyEpoch, 1);
        assertEq(sharedValidator.getPolicy(address(ozWallet)).ownerNonce, 1);
        assertEq(sharedValidator.getPolicy(address(ozWallet)).emergencyNonce, 2);
        assertEq(sharedValidator.getPolicy(address(mockWallet)).policyEpoch, 0);
        assertEq(sharedValidator.getPolicy(address(mockWallet)).ownerNonce, 0);
        assertEq(sharedValidator.getPolicy(address(mockWallet)).emergencyNonce, 0);
        assertEq(sharedValidator.getPolicy(address(plainOzWallet)).policyEpoch, 0);
        assertEq(sharedValidator.getPolicy(address(plainOzWallet)).ownerNonce, 0);
        assertEq(sharedValidator.getPolicy(address(plainOzWallet)).emergencyNonce, 0);
        assertEq(
            uint8(sharedValidator.getSlot(address(mockWallet), 1).config.family),
            uint8(IHybridAgileValidator.AlgoFamily.LATTICE_MLDSA)
        );

        // All three wallets execute UserOps independently after Wallet A's swap.
        _handleSingleOp(_buildSignedUserOp(address(ozWallet), _ozNonce(0), 888, A_ECC_PK, A_SWAP_PQ_PK));
        assertEq(mockTarget.value(), 888);
        assertEq(mockTarget.lastCaller(), address(ozWallet));

        _handleSingleOp(_buildSignedUserOp(address(mockWallet), 1, 999, B_ECC_PK, B_PQ_PK));
        assertEq(mockTarget.value(), 999);
        assertEq(mockTarget.lastCaller(), address(mockWallet));

        _handleSingleOp(_buildSignedUserOp(address(plainOzWallet), _ozNonce(1), 1000, C_ECC_PK, C_PQ_PK));
        assertEq(mockTarget.value(), 1000);
        assertEq(mockTarget.lastCaller(), address(plainOzWallet));

        // 3. Reverse isolation: retiring ECC on Wallet B does NOT retire ECC on Wallet A or Wallet C!
        IHybridAgileValidator.SlotConfig memory retireSlotB = IHybridAgileValidator.SlotConfig({
            signer: _erc7913Signer(vm.addr(B_SWAP_PQ_PK), bytes12("walletB-slh1")),
            frameVerifier: address(0),
            frameKey: bytes32(0),
            family: IHybridAgileValidator.AlgoFamily.HASH_SLHDSA
        });
        bytes32 propRetireB = sharedValidator.controlDigest(
            address(mockWallet),
            IHybridAgileValidator.AuthKind.ALL_ORIGINAL,
            sharedValidator.actionHashProposeSwap(0, retireSlotB, IHybridAgileValidator.AuthKind.ALL_ORIGINAL)
        );
        sharedValidator.proposeSwap(
            address(mockWallet),
            0,
            retireSlotB,
            IHybridAgileValidator.AuthKind.ALL_ORIGINAL,
            _signTwoSlots(B_ECC_PK, B_PQ_PK, propRetireB)
        );
        skip(48 hours);
        sharedValidator.executeSwap(address(mockWallet));

        assertTrue(sharedValidator.getPolicy(address(mockWallet)).classicalRetired);
        assertFalse(sharedValidator.getPolicy(address(ozWallet)).classicalRetired);
        assertFalse(sharedValidator.getPolicy(address(plainOzWallet)).classicalRetired);
    }

    function test_uninstallOnOneWallet_doesNotAffectOtherWallet() public {
        // Uninstall sharedValidator from Wallet B (MockERC7579Wallet).
        vm.prank(address(mockWallet));
        mockWallet.uninstallModule(MODULE_TYPE_VALIDATOR, address(sharedValidator), "");

        assertFalse(sharedValidator.isInitialized(address(mockWallet)));
        assertEq(sharedValidator.getPolicy(address(mockWallet)).policyEpoch, 1);

        // Wallet A (ReferenceFrameAccount) and Wallet C (PlainOZAccountERC7579) remain fully operational!
        assertTrue(sharedValidator.isInitialized(address(ozWallet)));
        assertEq(sharedValidator.getPolicy(address(ozWallet)).installCount, 2);
        assertEq(sharedValidator.getPolicy(address(ozWallet)).policyEpoch, 0);
        assertTrue(sharedValidator.isInitialized(address(plainOzWallet)));
        assertEq(sharedValidator.getPolicy(address(plainOzWallet)).installCount, 1);
        assertEq(sharedValidator.getPolicy(address(plainOzWallet)).policyEpoch, 0);

        _handleSingleOp(_buildSignedUserOp(address(ozWallet), _ozNonce(0), 404, A_ECC_PK, A_PQ_PK));
        assertEq(mockTarget.value(), 404);
        assertEq(mockTarget.lastCaller(), address(ozWallet));

        _handleSingleOp(_buildSignedUserOp(address(plainOzWallet), _ozNonce(0), 405, C_ECC_PK, C_PQ_PK));
        assertEq(mockTarget.value(), 405);
        assertEq(mockTarget.lastCaller(), address(plainOzWallet));
    }
}
