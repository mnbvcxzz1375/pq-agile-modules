// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Test} from "forge-std/Test.sol";
import {
    MODULE_TYPE_VALIDATOR,
    MODULE_TYPE_EXECUTOR,
    MODULE_TYPE_FALLBACK,
    MODULE_TYPE_HOOK
} from "@openzeppelin/contracts/interfaces/draft-IERC7579.sol";
import {PackedUserOperation} from "@openzeppelin/contracts/interfaces/IERC4337.sol";
import {IERC1271} from "@openzeppelin/contracts/interfaces/IERC1271.sol";
import {ERC4337Utils} from "@openzeppelin/contracts/account/utils/ERC4337Utils.sol";
import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import {MessageHashUtils} from "@openzeppelin/contracts/utils/cryptography/MessageHashUtils.sol";

import {IHybridAgileValidator} from "../../src/interfaces/IHybridAgileValidator.sol";
import {HybridPolicyLib} from "../../src/modules/HybridPolicyLib.sol";
import {HybridAgileValidator} from "../../src/modules/HybridAgileValidator.sol";
import {FrameConstants} from "../../src/frame/FrameConstants.sol";
import {MockFrameEnv} from "../mocks/MockFrameEnv.sol";
import {MockERC7913Verifier} from "../mocks/MockERC7913Verifier.sol";

/// @dev Test-only subclass exposing internal ERC-7201 storage mutators to verify S1 (`FROZEN`/`UNCONFIRMED`)
///      and Review Focus #3 tombstone persistence (`classicalRetired`, `controlNonce`) independently of Task 6.
contract HybridAgileValidatorHarness is HybridAgileValidator {
    constructor(address frameEnv_) HybridAgileValidator(frameEnv_) {}

    function setSlotStatusForTest(address account, uint8 index, SlotStatus status) external {
        _getStorage().accounts[account].slots[index].status = status;
    }

    function setTombstonesForTest(address account, bool classicalRetired, uint64 ownerNonce, uint64 emergencyNonce)
        external
    {
        AccountState storage acct = _getStorage().accounts[account];
        acct.classicalRetired = classicalRetired;
        acct.ownerNonce = ownerNonce;
        acct.emergencyNonce = emergencyNonce;
    }
}

/// @dev ERC-1271 smart-contract signer used to test 20-byte contract signer handling (S9/S10).
contract MockERC1271Signer {
    error Mock1271Reverted();

    address public immutable OWNER;
    bool public shouldRevert;
    bool public trySstore;
    uint256 public sstoreProbe;

    constructor(address owner_) {
        OWNER = owner_;
    }

    function setShouldRevert(bool value) external {
        shouldRevert = value;
    }

    function setTrySstore(bool value) external {
        trySstore = value;
    }

    function isValidSignature(bytes32 hash, bytes calldata signature) external returns (bytes4) {
        if (shouldRevert) revert Mock1271Reverted();
        if (trySstore) ++sstoreProbe;
        (address recovered, ECDSA.RecoverError err,) = ECDSA.tryRecover(hash, signature);
        if (err == ECDSA.RecoverError.NoError && recovered == OWNER) {
            return IERC1271.isValidSignature.selector;
        }
        return bytes4(0xffffffff);
    }
}

/// @dev Malicious ERC-7913 verifier returning arbitrary raw bytes (empty, 4B, 31B, or dirty trailing bits).
contract MockMalformedReturnVerifier {
    bytes public payload;

    function setPayload(bytes calldata data) external {
        payload = data;
    }

    fallback() external {
        bytes memory p = payload;
        assembly ("memory-safe") {
            return(add(p, 32), mload(p))
        }
    }
}

contract HybridAgileValidator4337Test is Test {
    bytes4 internal constant ERC1271_MAGIC = IERC1271.isValidSignature.selector; // 0x1626ba7e
    bytes4 internal constant ERC1271_INVALID = 0xffffffff;

    MockFrameEnv internal frameEnv;
    MockERC7913Verifier internal mockVerifier;
    HybridAgileValidatorHarness internal validator;

    address internal accountA = makeAddr("accountA");
    address internal accountB = makeAddr("accountB");
    address internal dappSender = makeAddr("dappSender");
    address internal otherSender = makeAddr("otherSender");

    uint256 internal eccPk = 0xA11CE;
    address internal eccSigner;

    uint256 internal pqPk = 0xB0B;
    address internal pqSigner;

    uint256 internal hashPk = 0xC0C;
    address internal hashSigner;

    uint256 internal falconPk = 0xD0D;
    address internal falconSigner;

    uint256 internal emergencyPk = 0xE0E;
    address internal emergencySignerAddr;

    function setUp() public {
        frameEnv = new MockFrameEnv();
        mockVerifier = new MockERC7913Verifier();
        validator = new HybridAgileValidatorHarness(address(frameEnv));

        eccSigner = vm.addr(eccPk);
        pqSigner = vm.addr(pqPk);
        hashSigner = vm.addr(hashPk);
        falconSigner = vm.addr(falconPk);
        emergencySignerAddr = vm.addr(emergencyPk);
    }

    // -------------------------------------------------------------------------
    // Helpers
    // -------------------------------------------------------------------------

    function _erc7913Signer(address verifier, address keySigner, bytes12 tag) internal pure returns (bytes memory) {
        return abi.encodePacked(verifier, keySigner, tag);
    }

    function _defaultInitConfig(uint64 timelockDelay) internal view returns (IHybridAgileValidator.InitConfig memory) {
        IHybridAgileValidator.SlotConfig[] memory slots = new IHybridAgileValidator.SlotConfig[](2);
        slots[0] = IHybridAgileValidator.SlotConfig({
            signer: abi.encodePacked(eccSigner),
            frameVerifier: address(0),
            frameKey: bytes32(0),
            family: IHybridAgileValidator.AlgoFamily.CLASSICAL_ECC
        });
        slots[1] = IHybridAgileValidator.SlotConfig({
            signer: _erc7913Signer(address(mockVerifier), pqSigner, bytes12("mldsa-slot-1")),
            frameVerifier: address(0),
            frameKey: bytes32(0),
            family: IHybridAgileValidator.AlgoFamily.LATTICE_MLDSA
        });

        return IHybridAgileValidator.InitConfig({
            slots: slots,
            emergencySigner: _erc7913Signer(address(mockVerifier), emergencySignerAddr, bytes12("slh-emerg-01")),
            emergencyFamily: IHybridAgileValidator.AlgoFamily.HASH_SLHDSA,
            timelockDelay: timelockDelay
        });
    }

    function _pqOnlyInitConfig(uint64 timelockDelay) internal view returns (IHybridAgileValidator.InitConfig memory) {
        IHybridAgileValidator.SlotConfig[] memory slots = new IHybridAgileValidator.SlotConfig[](2);
        slots[0] = IHybridAgileValidator.SlotConfig({
            signer: _erc7913Signer(address(mockVerifier), pqSigner, bytes12("mldsa-slot-1")),
            frameVerifier: address(0),
            frameKey: bytes32(0),
            family: IHybridAgileValidator.AlgoFamily.LATTICE_MLDSA
        });
        slots[1] = IHybridAgileValidator.SlotConfig({
            signer: _erc7913Signer(address(mockVerifier), hashSigner, bytes12("slh-slot-001")),
            frameVerifier: address(0),
            frameKey: bytes32(0),
            family: IHybridAgileValidator.AlgoFamily.HASH_SLHDSA
        });

        return IHybridAgileValidator.InitConfig({
            slots: slots,
            emergencySigner: _erc7913Signer(address(mockVerifier), emergencySignerAddr, bytes12("slh-emerg-01")),
            emergencyFamily: IHybridAgileValidator.AlgoFamily.HASH_SLHDSA,
            timelockDelay: timelockDelay
        });
    }

    function _installDefault(address account) internal {
        vm.prank(account);
        validator.onInstall(abi.encode(_defaultInitConfig(0)));
    }

    function _signRaw(uint256 privateKey, bytes32 digest) internal pure returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(privateKey, digest);
        return abi.encodePacked(r, s, v);
    }

    function _signPair(bytes32 digest, uint256 pk0, uint256 pk1) internal pure returns (bytes memory) {
        bytes[] memory sigs = new bytes[](2);
        sigs[0] = _signRaw(pk0, digest);
        sigs[1] = _signRaw(pk1, digest);
        return abi.encode(sigs);
    }

    function _makeUserOp(address sender, bytes memory signature) internal pure returns (PackedUserOperation memory) {
        return PackedUserOperation({
            sender: sender,
            nonce: 0,
            initCode: "",
            callData: "",
            accountGasLimits: bytes32(0),
            preVerificationGas: 0,
            gasFees: bytes32(0),
            paymasterAndData: "",
            signature: signature
        });
    }

    // -------------------------------------------------------------------------
    // Constructor & ERC-7201 Storage Location
    // -------------------------------------------------------------------------

    function test_constructor_revertsOnZeroOrCodelessFrameEnv() public {
        vm.expectRevert(abi.encodeWithSelector(IHybridAgileValidator.InvalidFrameEnv.selector, address(0)));
        new HybridAgileValidator(address(0));

        address codeless = makeAddr("codelessFrameEnv");
        vm.expectRevert(abi.encodeWithSelector(IHybridAgileValidator.InvalidFrameEnv.selector, codeless));
        new HybridAgileValidator(codeless);

        assertEq(validator.FRAME_ENV(), address(frameEnv));
    }

    function test_erc7201StorageLocation_matchesFormulaAndStoresAccountState() public {
        bytes32 expectedSlot = keccak256(abi.encode(uint256(keccak256("pq.agile.storage.HybridAgileValidator")) - 1))
            & ~bytes32(uint256(0xff));
        assertEq(expectedSlot, 0xe369cb1ded1a3dcfe21f93dd80faba98cb8e6a19fa5e6431f0e095560af7c500);

        _installDefault(accountA);

        // `accounts` mapping sits at `expectedSlot`; `accounts[accountA].slots` length is the first word of AccountState.
        bytes32 accountSlotsLengthSlot = keccak256(abi.encode(accountA, expectedSlot));
        uint256 storedSlotCount = uint256(vm.load(address(validator), accountSlotsLengthSlot));
        assertEq(storedSlotCount, 2);
    }

    // -------------------------------------------------------------------------
    // Module Type Support
    // -------------------------------------------------------------------------

    function test_isModuleType_supportsType1AndType11Only() public view {
        assertTrue(validator.isModuleType(MODULE_TYPE_VALIDATOR));
        assertTrue(validator.isModuleType(1));
        assertTrue(validator.isModuleType(FrameConstants.MODULE_TYPE_FRAME_VALIDATOR));
        assertTrue(validator.isModuleType(11));

        assertFalse(validator.isModuleType(0));
        assertFalse(validator.isModuleType(MODULE_TYPE_EXECUTOR));
        assertFalse(validator.isModuleType(MODULE_TYPE_FALLBACK));
        assertFalse(validator.isModuleType(MODULE_TYPE_HOOK));
        assertFalse(validator.isModuleType(10));
        assertFalse(validator.isModuleType(12));
        assertFalse(validator.isModuleType(type(uint256).max));
    }

    // -------------------------------------------------------------------------
    // Review Focus #3: Dual-Type Install/Uninstall Ref-Counting & Tombstones
    // -------------------------------------------------------------------------

    function test_installAndDualTypeRefCountLifecycle() public {
        assertFalse(validator.isInitialized(accountA));

        IHybridAgileValidator.InitConfig memory cfg = _defaultInitConfig(0);
        bytes memory initData = abi.encode(cfg);

        // 1. First install (e.g., ERC-7579 Type 1): installCount -> 1, default timelock 48h
        vm.expectEmit(true, false, false, true, address(validator));
        emit IHybridAgileValidator.ValidatorInstalled(accountA, 0, 2, HybridPolicyLib.DEFAULT_TIMELOCK_DELAY);
        vm.prank(accountA);
        validator.onInstall(initData);

        assertTrue(validator.isInitialized(accountA));
        IHybridAgileValidator.PolicyView memory policy = validator.getPolicy(accountA);
        assertEq(policy.installCount, 1);
        assertEq(policy.slotCount, 2);
        assertEq(policy.policyEpoch, 0);
        assertEq(policy.ownerNonce, 0);
        assertEq(policy.emergencyNonce, 0);
        assertEq(policy.timelockDelay, 48 hours);
        assertFalse(policy.classicalRetired);
        assertEq(policy.emergencySigner, cfg.emergencySigner);
        assertEq(uint256(policy.emergencyFamily), uint256(IHybridAgileValidator.AlgoFamily.HASH_SLHDSA));

        IHybridAgileValidator.SlotState memory s0 = validator.getSlot(accountA, 0);
        IHybridAgileValidator.SlotState memory s1 = validator.getSlot(accountA, 1);
        assertEq(s0.config.signer, cfg.slots[0].signer);
        assertEq(uint256(s0.status), uint256(IHybridAgileValidator.SlotStatus.ACTIVE));
        assertEq(s1.config.signer, cfg.slots[1].signer);
        assertEq(uint256(s1.status), uint256(IHybridAgileValidator.SlotStatus.ACTIVE));

        // 2. Second install (e.g., ERC-8286 Type 11) with empty data: installCount -> 2
        vm.expectEmit(true, false, false, true, address(validator));
        emit IHybridAgileValidator.ValidatorInstallRefAdded(accountA, 2);
        vm.prank(accountA);
        validator.onInstall("");

        assertEq(validator.getPolicy(accountA).installCount, 2);

        // 2b. Third install with empty data reverts (ref-count capped at the 2 supported module types)
        vm.expectRevert(abi.encodeWithSelector(IHybridAgileValidator.AlreadyInitialized.selector, accountA));
        vm.prank(accountA);
        validator.onInstall("");
        assertEq(validator.getPolicy(accountA).installCount, 2);

        // 3. First uninstall (e.g., Type 11 removed): installCount -> 1, slots intact & validateUserOp still passes
        vm.expectEmit(true, false, false, true, address(validator));
        emit IHybridAgileValidator.ValidatorInstallRefRemoved(accountA, 1);
        vm.prank(accountA);
        validator.onUninstall("");

        assertTrue(validator.isInitialized(accountA));
        policy = validator.getPolicy(accountA);
        assertEq(policy.installCount, 1);
        assertEq(policy.slotCount, 2);
        assertEq(policy.policyEpoch, 0);

        bytes32 userOpHash = keccak256("user-op-still-valid-after-partial-uninstall");
        bytes32 digest = validator.userOpDigest(accountA, userOpHash);
        PackedUserOperation memory op = _makeUserOp(accountA, _signPair(digest, eccPk, pqPk));

        vm.prank(accountA);
        assertEq(validator.validateUserOp(op, userOpHash), ERC4337Utils.SIG_VALIDATION_SUCCESS);

        // 4. Final uninstall (Type 1 removed): installCount -> 0, slots cleared, policyEpoch incremented to 1
        vm.expectEmit(true, false, false, true, address(validator));
        emit IHybridAgileValidator.ValidatorUninstalled(accountA, 1);
        vm.prank(accountA);
        validator.onUninstall("");

        assertFalse(validator.isInitialized(accountA));
        policy = validator.getPolicy(accountA);
        assertEq(policy.installCount, 0);
        assertEq(policy.slotCount, 0);
        assertEq(policy.policyEpoch, 1);
        assertEq(policy.timelockDelay, 0);
        assertEq(policy.emergencySigner.length, 0);
        assertEq(uint256(policy.emergencyFamily), uint256(IHybridAgileValidator.AlgoFamily.NONE));

        vm.expectRevert(abi.encodeWithSelector(IHybridAgileValidator.InvalidSlotIndex.selector, uint8(0), uint8(0)));
        validator.getSlot(accountA, 0);

        // Old UserOp and ERC-1271 validations fail while uninstalled
        vm.prank(accountA);
        assertEq(validator.validateUserOp(op, userOpHash), ERC4337Utils.SIG_VALIDATION_FAILED);

        bytes32 msgHash = keccak256("erc1271-while-uninstalled");
        bytes32 erc1271Dig = validator.erc1271Digest(accountA, dappSender, msgHash);
        vm.prank(accountA);
        assertEq(
            validator.isValidSignatureWithSender(dappSender, msgHash, _signPair(erc1271Dig, eccPk, pqPk)),
            ERC1271_INVALID
        );
    }

    function test_onInstall_revertsOnDoubleInitWithDataOrEmptyFirstInit() public {
        // Empty initData on first install reverts
        vm.expectRevert(IHybridAgileValidator.EmptyInstallData.selector);
        vm.prank(accountA);
        validator.onInstall("");

        // Uninstall before install reverts
        vm.expectRevert(abi.encodeWithSelector(IHybridAgileValidator.NotInitialized.selector, accountA));
        vm.prank(accountA);
        validator.onUninstall("");

        // Timelock delay between 1 and 1 hour - 1 reverts via HybridPolicyLib
        vm.expectRevert(
            abi.encodeWithSelector(
                IHybridAgileValidator.TimelockDelayTooShort.selector, uint64(30 minutes), uint64(1 hours)
            )
        );
        vm.prank(accountA);
        validator.onInstall(abi.encode(_defaultInitConfig(30 minutes)));

        // Timelock delay above MAX_TIMELOCK_DELAY (30 days) reverts
        vm.expectRevert(
            abi.encodeWithSelector(
                IHybridAgileValidator.TimelockDelayTooLong.selector, uint64(30 days + 1), uint64(30 days)
            )
        );
        vm.prank(accountA);
        validator.onInstall(abi.encode(_defaultInitConfig(30 days + 1)));

        // Non-zero valid timelock delay succeeds
        bytes memory initData = abi.encode(_defaultInitConfig(2 hours));
        vm.prank(accountA);
        validator.onInstall(initData);
        assertEq(validator.getPolicy(accountA).timelockDelay, 2 hours);

        // Subsequent install with non-empty data reverts with AlreadyInitialized
        vm.expectRevert(abi.encodeWithSelector(IHybridAgileValidator.AlreadyInitialized.selector, accountA));
        vm.prank(accountA);
        validator.onInstall(initData);

        // Even 1 byte of non-empty data on subsequent install reverts
        vm.expectRevert(abi.encodeWithSelector(IHybridAgileValidator.AlreadyInitialized.selector, accountA));
        vm.prank(accountA);
        validator.onInstall(hex"01");
    }

    function test_onInstall_enforcesPolicyValidation() public {
        // 1. Same assumption class (2x ECC) reverts with InsufficientClassDiversity (S2)
        IHybridAgileValidator.InitConfig memory twoEcc = _defaultInitConfig(0);
        twoEcc.slots[1] = IHybridAgileValidator.SlotConfig({
            signer: abi.encodePacked(pqSigner),
            frameVerifier: address(0),
            frameKey: bytes32(0),
            family: IHybridAgileValidator.AlgoFamily.CLASSICAL_ECC
        });
        vm.expectRevert(abi.encodeWithSelector(IHybridAgileValidator.InsufficientClassDiversity.selector, uint8(0x01)));
        vm.prank(accountA);
        validator.onInstall(abi.encode(twoEcc));

        // 2. Duplicate signer across slots reverts with DuplicateSigner (Review Focus #1)
        IHybridAgileValidator.InitConfig memory dupSigner = _defaultInitConfig(0);
        dupSigner.slots[1].signer = dupSigner.slots[0].signer;
        vm.expectRevert(abi.encodeWithSelector(IHybridAgileValidator.DuplicateSigner.selector, uint8(0), uint8(1)));
        vm.prank(accountA);
        validator.onInstall(abi.encode(dupSigner));

        // 3. Invalid emergency family reverts with InvalidEmergencyFamily
        IHybridAgileValidator.InitConfig memory badEmergency = _defaultInitConfig(0);
        badEmergency.emergencyFamily = IHybridAgileValidator.AlgoFamily.CLASSICAL_ECC;
        vm.expectRevert(
            abi.encodeWithSelector(
                IHybridAgileValidator.InvalidEmergencyFamily.selector, IHybridAgileValidator.AlgoFamily.CLASSICAL_ECC
            )
        );
        vm.prank(accountA);
        validator.onInstall(abi.encode(badEmergency));

        // 4. Emergency signer matching any slot signer reverts with EmergencySignerMatchesSlot
        IHybridAgileValidator.InitConfig memory emergMatchesSlot = _defaultInitConfig(0);
        emergMatchesSlot.emergencySigner = emergMatchesSlot.slots[1].signer;
        vm.expectRevert(abi.encodeWithSelector(IHybridAgileValidator.EmergencySignerMatchesSlot.selector, uint8(1)));
        vm.prank(accountA);
        validator.onInstall(abi.encode(emergMatchesSlot));

        // 5. Bare 20-byte EOA signer for a PQ slot or emergencySigner reverts PostQuantumEOASignerNotAllowed
        IHybridAgileValidator.InitConfig memory pqEoaSlot = _defaultInitConfig(0);
        pqEoaSlot.slots[1].signer = abi.encodePacked(pqSigner);
        vm.expectRevert(IHybridAgileValidator.PostQuantumEOASignerNotAllowed.selector);
        vm.prank(accountA);
        validator.onInstall(abi.encode(pqEoaSlot));

        IHybridAgileValidator.InitConfig memory pqEoaEmerg = _defaultInitConfig(0);
        pqEoaEmerg.emergencySigner = abi.encodePacked(emergencySignerAddr);
        vm.expectRevert(IHybridAgileValidator.PostQuantumEOASignerNotAllowed.selector);
        vm.prank(accountA);
        validator.onInstall(abi.encode(pqEoaEmerg));

        // 5b. 20-byte deployed ERC-1271 contract signer IS allowed for a PQ slot
        MockERC1271Signer pqSmartContract = new MockERC1271Signer(pqSigner);
        IHybridAgileValidator.InitConfig memory pqContractCfg = _defaultInitConfig(0);
        pqContractCfg.slots[1].signer = abi.encodePacked(address(pqSmartContract));
        vm.prank(accountB);
        validator.onInstall(abi.encode(pqContractCfg));
        assertTrue(validator.isInitialized(accountB));

        // 6. Pure-PQ initial install immediately latches classicalRetired = true (S6)
        vm.expectEmit(true, false, false, true, address(validator));
        emit IHybridAgileValidator.ValidatorInstalled(accountA, 0, 2, 48 hours);
        vm.expectEmit(true, false, false, true, address(validator));
        emit IHybridAgileValidator.ClassicalPermanentlyRetired(accountA, 0);
        vm.prank(accountA);
        validator.onInstall(abi.encode(_pqOnlyInitConfig(0)));
        assertTrue(validator.getPolicy(accountA).classicalRetired);
    }

    function test_tombstones_persistClassicalRetiredEpochAndControlNonceAcrossUninstall() public {
        _installDefault(accountA);
        validator.setTombstonesForTest(accountA, true, 9, 4);

        vm.prank(accountA);
        validator.onUninstall("");

        // Tombstones survive uninstall
        IHybridAgileValidator.PolicyView memory afterUninstall = validator.getPolicy(accountA);
        assertEq(afterUninstall.installCount, 0);
        assertEq(afterUninstall.policyEpoch, 1);
        assertEq(afterUninstall.ownerNonce, 9);
        assertEq(afterUninstall.emergencyNonce, 4);
        assertTrue(afterUninstall.classicalRetired);

        // Reinstall with CLASSICAL_ECC reverts with ClassicalRetired (S6)
        vm.expectRevert(IHybridAgileValidator.ClassicalRetired.selector);
        vm.prank(accountA);
        validator.onInstall(abi.encode(_defaultInitConfig(0)));

        // Reinstall with PQ-only slots succeeds while keeping tombstones intact
        vm.expectEmit(true, false, false, true, address(validator));
        emit IHybridAgileValidator.ValidatorInstalled(accountA, 1, 2, 1 hours);
        vm.prank(accountA);
        validator.onInstall(abi.encode(_pqOnlyInitConfig(1 hours)));

        IHybridAgileValidator.PolicyView memory afterReinstall = validator.getPolicy(accountA);
        assertEq(afterReinstall.installCount, 1);
        assertEq(afterReinstall.policyEpoch, 1);
        assertEq(afterReinstall.ownerNonce, 9);
        assertEq(afterReinstall.emergencyNonce, 4);
        assertTrue(afterReinstall.classicalRetired);
        assertEq(afterReinstall.timelockDelay, 1 hours);
    }

    // -------------------------------------------------------------------------
    // S1: ERC-4337 validateUserOp — All Required Slots Active & Valid
    // -------------------------------------------------------------------------

    function test_validateUserOp_requiresAllSlotsActiveAndValid() public {
        _installDefault(accountA);

        bytes32 userOpHash = keccak256("user-op-1");
        bytes32 digest = validator.userOpDigest(accountA, userOpHash);

        // 1. Both slots valid -> SIG_VALIDATION_SUCCESS (0)
        PackedUserOperation memory validOp = _makeUserOp(accountA, _signPair(digest, eccPk, pqPk));
        vm.prank(accountA);
        assertEq(validator.validateUserOp(validOp, userOpHash), ERC4337Utils.SIG_VALIDATION_SUCCESS);

        // 2. Wrong classical sig + valid PQ sig -> 1 (S1)
        PackedUserOperation memory wrongEccOp = _makeUserOp(accountA, _signPair(digest, 0xDEAD, pqPk));
        vm.prank(accountA);
        assertEq(validator.validateUserOp(wrongEccOp, userOpHash), ERC4337Utils.SIG_VALIDATION_FAILED);

        // 3. Valid classical sig + wrong PQ sig -> 1 (S1)
        PackedUserOperation memory wrongPqOp = _makeUserOp(accountA, _signPair(digest, eccPk, 0xBEEF));
        vm.prank(accountA);
        assertEq(validator.validateUserOp(wrongPqOp, userOpHash), ERC4337Utils.SIG_VALIDATION_FAILED);

        // 4. Swapped signature order [pqSig, eccSig] -> 1
        PackedUserOperation memory swappedOp = _makeUserOp(accountA, _signPair(digest, pqPk, eccPk));
        vm.prank(accountA);
        assertEq(validator.validateUserOp(swappedOp, userOpHash), ERC4337Utils.SIG_VALIDATION_FAILED);

        // 5. Missing second signature (length 1 instead of 2) -> 1
        bytes[] memory oneSig = new bytes[](1);
        oneSig[0] = _signRaw(eccPk, digest);
        PackedUserOperation memory shortArrayOp = _makeUserOp(accountA, abi.encode(oneSig));
        vm.prank(accountA);
        assertEq(validator.validateUserOp(shortArrayOp, userOpHash), ERC4337Utils.SIG_VALIDATION_FAILED);

        // 6. Extra third signature (length 3 instead of 2) -> 1
        bytes[] memory threeSigs = new bytes[](3);
        threeSigs[0] = _signRaw(eccPk, digest);
        threeSigs[1] = _signRaw(pqPk, digest);
        threeSigs[2] = _signRaw(hashPk, digest);
        PackedUserOperation memory longArrayOp = _makeUserOp(accountA, abi.encode(threeSigs));
        vm.prank(accountA);
        assertEq(validator.validateUserOp(longArrayOp, userOpHash), ERC4337Utils.SIG_VALIDATION_FAILED);

        // 7. userOp.sender != msg.sender -> 1
        PackedUserOperation memory mismatchedSenderOp = _makeUserOp(accountB, _signPair(digest, eccPk, pqPk));
        vm.prank(accountA);
        assertEq(validator.validateUserOp(mismatchedSenderOp, userOpHash), ERC4337Utils.SIG_VALIDATION_FAILED);

        // 8. Slot FROZEN -> returns 1 even with valid signatures (S1)
        validator.setSlotStatusForTest(accountA, 1, IHybridAgileValidator.SlotStatus.FROZEN);
        vm.prank(accountA);
        assertEq(validator.validateUserOp(validOp, userOpHash), ERC4337Utils.SIG_VALIDATION_FAILED);

        // 9. Slot UNCONFIRMED -> returns 1 even with valid signatures (S1)
        validator.setSlotStatusForTest(accountA, 1, IHybridAgileValidator.SlotStatus.UNCONFIRMED);
        vm.prank(accountA);
        assertEq(validator.validateUserOp(validOp, userOpHash), ERC4337Utils.SIG_VALIDATION_FAILED);

        // Restoring ACTIVE re-enables validation
        validator.setSlotStatusForTest(accountA, 1, IHybridAgileValidator.SlotStatus.ACTIVE);
        vm.prank(accountA);
        assertEq(validator.validateUserOp(validOp, userOpHash), ERC4337Utils.SIG_VALIDATION_SUCCESS);
    }

    // -------------------------------------------------------------------------
    // S8: Domain Binding — chainId, verifyingContract, account, policyEpoch
    // -------------------------------------------------------------------------

    function test_validateUserOp_bindsChainIdAccountAndPolicyEpoch() public {
        _installDefault(accountA);
        _installDefault(accountB);

        bytes32 userOpHash = keccak256("user-op-domain-bound");
        bytes32 digestAEpoch0 = validator.userOpDigest(accountA, userOpHash);
        bytes memory sigAEpoch0 = _signPair(digestAEpoch0, eccPk, pqPk);

        // Baseline valid on accountA at chainId = block.chainid, epoch = 0
        vm.prank(accountA);
        assertEq(
            validator.validateUserOp(_makeUserOp(accountA, sigAEpoch0), userOpHash), ERC4337Utils.SIG_VALIDATION_SUCCESS
        );

        // 1. Different account with IDENTICAL slot signers rejects accountA's signature (S8)
        vm.prank(accountB);
        assertEq(
            validator.validateUserOp(_makeUserOp(accountB, sigAEpoch0), userOpHash), ERC4337Utils.SIG_VALIDATION_FAILED
        );

        // 2. Different chainId rejects signature and changes domainSeparator (S8)
        uint256 originalChainId = vm.getChainId();
        bytes32 originalDomain = validator.domainSeparator();
        vm.chainId(originalChainId + 1);
        assertTrue(validator.domainSeparator() != originalDomain);

        vm.prank(accountA);
        assertEq(
            validator.validateUserOp(_makeUserOp(accountA, sigAEpoch0), userOpHash), ERC4337Utils.SIG_VALIDATION_FAILED
        );

        // Signing for the new chainId passes
        bytes32 digestNewChain = validator.userOpDigest(accountA, userOpHash);
        vm.prank(accountA);
        assertEq(
            validator.validateUserOp(_makeUserOp(accountA, _signPair(digestNewChain, eccPk, pqPk)), userOpHash),
            ERC4337Utils.SIG_VALIDATION_SUCCESS
        );
        vm.chainId(originalChainId);
        assertEq(validator.domainSeparator(), originalDomain);
        vm.prank(accountA);
        assertEq(
            validator.validateUserOp(_makeUserOp(accountA, sigAEpoch0), userOpHash), ERC4337Utils.SIG_VALIDATION_SUCCESS
        );

        // 3. Different validator deployment (verifyingContract) rejects signature (S8)
        HybridAgileValidator otherValidator = new HybridAgileValidator(address(frameEnv));
        vm.prank(accountA);
        otherValidator.onInstall(abi.encode(_defaultInitConfig(0)));
        vm.prank(accountA);
        assertEq(
            otherValidator.validateUserOp(_makeUserOp(accountA, sigAEpoch0), userOpHash),
            ERC4337Utils.SIG_VALIDATION_FAILED
        );

        // 4. Stale policyEpoch after uninstall + reinstall rejects old signature (S8)
        vm.startPrank(accountA);
        validator.onUninstall("");
        validator.onInstall(abi.encode(_defaultInitConfig(0)));
        assertEq(validator.getPolicy(accountA).policyEpoch, 1);

        assertEq(
            validator.validateUserOp(_makeUserOp(accountA, sigAEpoch0), userOpHash), ERC4337Utils.SIG_VALIDATION_FAILED
        );

        // Re-signing with epoch 1 digest succeeds
        bytes32 digestAEpoch1 = validator.userOpDigest(accountA, userOpHash);
        assertTrue(digestAEpoch1 != digestAEpoch0);
        assertEq(
            validator.validateUserOp(_makeUserOp(accountA, _signPair(digestAEpoch1, eccPk, pqPk)), userOpHash),
            ERC4337Utils.SIG_VALIDATION_SUCCESS
        );
        vm.stopPrank();
    }

    // -------------------------------------------------------------------------
    // S9 & S10 (Review Focus #5): Malformed Signatures, Reverting & Stateful Verifiers
    // -------------------------------------------------------------------------

    function test_validateUserOp_neverRevertsOnMalformedSignatureOrRevertingVerifier(bytes calldata garbage) public {
        _installDefault(accountA);

        bytes32 userOpHash = keccak256("user-op-fuzz-s9");
        bytes32 digest = validator.userOpDigest(accountA, userOpHash);

        // 1. Arbitrary fuzzed bytes as userOp.signature must never revert and must return 1
        vm.prank(accountA);
        uint256 result = validator.validateUserOp(_makeUserOp(accountA, garbage), userOpHash);
        assertEq(result, ERC4337Utils.SIG_VALIDATION_FAILED);

        // 2. Reverting ERC-7913 verifier must return 1 without reverting (S9)
        PackedUserOperation memory validOp = _makeUserOp(accountA, _signPair(digest, eccPk, pqPk));
        mockVerifier.setShouldRevert(true);
        vm.prank(accountA);
        assertEq(validator.validateUserOp(validOp, userOpHash), ERC4337Utils.SIG_VALIDATION_FAILED);
        mockVerifier.setShouldRevert(false);
        vm.prank(accountA);
        assertEq(validator.validateUserOp(validOp, userOpHash), ERC4337Utils.SIG_VALIDATION_SUCCESS);

        // 3. SSTORE-attempting verifier: direct CALL succeeds and mutates storage, while validateUserOp uses STATICCALL (S10)
        mockVerifier.setTrySstore(true);
        bytes memory key = abi.encodePacked(pqSigner, bytes12("mldsa-slot-1"));
        bytes memory pqSig = _signRaw(pqPk, digest);
        assertEq(mockVerifier.verify(key, digest, pqSig), hex"024ad318");
        assertEq(mockVerifier.sstoreProbe(), 1);

        vm.prank(accountA);
        assertEq(validator.validateUserOp(validOp, userOpHash), ERC4337Utils.SIG_VALIDATION_FAILED);
        assertEq(mockVerifier.sstoreProbe(), 1);
        mockVerifier.setTrySstore(false);
    }

    function test_validateUserOp_adversarialAbiPayloadsNeverRevert() public {
        _installDefault(accountA);
        bytes32 userOpHash = keccak256("adversarial-abi");

        // Empty bytes, 63-byte truncated payload, empty bytes[] array, huge offset, huge length
        bytes[] memory payloads = new bytes[](6);
        payloads[0] = "";
        payloads[1] = new bytes(63);
        payloads[2] = abi.encode(new bytes[](0));
        payloads[3] = abi.encode(uint256(0x20), uint256(type(uint256).max));
        payloads[4] = abi.encode(uint256(0x20), uint256(2), uint256(0xdeadbeef), uint256(0xdeadbeef));
        payloads[5] = abi.encode(uint256(0x400), uint256(2), uint256(0x40), uint256(0x60));

        for (uint256 i = 0; i < payloads.length; ++i) {
            vm.prank(accountA);
            assertEq(
                validator.validateUserOp(_makeUserOp(accountA, payloads[i]), userOpHash),
                ERC4337Utils.SIG_VALIDATION_FAILED
            );
        }

        // ABI-aliasing memory bomb: arrayLen == 200 all pointing to a single 32 KB blob (would OOG abi.decode!).
        // Zero-copy calldata slicer rejects in O(1) without allocating memory or reverting (S9).
        uint256 aliasCount = 200;
        uint256 blobLen = 32_768;
        bytes memory bomb = new bytes(64 + aliasCount * 32 + 32 + blobLen);
        assembly ("memory-safe") {
            let p := add(bomb, 32)
            mstore(p, 0x20)
            mstore(add(p, 32), aliasCount)
            let targetRelOffset := mul(aliasCount, 32)
            for { let i := 0 } lt(i, aliasCount) { i := add(i, 1) } {
                mstore(add(add(p, 64), mul(i, 32)), targetRelOffset)
            }
            mstore(add(add(p, 64), targetRelOffset), blobLen)
        }

        uint256 g0 = gasleft();
        vm.prank(accountA);
        uint256 bombRes = validator.validateUserOp(_makeUserOp(accountA, bomb), userOpHash);
        uint256 bombGas = g0 - gasleft();
        assertEq(bombRes, ERC4337Utils.SIG_VALIDATION_FAILED);
        assertLt(bombGas, 250_000, "ABI-aliasing memory bomb consumed excessive gas");

        vm.prank(accountA);
        assertEq(validator.isValidSignatureWithSender(dappSender, userOpHash, bomb), ERC1271_INVALID);
    }

    function test_validateUserOp_rejectsMalformedVerifierReturndata() public {
        MockMalformedReturnVerifier badVerifier = new MockMalformedReturnVerifier();

        IHybridAgileValidator.InitConfig memory cfg = _defaultInitConfig(0);
        cfg.slots[1].signer = _erc7913Signer(address(badVerifier), pqSigner, bytes12("bad-ret-0001"));

        vm.prank(accountA);
        validator.onInstall(abi.encode(cfg));

        bytes32 userOpHash = keccak256("malformed-returndata");
        bytes32 digest = validator.userOpDigest(accountA, userOpHash);
        PackedUserOperation memory op = _makeUserOp(accountA, _signPair(digest, eccPk, pqPk));

        // 0-byte, 4-byte unpadded magic, 31-byte truncated, and 32-byte dirty trailing bits all fail without reverting (S9)
        bytes[] memory badReturns = new bytes[](4);
        badReturns[0] = "";
        badReturns[1] = hex"024ad318";
        badReturns[2] = new bytes(31);
        badReturns[3] = abi.encodePacked(hex"024ad318", new bytes(27), uint8(1));

        for (uint256 i = 0; i < badReturns.length; ++i) {
            badVerifier.setPayload(badReturns[i]);
            vm.prank(accountA);
            assertEq(validator.validateUserOp(op, userOpHash), ERC4337Utils.SIG_VALIDATION_FAILED);
        }

        // Exact 32-byte canonical bytes4 magic passes
        badVerifier.setPayload(abi.encode(bytes4(0x024ad318)));
        vm.prank(accountA);
        assertEq(validator.validateUserOp(op, userOpHash), ERC4337Utils.SIG_VALIDATION_SUCCESS);
    }

    // -------------------------------------------------------------------------
    // ERC-1271 isValidSignatureWithSender (S1, S8, S9, S10)
    // -------------------------------------------------------------------------

    function test_isValidSignatureWithSender_validInvalidAndNeverReverts(bytes calldata garbage) public {
        _installDefault(accountA);

        bytes32 hash = keccak256("erc1271-message-hash");
        bytes32 digest = validator.erc1271Digest(accountA, dappSender, hash);
        bytes memory validSig = _signPair(digest, eccPk, pqPk);

        // 1. Valid signature returns 0x1626ba7e
        vm.prank(accountA);
        assertEq(validator.isValidSignatureWithSender(dappSender, hash, validSig), ERC1271_MAGIC);

        // 2. Wrong sender returns 0xffffffff (S8)
        vm.prank(accountA);
        assertEq(validator.isValidSignatureWithSender(otherSender, hash, validSig), ERC1271_INVALID);

        // 3. Wrong hash returns 0xffffffff
        vm.prank(accountA);
        assertEq(validator.isValidSignatureWithSender(dappSender, keccak256("other-hash"), validSig), ERC1271_INVALID);

        // 4. Wrong chainId returns 0xffffffff (S8), and restoring chainId re-enables validSig
        uint256 originalChainId = vm.getChainId();
        bytes32 originalDomain = validator.domainSeparator();
        vm.chainId(originalChainId + 99);
        vm.prank(accountA);
        assertEq(validator.isValidSignatureWithSender(dappSender, hash, validSig), ERC1271_INVALID);
        vm.chainId(originalChainId);
        assertEq(validator.domainSeparator(), originalDomain);
        vm.prank(accountA);
        assertEq(validator.isValidSignatureWithSender(dappSender, hash, validSig), ERC1271_MAGIC);

        // 5. Wrong slot signature returns 0xffffffff (S1)
        vm.prank(accountA);
        assertEq(
            validator.isValidSignatureWithSender(dappSender, hash, _signPair(digest, eccPk, 0x9999)), ERC1271_INVALID
        );

        // 6. Arbitrary fuzzed garbage returns 0xffffffff without reverting (S9)
        vm.prank(accountA);
        assertEq(validator.isValidSignatureWithSender(dappSender, hash, garbage), ERC1271_INVALID);

        // 7. Reverting verifier returns 0xffffffff without reverting (S9)
        mockVerifier.setShouldRevert(true);
        vm.prank(accountA);
        assertEq(validator.isValidSignatureWithSender(dappSender, hash, validSig), ERC1271_INVALID);
        mockVerifier.setShouldRevert(false);
        vm.prank(accountA);
        assertEq(validator.isValidSignatureWithSender(dappSender, hash, validSig), ERC1271_MAGIC);

        // 8. SSTORE-attempting verifier: direct CALL mutates storage, while ERC-1271 uses STATICCALL (S10)
        mockVerifier.setTrySstore(true);
        bytes memory key = abi.encodePacked(pqSigner, bytes12("mldsa-slot-1"));
        bytes memory pqSig = _signRaw(pqPk, digest);
        assertEq(mockVerifier.verify(key, digest, pqSig), hex"024ad318");
        uint256 probeAfterDirectCall = mockVerifier.sstoreProbe();
        assertEq(probeAfterDirectCall, 1);

        vm.prank(accountA);
        assertEq(validator.isValidSignatureWithSender(dappSender, hash, validSig), ERC1271_INVALID);
        assertEq(mockVerifier.sstoreProbe(), probeAfterDirectCall);
        mockVerifier.setTrySstore(false);
        vm.prank(accountA);
        assertEq(validator.isValidSignatureWithSender(dappSender, hash, validSig), ERC1271_MAGIC);

        // 9. Frozen / unconfirmed slot returns 0xffffffff (S1)
        validator.setSlotStatusForTest(accountA, 0, IHybridAgileValidator.SlotStatus.FROZEN);
        vm.prank(accountA);
        assertEq(validator.isValidSignatureWithSender(dappSender, hash, validSig), ERC1271_INVALID);
        validator.setSlotStatusForTest(accountA, 0, IHybridAgileValidator.SlotStatus.UNCONFIRMED);
        vm.prank(accountA);
        assertEq(validator.isValidSignatureWithSender(dappSender, hash, validSig), ERC1271_INVALID);
        validator.setSlotStatusForTest(accountA, 0, IHybridAgileValidator.SlotStatus.ACTIVE);
        vm.prank(accountA);
        assertEq(validator.isValidSignatureWithSender(dappSender, hash, validSig), ERC1271_MAGIC);

        // 10. Stale policyEpoch after uninstall + reinstall returns 0xffffffff (S8)
        vm.startPrank(accountA);
        validator.onUninstall("");
        validator.onInstall(abi.encode(_defaultInitConfig(0)));
        assertEq(validator.isValidSignatureWithSender(dappSender, hash, validSig), ERC1271_INVALID);
        vm.stopPrank();
    }

    // -------------------------------------------------------------------------
    // ERC-1271 20-Byte Contract Signer & 4-Slot Configuration
    // -------------------------------------------------------------------------

    function test_20ByteContractSigner_andFourSlotValidation() public {
        MockERC1271Signer smartSigner = new MockERC1271Signer(eccSigner);

        // Register an arbitrary 32-byte tag in MockERC7913Verifier as well
        bytes32 customTag = keccak256("custom-falcon-tag");
        mockVerifier.registerTag(customTag, falconSigner);

        IHybridAgileValidator.SlotConfig[] memory slots = new IHybridAgileValidator.SlotConfig[](4);
        slots[0] = IHybridAgileValidator.SlotConfig({
            signer: abi.encodePacked(address(smartSigner)),
            frameVerifier: address(0),
            frameKey: bytes32(0),
            family: IHybridAgileValidator.AlgoFamily.CLASSICAL_ECC
        });
        slots[1] = IHybridAgileValidator.SlotConfig({
            signer: _erc7913Signer(address(mockVerifier), pqSigner, bytes12("mldsa-01")),
            frameVerifier: address(0),
            frameKey: bytes32(0),
            family: IHybridAgileValidator.AlgoFamily.LATTICE_MLDSA
        });
        slots[2] = IHybridAgileValidator.SlotConfig({
            signer: abi.encodePacked(address(mockVerifier), hashSigner), // 20-byte key inside ERC-7913 signer
            frameVerifier: address(0),
            frameKey: bytes32(0),
            family: IHybridAgileValidator.AlgoFamily.HASH_SLHDSA
        });
        slots[3] = IHybridAgileValidator.SlotConfig({
            signer: abi.encodePacked(address(mockVerifier), customTag), // registered 32-byte tag
            frameVerifier: address(0),
            frameKey: bytes32(0),
            family: IHybridAgileValidator.AlgoFamily.LATTICE_FALCON
        });

        IHybridAgileValidator.InitConfig memory cfg = IHybridAgileValidator.InitConfig({
            slots: slots,
            emergencySigner: _erc7913Signer(address(mockVerifier), emergencySignerAddr, bytes12("slh-emerg-01")),
            emergencyFamily: IHybridAgileValidator.AlgoFamily.HASH_SLHDSA,
            timelockDelay: 0
        });

        vm.prank(accountA);
        validator.onInstall(abi.encode(cfg));

        bytes32 userOpHash = keccak256("four-slot-op");
        bytes32 digest = validator.userOpDigest(accountA, userOpHash);

        bytes[] memory sigs = new bytes[](4);
        sigs[0] = _signRaw(eccPk, digest);
        sigs[1] = _signRaw(pqPk, digest);
        sigs[2] = _signRaw(hashPk, digest);
        sigs[3] = _signRaw(falconPk, digest);
        PackedUserOperation memory op = _makeUserOp(accountA, abi.encode(sigs));

        vm.prank(accountA);
        assertEq(validator.validateUserOp(op, userOpHash), ERC4337Utils.SIG_VALIDATION_SUCCESS);

        // Reverting 20-byte ERC-1271 contract signer -> returns 1, no revert (S9)
        smartSigner.setShouldRevert(true);
        vm.prank(accountA);
        assertEq(validator.validateUserOp(op, userOpHash), ERC4337Utils.SIG_VALIDATION_FAILED);
        smartSigner.setShouldRevert(false);

        // SSTORE-attempting 20-byte ERC-1271 contract signer -> returns 1 under STATICCALL (S10)
        smartSigner.setTrySstore(true);
        vm.prank(accountA);
        assertEq(validator.validateUserOp(op, userOpHash), ERC4337Utils.SIG_VALIDATION_FAILED);
        assertEq(smartSigner.sstoreProbe(), 0);
        smartSigner.setTrySstore(false);
    }

    // -------------------------------------------------------------------------
    // EIP-712 Digest Formulas, Action Hashes & Task 6/7 Stubs
    // -------------------------------------------------------------------------

    function test_digestsAndActionHashes_matchCanonicalEIP712Formulas() public {
        _installDefault(accountA);

        bytes32 domain = validator.domainSeparator();
        bytes32 expectedDomain = keccak256(
            abi.encode(
                keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"),
                keccak256("HybridAgileValidator"),
                keccak256("1"),
                block.chainid,
                address(validator)
            )
        );
        assertEq(domain, expectedDomain);

        // UserOpAuth digest
        bytes32 uoHash = keccak256("op-digest-check");
        bytes32 expectedUoStruct = keccak256(
            abi.encode(
                keccak256("UserOpAuth(address account,uint64 policyEpoch,bytes32 userOpHash)"),
                accountA,
                uint64(0),
                uoHash
            )
        );
        assertEq(validator.userOpDigest(accountA, uoHash), MessageHashUtils.toTypedDataHash(domain, expectedUoStruct));

        // ERC1271Auth digest
        bytes32 msgHash = keccak256("1271-digest-check");
        bytes32 expected1271Struct = keccak256(
            abi.encode(
                keccak256("ERC1271Auth(address account,uint64 policyEpoch,address sender,bytes32 hash)"),
                accountA,
                uint64(0),
                dappSender,
                msgHash
            )
        );
        assertEq(
            validator.erc1271Digest(accountA, dappSender, msgHash),
            MessageHashUtils.toTypedDataHash(domain, expected1271Struct)
        );

        // ControlAction digest (EMERGENCY and ALL_ORIGINAL bind authKind and independent nonces)
        bytes32 freezeEmergHash = validator.actionHashFreeze(1, IHybridAgileValidator.AuthKind.EMERGENCY);
        bytes32 freezeAllHash = validator.actionHashFreeze(1, IHybridAgileValidator.AuthKind.ALL_ORIGINAL);
        assertTrue(freezeEmergHash != freezeAllHash);
        bytes32 expectedCtrlStruct = keccak256(
            abi.encode(
                keccak256(
                    "ControlAction(address account,uint64 policyEpoch,uint8 authKind,uint64 nonce,bytes32 actionHash)"
                ),
                accountA,
                uint64(0),
                uint8(IHybridAgileValidator.AuthKind.EMERGENCY),
                uint64(0),
                freezeEmergHash
            )
        );
        assertEq(
            validator.controlDigest(accountA, IHybridAgileValidator.AuthKind.EMERGENCY, freezeEmergHash),
            MessageHashUtils.toTypedDataHash(domain, expectedCtrlStruct)
        );

        // Distinct canonical action hashes across all 9 signed control actions
        IHybridAgileValidator.SlotConfig memory sampleSlot = IHybridAgileValidator.SlotConfig({
            signer: abi.encodePacked(eccSigner),
            frameVerifier: address(0),
            frameKey: bytes32(0),
            family: IHybridAgileValidator.AlgoFamily.CLASSICAL_ECC
        });
        bytes32[11] memory hashes = [
            validator.actionHashFreeze(0, IHybridAgileValidator.AuthKind.EMERGENCY),
            validator.actionHashFreeze(0, IHybridAgileValidator.AuthKind.ALL_ORIGINAL),
            validator.actionHashUnfreeze(0),
            validator.actionHashProposeSwap(0, sampleSlot, IHybridAgileValidator.AuthKind.EMERGENCY),
            validator.actionHashProposeSwap(0, sampleSlot, IHybridAgileValidator.AuthKind.ALL_ORIGINAL),
            validator.actionHashCancelSwap(),
            validator.actionHashConfirmSwap(),
            validator.actionHashRevertSwap(),
            validator.actionHashRotateEmergencyKey(
                abi.encodePacked(address(mockVerifier), emergencySignerAddr),
                IHybridAgileValidator.AlgoFamily.HASH_SLHDSA
            ),
            validator.actionHashSetTimelockDelay(48 hours),
            validator.actionHashSetVerifierRegistry(makeAddr("reg"))
        ];

        for (uint256 i = 0; i < hashes.length; ++i) {
            assertTrue(hashes[i] != bytes32(0));
            for (uint256 j = 0; j < i; ++j) {
                assertTrue(hashes[i] != hashes[j]);
            }
        }
    }

    function test_validateFrame_returnsZeroWhenNotInVerifyFrame() public view {
        assertEq(validator.validateFrame(""), FrameConstants.APPROVE_NONE);
        assertEq(validator.validateFrame(hex"00"), FrameConstants.APPROVE_NONE);
        assertEq(validator.validateFrame(hex"ff"), FrameConstants.APPROVE_NONE);
    }
}
