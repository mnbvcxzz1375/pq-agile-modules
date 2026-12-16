// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Test} from "forge-std/Test.sol";
import {Ownable} from "@openzeppelin/contracts/access/Ownable.sol";

import {FrameConstants} from "../../src/frame/FrameConstants.sol";
import {IHybridAgileValidator} from "../../src/interfaces/IHybridAgileValidator.sol";
import {IVerifierFamilyRegistry} from "../../src/interfaces/IVerifierFamilyRegistry.sol";
import {HybridAgileValidator} from "../../src/modules/HybridAgileValidator.sol";
import {ReferenceFrameAccount} from "../../src/reference/ReferenceFrameAccount.sol";
import {VerifierFamilyRegistry} from "../../src/verifiers/VerifierFamilyRegistry.sol";
import {MockFrameEnv} from "../mocks/MockFrameEnv.sol";
import {MockERC7913Verifier} from "../mocks/MockERC7913Verifier.sol";

contract RevertingRegistry is IVerifierFamilyRegistry {
    function verifierFamily(address) external pure returns (IHybridAgileValidator.AlgoFamily) {
        revert("boom");
    }
}

contract OutOfRangeRegistry {
    function verifierFamily(address) external pure returns (uint256) {
        return 99;
    }
}

contract ShortReturnRegistry {
    fallback() external {
        assembly {
            mstore(0x00, 0x02)
            return(0x00, 16)
        }
    }
}

contract ReturnBombRegistry {
    fallback() external {
        assembly {
            mstore(0x00, 0x02)
            return(0x00, 8192)
        }
    }
}

contract SstoreRegistry {
    uint256 public sstoreProbe;

    function verifierFamily(address) external returns (IHybridAgileValidator.AlgoFamily) {
        ++sstoreProbe;
        return IHybridAgileValidator.AlgoFamily.LATTICE_MLDSA;
    }
}

contract DummyCustomFrameVerifier {}

contract MockPqERC1271Signer {}

contract VerifierFamilyRegistryTest is Test {
    MockFrameEnv internal frameEnv;
    HybridAgileValidator internal validator;
    MockERC7913Verifier internal mlDsaVerifier;
    MockERC7913Verifier internal slhDsaVerifier;
    MockERC7913Verifier internal classicalVerifier;
    MockERC7913Verifier internal falconVerifier;
    DummyCustomFrameVerifier internal customFrameVerifier;

    address internal governance = makeAddr("governance");
    address internal nextGovernance = makeAddr("nextGovernance");
    address internal outsider = makeAddr("outsider");
    address internal account = makeAddr("account");

    uint256 internal constant ECC_PK = 0xA11CE;
    uint256 internal constant MLDSA_PK = 0xB0B;
    uint256 internal constant SLH_PK = 0xC0C;
    uint256 internal constant FALCON_PK = 0xD0D;
    uint256 internal constant EMERG_PK = 0xE0E;
    uint256 internal constant EMERG2_PK = 0xE2E;

    address internal eccSigner;
    address internal mldsaSigner;
    address internal slhSigner;
    address internal falconSigner;
    address internal emergSigner;
    address internal emerg2Signer;

    function setUp() public {
        vm.warp(1_700_000_000);

        frameEnv = new MockFrameEnv();
        validator = new HybridAgileValidator(address(frameEnv));
        mlDsaVerifier = new MockERC7913Verifier();
        slhDsaVerifier = new MockERC7913Verifier();
        classicalVerifier = new MockERC7913Verifier();
        falconVerifier = new MockERC7913Verifier();
        customFrameVerifier = new DummyCustomFrameVerifier();

        eccSigner = vm.addr(ECC_PK);
        mldsaSigner = vm.addr(MLDSA_PK);
        slhSigner = vm.addr(SLH_PK);
        falconSigner = vm.addr(FALCON_PK);
        emergSigner = vm.addr(EMERG_PK);
        emerg2Signer = vm.addr(EMERG2_PK);
    }

    // -------------------------------------------------------------------------
    // Helpers
    // -------------------------------------------------------------------------

    function _erc7913Signer(address verifier, address keySigner, bytes12 tag) internal pure returns (bytes memory) {
        return abi.encodePacked(verifier, keySigner, tag);
    }

    function _signRaw(uint256 pk, bytes32 digest) internal pure returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(pk, digest);
        return abi.encodePacked(r, s, v);
    }

    function _signPair(bytes32 digest, uint256 pk0, uint256 pk1) internal pure returns (bytes memory) {
        bytes[] memory sigs = new bytes[](2);
        sigs[0] = _signRaw(pk0, digest);
        sigs[1] = _signRaw(pk1, digest);
        return abi.encode(sigs);
    }

    function _deployPopulatedRegistry() internal returns (VerifierFamilyRegistry) {
        address[] memory verifiers = new address[](4);
        IHybridAgileValidator.AlgoFamily[] memory families = new IHybridAgileValidator.AlgoFamily[](4);
        verifiers[0] = address(mlDsaVerifier);
        families[0] = IHybridAgileValidator.AlgoFamily.LATTICE_MLDSA;
        verifiers[1] = address(slhDsaVerifier);
        families[1] = IHybridAgileValidator.AlgoFamily.HASH_SLHDSA;
        verifiers[2] = address(classicalVerifier);
        families[2] = IHybridAgileValidator.AlgoFamily.CLASSICAL_ECC;
        verifiers[3] = address(falconVerifier);
        families[3] = IHybridAgileValidator.AlgoFamily.LATTICE_FALCON;
        return new VerifierFamilyRegistry(governance, verifiers, families);
    }

    function _installDefaultAccount() internal {
        IHybridAgileValidator.SlotConfig[] memory slots = new IHybridAgileValidator.SlotConfig[](2);
        slots[0] = IHybridAgileValidator.SlotConfig({
            signer: abi.encodePacked(eccSigner),
            frameVerifier: FrameConstants.SECP256K1_VERIFIER,
            frameKey: bytes32(uint256(uint160(eccSigner))),
            family: IHybridAgileValidator.AlgoFamily.CLASSICAL_ECC
        });
        slots[1] = IHybridAgileValidator.SlotConfig({
            signer: _erc7913Signer(address(mlDsaVerifier), mldsaSigner, bytes12("mldsa-000001")),
            frameVerifier: address(0),
            frameKey: bytes32(0),
            family: IHybridAgileValidator.AlgoFamily.LATTICE_MLDSA
        });

        IHybridAgileValidator.InitConfig memory cfg = IHybridAgileValidator.InitConfig({
            slots: slots,
            emergencySigner: _erc7913Signer(address(slhDsaVerifier), emergSigner, bytes12("slh-emerg-01")),
            emergencyFamily: IHybridAgileValidator.AlgoFamily.HASH_SLHDSA,
            timelockDelay: 48 hours
        });

        vm.prank(account);
        validator.onInstall(abi.encode(cfg));
    }

    // -------------------------------------------------------------------------
    // VerifierFamilyRegistry Unit Tests
    // -------------------------------------------------------------------------

    function test_registry_constructorBatchRegistrationAndGuards() public {
        VerifierFamilyRegistry reg = _deployPopulatedRegistry();

        assertEq(
            uint8(reg.verifierFamily(address(mlDsaVerifier))), uint8(IHybridAgileValidator.AlgoFamily.LATTICE_MLDSA)
        );
        assertEq(
            uint8(reg.verifierFamily(address(slhDsaVerifier))), uint8(IHybridAgileValidator.AlgoFamily.HASH_SLHDSA)
        );
        assertEq(uint8(reg.verifierFamily(outsider)), uint8(IHybridAgileValidator.AlgoFamily.NONE));
        assertFalse(reg.isRevoked(address(mlDsaVerifier)));

        // Array length mismatch reverts.
        address[] memory v = new address[](1);
        v[0] = address(mlDsaVerifier);
        IHybridAgileValidator.AlgoFamily[] memory f = new IHybridAgileValidator.AlgoFamily[](0);
        vm.expectRevert(abi.encodeWithSelector(VerifierFamilyRegistry.ArrayLengthMismatch.selector, 1, 0));
        new VerifierFamilyRegistry(governance, v, f);

        // Duplicate verifier in constructor reverts.
        address[] memory dupV = new address[](2);
        IHybridAgileValidator.AlgoFamily[] memory dupF = new IHybridAgileValidator.AlgoFamily[](2);
        dupV[0] = address(mlDsaVerifier);
        dupV[1] = address(mlDsaVerifier);
        dupF[0] = IHybridAgileValidator.AlgoFamily.LATTICE_MLDSA;
        dupF[1] = IHybridAgileValidator.AlgoFamily.LATTICE_MLDSA;
        vm.expectRevert(
            abi.encodeWithSelector(
                VerifierFamilyRegistry.VerifierAlreadyRegistered.selector,
                address(mlDsaVerifier),
                IHybridAgileValidator.AlgoFamily.LATTICE_MLDSA
            )
        );
        new VerifierFamilyRegistry(governance, dupV, dupF);
    }

    function test_registry_rejectsZeroEoaEip7702AndNoneFamily() public {
        VerifierFamilyRegistry reg =
            new VerifierFamilyRegistry(governance, new address[](0), new IHybridAgileValidator.AlgoFamily[](0));

        vm.startPrank(governance);

        vm.expectRevert(abi.encodeWithSelector(VerifierFamilyRegistry.InvalidVerifierAddress.selector, address(0)));
        reg.registerVerifier(address(0), IHybridAgileValidator.AlgoFamily.LATTICE_MLDSA);

        vm.expectRevert(abi.encodeWithSelector(VerifierFamilyRegistry.InvalidVerifierAddress.selector, outsider));
        reg.registerVerifier(outsider, IHybridAgileValidator.AlgoFamily.LATTICE_MLDSA);

        // Simulate EIP-7702 delegation designator (`0xef0100 || target`, 23 bytes).
        address delegatedEoa = makeAddr("delegatedEoa");
        vm.etch(delegatedEoa, abi.encodePacked(bytes3(0xef0100), address(mlDsaVerifier)));
        vm.expectRevert(abi.encodeWithSelector(VerifierFamilyRegistry.InvalidVerifierAddress.selector, delegatedEoa));
        reg.registerVerifier(delegatedEoa, IHybridAgileValidator.AlgoFamily.LATTICE_MLDSA);

        vm.expectRevert(
            abi.encodeWithSelector(
                VerifierFamilyRegistry.InvalidAlgoFamily.selector, IHybridAgileValidator.AlgoFamily.NONE
            )
        );
        reg.registerVerifier(address(mlDsaVerifier), IHybridAgileValidator.AlgoFamily.NONE);

        vm.stopPrank();
    }

    function test_registry_immutabilityRevocationAndTwoStepOwnership() public {
        VerifierFamilyRegistry reg = _deployPopulatedRegistry();

        // Outsider cannot register or revoke.
        vm.prank(outsider);
        vm.expectRevert(abi.encodeWithSelector(Ownable.OwnableUnauthorizedAccount.selector, outsider));
        reg.registerVerifier(address(customFrameVerifier), IHybridAgileValidator.AlgoFamily.LATTICE_MLDSA);

        vm.prank(outsider);
        vm.expectRevert(abi.encodeWithSelector(Ownable.OwnableUnauthorizedAccount.selector, outsider));
        reg.revokeVerifier(address(mlDsaVerifier));

        // Governance cannot mutate an already registered verifier's family.
        vm.prank(governance);
        vm.expectRevert(
            abi.encodeWithSelector(
                VerifierFamilyRegistry.VerifierAlreadyRegistered.selector,
                address(mlDsaVerifier),
                IHybridAgileValidator.AlgoFamily.LATTICE_MLDSA
            )
        );
        reg.registerVerifier(address(mlDsaVerifier), IHybridAgileValidator.AlgoFamily.HASH_SLHDSA);

        // Revoking unregistered reverts.
        vm.prank(governance);
        vm.expectRevert(
            abi.encodeWithSelector(VerifierFamilyRegistry.VerifierNotRegistered.selector, address(customFrameVerifier))
        );
        reg.revokeVerifier(address(customFrameVerifier));

        // Revoke mlDsaVerifier -> returns NONE, cannot revoke again, cannot re-register.
        vm.prank(governance);
        reg.revokeVerifier(address(mlDsaVerifier));
        assertTrue(reg.isRevoked(address(mlDsaVerifier)));
        assertEq(uint8(reg.verifierFamily(address(mlDsaVerifier))), uint8(IHybridAgileValidator.AlgoFamily.NONE));

        vm.startPrank(governance);
        vm.expectRevert(
            abi.encodeWithSelector(VerifierFamilyRegistry.VerifierAlreadyRevoked.selector, address(mlDsaVerifier))
        );
        reg.revokeVerifier(address(mlDsaVerifier));

        vm.expectRevert(
            abi.encodeWithSelector(
                VerifierFamilyRegistry.VerifierAlreadyRegistered.selector,
                address(mlDsaVerifier),
                IHybridAgileValidator.AlgoFamily.LATTICE_MLDSA
            )
        );
        reg.registerVerifier(address(mlDsaVerifier), IHybridAgileValidator.AlgoFamily.LATTICE_MLDSA);

        // Two-step ownership transfer and renounce.
        reg.transferOwnership(nextGovernance);
        vm.stopPrank();

        assertEq(reg.owner(), governance);
        vm.prank(nextGovernance);
        reg.acceptOwnership();
        assertEq(reg.owner(), nextGovernance);

        vm.prank(nextGovernance);
        reg.renounceOwnership();
        assertEq(reg.owner(), address(0));

        vm.prank(nextGovernance);
        vm.expectRevert(abi.encodeWithSelector(Ownable.OwnableUnauthorizedAccount.selector, nextGovernance));
        reg.registerVerifier(address(customFrameVerifier), IHybridAgileValidator.AlgoFamily.LATTICE_MLDSA);
    }

    // -------------------------------------------------------------------------
    // HybridAgileValidator Strict Registry Mode Tests
    // -------------------------------------------------------------------------

    function test_validator_setVerifierRegistry_enforcesCurrentSlotsAndBlocksMislabeling() public {
        _installDefaultAccount();
        assertEq(validator.verifierRegistry(account), address(0));

        VerifierFamilyRegistry reg = _deployPopulatedRegistry();

        // Rejects EOA / EIP-7702 delegated EOA as registry.
        vm.prank(account);
        vm.expectRevert(abi.encodeWithSelector(IHybridAgileValidator.InvalidVerifierRegistry.selector, outsider));
        validator.setVerifierRegistry(account, outsider, "");

        address delegatedReg = makeAddr("delegatedReg");
        vm.etch(delegatedReg, abi.encodePacked(bytes3(0xef0100), address(reg)));
        vm.prank(account);
        vm.expectRevert(abi.encodeWithSelector(IHybridAgileValidator.InvalidVerifierRegistry.selector, delegatedReg));
        validator.setVerifierRegistry(account, delegatedReg, "");

        // Rejects misbehaving/malicious registries (revert, out-of-range, short return, returnbomb).
        address[4] memory badRegs = [
            address(new RevertingRegistry()),
            address(new OutOfRangeRegistry()),
            address(new ShortReturnRegistry()),
            address(new ReturnBombRegistry())
        ];
        for (uint256 i = 0; i < badRegs.length; ++i) {
            vm.prank(account);
            vm.expectRevert(
                abi.encodeWithSelector(
                    IHybridAgileValidator.VerifierFamilyNotAttested.selector,
                    address(mlDsaVerifier),
                    IHybridAgileValidator.AlgoFamily.LATTICE_MLDSA,
                    IHybridAgileValidator.AlgoFamily.NONE
                )
            );
            validator.setVerifierRegistry(account, badRegs[i], "");
        }

        // Enable valid registry via active account self-call.
        vm.prank(account);
        validator.setVerifierRegistry(account, address(reg), "");
        assertEq(validator.verifierRegistry(account), address(reg));

        // Attempt to swap slot 1 to a CLASSICAL_ECC verifier mislabeled as LATTICE_MLDSA -> BLOCKED!
        IHybridAgileValidator.SlotConfig memory mislabeledSlot = IHybridAgileValidator.SlotConfig({
            signer: _erc7913Signer(address(classicalVerifier), slhSigner, bytes12("fake-mldsa01")),
            frameVerifier: address(0),
            frameKey: bytes32(0),
            family: IHybridAgileValidator.AlgoFamily.LATTICE_MLDSA
        });
        vm.prank(account);
        vm.expectRevert(
            abi.encodeWithSelector(
                IHybridAgileValidator.VerifierFamilyNotAttested.selector,
                address(classicalVerifier),
                IHybridAgileValidator.AlgoFamily.LATTICE_MLDSA,
                IHybridAgileValidator.AlgoFamily.CLASSICAL_ECC
            )
        );
        validator.proposeSwap(account, 1, mislabeledSlot, IHybridAgileValidator.AuthKind.ALL_ORIGINAL, "");

        // Attempt to swap slot 1 with an unattested custom frameVerifier -> BLOCKED!
        IHybridAgileValidator.SlotConfig memory unattestedFrameSlot = IHybridAgileValidator.SlotConfig({
            signer: _erc7913Signer(address(falconVerifier), falconSigner, bytes12("falcon-00001")),
            frameVerifier: address(customFrameVerifier),
            frameKey: keccak256("custom-frame-pk"),
            family: IHybridAgileValidator.AlgoFamily.LATTICE_FALCON
        });
        vm.prank(account);
        vm.expectRevert(
            abi.encodeWithSelector(
                IHybridAgileValidator.VerifierFamilyNotAttested.selector,
                address(customFrameVerifier),
                IHybridAgileValidator.AlgoFamily.LATTICE_FALCON,
                IHybridAgileValidator.AlgoFamily.NONE
            )
        );
        validator.proposeSwap(account, 1, unattestedFrameSlot, IHybridAgileValidator.AuthKind.ALL_ORIGINAL, "");

        // Register customFrameVerifier as LATTICE_FALCON -> proposeSwap now succeeds!
        vm.prank(governance);
        reg.registerVerifier(address(customFrameVerifier), IHybridAgileValidator.AlgoFamily.LATTICE_FALCON);

        vm.prank(account);
        validator.proposeSwap(account, 1, unattestedFrameSlot, IHybridAgileValidator.AuthKind.ALL_ORIGINAL, "");

        // If falconVerifier is revoked DURING the timelock, executeSwap MUST reject!
        vm.prank(governance);
        reg.revokeVerifier(address(falconVerifier));

        vm.warp(block.timestamp + 48 hours);
        vm.expectRevert(
            abi.encodeWithSelector(
                IHybridAgileValidator.VerifierFamilyNotAttested.selector,
                address(falconVerifier),
                IHybridAgileValidator.AlgoFamily.LATTICE_FALCON,
                IHybridAgileValidator.AlgoFamily.NONE
            )
        );
        validator.executeSwap(account);

        // Owner can cancel the blocked swap with explicit signatures.
        bytes32 cancelDigest = validator.controlDigest(
            account, IHybridAgileValidator.AuthKind.ALL_ORIGINAL, validator.actionHashCancelSwap()
        );
        validator.cancelSwap(account, _signPair(cancelDigest, ECC_PK, MLDSA_PK));
    }

    function test_validator_revokingInstalledVerifierDoesNotBrickMigrationAway() public {
        _installDefaultAccount();
        VerifierFamilyRegistry reg = _deployPopulatedRegistry();

        vm.prank(account);
        validator.setVerifierRegistry(account, address(reg), "");

        // Revoke currently installed slot 1 verifier (`mlDsaVerifier`).
        vm.prank(governance);
        reg.revokeVerifier(address(mlDsaVerifier));

        // Account can still propose & execute swap AWAY from revoked mlDsaVerifier to attested slhDsaVerifier!
        IHybridAgileValidator.SlotConfig memory freshSlhSlot = IHybridAgileValidator.SlotConfig({
            signer: _erc7913Signer(address(slhDsaVerifier), slhSigner, bytes12("slh-fresh-01")),
            frameVerifier: FrameConstants.LEANSPHINCS_VERIFIER,
            frameKey: keccak256("lean-pk-fresh"),
            family: IHybridAgileValidator.AlgoFamily.HASH_SLHDSA
        });

        vm.prank(account);
        validator.proposeSwap(account, 1, freshSlhSlot, IHybridAgileValidator.AuthKind.ALL_ORIGINAL, "");
        vm.warp(block.timestamp + 48 hours);
        validator.executeSwap(account);

        assertEq(
            uint8(validator.getSlot(account, 1).config.family), uint8(IHybridAgileValidator.AlgoFamily.HASH_SLHDSA)
        );
    }

    function test_validator_registryChecksEmergencyKeyRotationAndClearsOnUninstall() public {
        _installDefaultAccount();
        VerifierFamilyRegistry reg = _deployPopulatedRegistry();

        vm.prank(account);
        validator.setVerifierRegistry(account, address(reg), "");

        // Rotating emergency key to a verifier attested as LATTICE_MLDSA (not HASH_SLHDSA) reverts.
        bytes memory badEmerg = _erc7913Signer(address(mlDsaVerifier), emerg2Signer, bytes12("bad-emerg-01"));
        vm.prank(account);
        vm.expectRevert(
            abi.encodeWithSelector(
                IHybridAgileValidator.VerifierFamilyNotAttested.selector,
                address(mlDsaVerifier),
                IHybridAgileValidator.AlgoFamily.HASH_SLHDSA,
                IHybridAgileValidator.AlgoFamily.LATTICE_MLDSA
            )
        );
        validator.rotateEmergencyKey(account, badEmerg, IHybridAgileValidator.AlgoFamily.HASH_SLHDSA, "");

        // Rotating emergency key to an attested HASH_SLHDSA verifier succeeds.
        bytes memory goodEmerg = _erc7913Signer(address(slhDsaVerifier), emerg2Signer, bytes12("good-emerg-2"));
        vm.prank(account);
        validator.rotateEmergencyKey(account, goodEmerg, IHybridAgileValidator.AlgoFamily.HASH_SLHDSA, "");
        assertEq(validator.getPolicy(account).emergencySigner, goodEmerg);

        // Disabling registry via explicit owner signatures works.
        bytes32 disableDigest = validator.controlDigest(
            account, IHybridAgileValidator.AuthKind.ALL_ORIGINAL, validator.actionHashSetVerifierRegistry(address(0))
        );
        validator.setVerifierRegistry(account, address(0), _signPair(disableDigest, ECC_PK, MLDSA_PK));
        assertEq(validator.verifierRegistry(account), address(0));

        // Re-enable and uninstall -> verifierRegistry resets to address(0).
        vm.prank(account);
        validator.setVerifierRegistry(account, address(reg), "");
        assertEq(validator.verifierRegistry(account), address(reg));

        vm.prank(account);
        validator.onUninstall("");
        assertEq(validator.verifierRegistry(account), address(0));
    }

    function test_validator_setVerifierRegistry_rejectsMissingEmergencyAttestationAndUnconfirmedState() public {
        _installDefaultAccount();

        // Registry that attests mlDsaVerifier but NOT slhDsaVerifier (emergency key).
        address[] memory v = new address[](1);
        IHybridAgileValidator.AlgoFamily[] memory f = new IHybridAgileValidator.AlgoFamily[](1);
        v[0] = address(mlDsaVerifier);
        f[0] = IHybridAgileValidator.AlgoFamily.LATTICE_MLDSA;
        VerifierFamilyRegistry partialReg = new VerifierFamilyRegistry(governance, v, f);

        vm.prank(account);
        vm.expectRevert(
            abi.encodeWithSelector(
                IHybridAgileValidator.VerifierFamilyNotAttested.selector,
                address(slhDsaVerifier),
                IHybridAgileValidator.AlgoFamily.HASH_SLHDSA,
                IHybridAgileValidator.AlgoFamily.NONE
            )
        );
        validator.setVerifierRegistry(account, address(partialReg), "");

        // Also blocked while an unconfirmed emergency swap exists.
        VerifierFamilyRegistry fullReg = _deployPopulatedRegistry();
        IHybridAgileValidator.SlotConfig memory swapSlot = IHybridAgileValidator.SlotConfig({
            signer: _erc7913Signer(address(slhDsaVerifier), slhSigner, bytes12("slh-emerg-sw")),
            frameVerifier: address(0),
            frameKey: bytes32(0),
            family: IHybridAgileValidator.AlgoFamily.HASH_SLHDSA
        });
        bytes32 propDigest = validator.controlDigest(
            account,
            IHybridAgileValidator.AuthKind.EMERGENCY,
            validator.actionHashProposeSwap(1, swapSlot, IHybridAgileValidator.AuthKind.EMERGENCY)
        );
        validator.proposeSwap(
            account, 1, swapSlot, IHybridAgileValidator.AuthKind.EMERGENCY, _signRaw(EMERG_PK, propDigest)
        );
        vm.warp(block.timestamp + 48 hours);
        validator.executeSwap(account);

        bytes32 setRegDigest = validator.controlDigest(
            account,
            IHybridAgileValidator.AuthKind.ALL_ORIGINAL,
            validator.actionHashSetVerifierRegistry(address(fullReg))
        );
        vm.expectRevert(IHybridAgileValidator.UnconfirmedSwapExists.selector);
        validator.setVerifierRegistry(account, address(fullReg), _signPair(setRegDigest, ECC_PK, SLH_PK));
    }

    function test_validator_setVerifierRegistry_negativeAuthSstoreAndEvent() public {
        VerifierFamilyRegistry reg = _deployPopulatedRegistry();

        // Uninitialized account reverts NotInitialized.
        address uninit = makeAddr("uninitRegAcct");
        vm.expectRevert(abi.encodeWithSelector(IHybridAgileValidator.NotInitialized.selector, uninit));
        validator.setVerifierRegistry(uninit, address(reg), "");

        _installDefaultAccount();

        // Unauthorized outsider / emergency key / bad signature reverts UnauthorizedControlAction.
        vm.prank(outsider);
        vm.expectRevert(IHybridAgileValidator.UnauthorizedControlAction.selector);
        validator.setVerifierRegistry(account, address(reg), "");

        bytes32 emergAttemptDigest = validator.controlDigest(
            account, IHybridAgileValidator.AuthKind.EMERGENCY, validator.actionHashSetVerifierRegistry(address(reg))
        );
        vm.expectRevert(IHybridAgileValidator.UnauthorizedControlAction.selector);
        validator.setVerifierRegistry(account, address(reg), _signRaw(EMERG_PK, emergAttemptDigest));

        vm.expectRevert(IHybridAgileValidator.UnauthorizedControlAction.selector);
        validator.setVerifierRegistry(account, address(reg), hex"deadbeef");

        // SSTORE-attempting registry fails cleanly under STATICCALL (S10) with sstoreProbe == 0.
        SstoreRegistry sstoreReg = new SstoreRegistry();
        vm.prank(account);
        vm.expectRevert(
            abi.encodeWithSelector(
                IHybridAgileValidator.VerifierFamilyNotAttested.selector,
                address(mlDsaVerifier),
                IHybridAgileValidator.AlgoFamily.LATTICE_MLDSA,
                IHybridAgileValidator.AlgoFamily.NONE
            )
        );
        validator.setVerifierRegistry(account, address(sstoreReg), "");
        assertEq(sstoreReg.sstoreProbe(), 0);

        // Self-call is rejected when any slot is frozen (S5).
        bytes32 freezeDigest = validator.controlDigest(
            account,
            IHybridAgileValidator.AuthKind.EMERGENCY,
            validator.actionHashFreeze(0, IHybridAgileValidator.AuthKind.EMERGENCY)
        );
        validator.freeze(account, 0, IHybridAgileValidator.AuthKind.EMERGENCY, _signRaw(EMERG_PK, freezeDigest));

        vm.prank(account);
        vm.expectRevert(IHybridAgileValidator.SelfCallNotAllowed.selector);
        validator.setVerifierRegistry(account, address(reg), "");

        // Explicit all-original signatures succeed even while frozen and emit VerifierRegistryUpdated.
        bytes32 setRegDigest = validator.controlDigest(
            account, IHybridAgileValidator.AuthKind.ALL_ORIGINAL, validator.actionHashSetVerifierRegistry(address(reg))
        );
        vm.expectEmit(true, true, true, true, address(validator));
        emit IHybridAgileValidator.VerifierRegistryUpdated(account, address(0), address(reg));
        validator.setVerifierRegistry(account, address(reg), _signPair(setRegDigest, ECC_PK, MLDSA_PK));
        assertEq(validator.verifierRegistry(account), address(reg));
    }

    function test_validator_registryAttestsNon20BEccAnd20BPqContractSigners() public {
        address acct2 = makeAddr("acct2Non20BEccAnd20BPq");
        MockPqERC1271Signer pq1271 = new MockPqERC1271Signer();

        IHybridAgileValidator.SlotConfig[] memory slots = new IHybridAgileValidator.SlotConfig[](2);
        // >20 B CLASSICAL_ECC verifier (e.g. ERC-7913 P-256 verifier)
        slots[0] = IHybridAgileValidator.SlotConfig({
            signer: _erc7913Signer(address(classicalVerifier), eccSigner, bytes12("p256-slot-01")),
            frameVerifier: address(0),
            frameKey: bytes32(0),
            family: IHybridAgileValidator.AlgoFamily.CLASSICAL_ECC
        });
        // 20 B PQ ERC-1271 contract signer
        slots[1] = IHybridAgileValidator.SlotConfig({
            signer: abi.encodePacked(address(pq1271)),
            frameVerifier: address(0),
            frameKey: bytes32(0),
            family: IHybridAgileValidator.AlgoFamily.LATTICE_MLDSA
        });

        IHybridAgileValidator.InitConfig memory cfg = IHybridAgileValidator.InitConfig({
            slots: slots,
            emergencySigner: _erc7913Signer(address(slhDsaVerifier), emergSigner, bytes12("slh-emerg-22")),
            emergencyFamily: IHybridAgileValidator.AlgoFamily.HASH_SLHDSA,
            timelockDelay: 48 hours
        });
        vm.prank(acct2);
        validator.onInstall(abi.encode(cfg));

        // Registry with only slhDsaVerifier fails first on >20 B CLASSICAL_ECC verifier (`classicalVerifier`).
        address[] memory v = new address[](1);
        IHybridAgileValidator.AlgoFamily[] memory f = new IHybridAgileValidator.AlgoFamily[](1);
        v[0] = address(slhDsaVerifier);
        f[0] = IHybridAgileValidator.AlgoFamily.HASH_SLHDSA;
        VerifierFamilyRegistry reg = new VerifierFamilyRegistry(governance, v, f);

        vm.prank(acct2);
        vm.expectRevert(
            abi.encodeWithSelector(
                IHybridAgileValidator.VerifierFamilyNotAttested.selector,
                address(classicalVerifier),
                IHybridAgileValidator.AlgoFamily.CLASSICAL_ECC,
                IHybridAgileValidator.AlgoFamily.NONE
            )
        );
        validator.setVerifierRegistry(acct2, address(reg), "");

        // Register classicalVerifier -> now fails on 20 B PQ ERC-1271 contract signer (`pq1271`).
        vm.prank(governance);
        reg.registerVerifier(address(classicalVerifier), IHybridAgileValidator.AlgoFamily.CLASSICAL_ECC);

        vm.prank(acct2);
        vm.expectRevert(
            abi.encodeWithSelector(
                IHybridAgileValidator.VerifierFamilyNotAttested.selector,
                address(pq1271),
                IHybridAgileValidator.AlgoFamily.LATTICE_MLDSA,
                IHybridAgileValidator.AlgoFamily.NONE
            )
        );
        validator.setVerifierRegistry(acct2, address(reg), "");

        // Register pq1271 as LATTICE_MLDSA -> setVerifierRegistry succeeds!
        vm.prank(governance);
        reg.registerVerifier(address(pq1271), IHybridAgileValidator.AlgoFamily.LATTICE_MLDSA);

        vm.prank(acct2);
        validator.setVerifierRegistry(acct2, address(reg), "");
        assertEq(validator.verifierRegistry(acct2), address(reg));
    }

    function test_pqEoaAndEip7702Guards_coverAllCodePaths() public {
        address delegatedEoa = makeAddr("delegatedEoa7702");
        vm.etch(delegatedEoa, abi.encodePacked(bytes3(0xef0100), address(mlDsaVerifier)));

        // A-m01: HybridAgileValidator & ReferenceFrameAccount constructors reject EIP-7702 delegated frameEnv.
        vm.expectRevert(abi.encodeWithSelector(IHybridAgileValidator.InvalidFrameEnv.selector, delegatedEoa));
        new HybridAgileValidator(delegatedEoa);

        vm.expectRevert(ReferenceFrameAccount.InvalidFrameEnv.selector);
        new ReferenceFrameAccount(delegatedEoa, false, address(0));

        // A-M01: >20 B ERC-7913 PQ signer with codeless EOA or EIP-7702 verifier rejected in onInstall!
        address acctCodeless = makeAddr("acctCodeless");
        IHybridAgileValidator.SlotConfig[] memory slots = new IHybridAgileValidator.SlotConfig[](2);
        slots[0] = IHybridAgileValidator.SlotConfig({
            signer: abi.encodePacked(eccSigner),
            frameVerifier: address(0),
            frameKey: bytes32(0),
            family: IHybridAgileValidator.AlgoFamily.CLASSICAL_ECC
        });
        slots[1] = IHybridAgileValidator.SlotConfig({
            signer: _erc7913Signer(outsider, mldsaSigner, bytes12("codeless-v01")),
            frameVerifier: address(0),
            frameKey: bytes32(0),
            family: IHybridAgileValidator.AlgoFamily.LATTICE_MLDSA
        });
        IHybridAgileValidator.InitConfig memory cfg = IHybridAgileValidator.InitConfig({
            slots: slots,
            emergencySigner: _erc7913Signer(address(slhDsaVerifier), emergSigner, bytes12("slh-emerg-33")),
            emergencyFamily: IHybridAgileValidator.AlgoFamily.HASH_SLHDSA,
            timelockDelay: 48 hours
        });

        vm.prank(acctCodeless);
        vm.expectRevert(IHybridAgileValidator.PostQuantumEOASignerNotAllowed.selector);
        validator.onInstall(abi.encode(cfg));

        // >20 B ERC-7913 PQ signer with EIP-7702 delegated verifier rejected in onInstall!
        cfg.slots[1].signer = _erc7913Signer(delegatedEoa, mldsaSigner, bytes12("deleg-v-0001"));
        vm.prank(acctCodeless);
        vm.expectRevert(IHybridAgileValidator.PostQuantumEOASignerNotAllowed.selector);
        validator.onInstall(abi.encode(cfg));

        // 20 B EIP-7702 delegated EOA as PQ signer rejected in onInstall!
        cfg.slots[1].signer = abi.encodePacked(delegatedEoa);
        vm.prank(acctCodeless);
        vm.expectRevert(IHybridAgileValidator.PostQuantumEOASignerNotAllowed.selector);
        validator.onInstall(abi.encode(cfg));

        // A-m02: EIP-7702 delegated custom frameVerifier on PQ slot rejected even in permissive mode!
        cfg.slots[1].signer = _erc7913Signer(address(mlDsaVerifier), mldsaSigner, bytes12("valid-mldsa1"));
        cfg.slots[1].frameVerifier = delegatedEoa;
        cfg.slots[1].frameKey = keccak256("deleg-frame-key");
        vm.prank(acctCodeless);
        vm.expectRevert(IHybridAgileValidator.PostQuantumEOASignerNotAllowed.selector);
        validator.onInstall(abi.encode(cfg));

        // Also verified in proposeSwap and rotateEmergencyKey on an installed account (permissive mode).
        _installDefaultAccount();

        IHybridAgileValidator.SlotConfig memory badCodelessSwap = IHybridAgileValidator.SlotConfig({
            signer: _erc7913Signer(outsider, slhSigner, bytes12("codeless-sw1")),
            frameVerifier: address(0),
            frameKey: bytes32(0),
            family: IHybridAgileValidator.AlgoFamily.HASH_SLHDSA
        });
        vm.prank(account);
        vm.expectRevert(IHybridAgileValidator.PostQuantumEOASignerNotAllowed.selector);
        validator.proposeSwap(account, 1, badCodelessSwap, IHybridAgileValidator.AuthKind.ALL_ORIGINAL, "");

        IHybridAgileValidator.SlotConfig memory badDelegFrameSwap = IHybridAgileValidator.SlotConfig({
            signer: _erc7913Signer(address(slhDsaVerifier), slhSigner, bytes12("valid-slh-sw")),
            frameVerifier: delegatedEoa,
            frameKey: keccak256("deleg-frame-sw"),
            family: IHybridAgileValidator.AlgoFamily.HASH_SLHDSA
        });
        vm.prank(account);
        vm.expectRevert(IHybridAgileValidator.PostQuantumEOASignerNotAllowed.selector);
        validator.proposeSwap(account, 1, badDelegFrameSwap, IHybridAgileValidator.AuthKind.ALL_ORIGINAL, "");

        vm.prank(account);
        vm.expectRevert(IHybridAgileValidator.PostQuantumEOASignerNotAllowed.selector);
        validator.rotateEmergencyKey(
            account,
            _erc7913Signer(outsider, emerg2Signer, bytes12("codeless-em1")),
            IHybridAgileValidator.AlgoFamily.HASH_SLHDSA,
            ""
        );

        vm.prank(account);
        vm.expectRevert(IHybridAgileValidator.PostQuantumEOASignerNotAllowed.selector);
        validator.rotateEmergencyKey(
            account,
            _erc7913Signer(delegatedEoa, emerg2Signer, bytes12("deleg-em-001")),
            IHybridAgileValidator.AlgoFamily.HASH_SLHDSA,
            ""
        );
    }
}
