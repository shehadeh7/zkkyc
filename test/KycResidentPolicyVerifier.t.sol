// SPDX-License-Identifier: GPL-3.0-or-later
pragma solidity ^0.8.20;

import {Test} from "forge-std/Test.sol";
import {
    KycResidentGroth16Verifier
} from "../src/KycResidentGroth16Verifier.sol";
import {
    KycResidentPolicyVerifier
} from "../src/KycResidentPolicyVerifier.sol";

contract KycResidentPolicyVerifierTest is Test {
    KycResidentGroth16Verifier internal groth16Verifier;
    KycResidentPolicyVerifier internal policyVerifier;

    address internal constant SUBJECT_WALLET =
        0x1111111111111111111111111111111111111111;

    uint256 internal constant EXPIRY = 1_800_000_000;

    uint256 internal constant ISSUER_KEY_X =
        0x027a55901857fd48c57a5be30283ab7c3ff4581440460334cacbbc6dc3c17945;

    uint256 internal constant ISSUER_KEY_Y =
        0x2ca7257909119389ebaea68d94609439acd447cc9b5e48e74a377c0df890ca56;

    uint256 internal constant JURISDICTION = 124;

    function setUp() public {
        groth16Verifier = new KycResidentGroth16Verifier();

        /*
         * This test contract deploys the policy verifier, so it becomes
         * the regulator.
         */

        policyVerifier = new KycResidentPolicyVerifier(
            address(groth16Verifier),
            JURISDICTION
        );

        policyVerifier.setProviderAccreditation(
            ISSUER_KEY_X,
            ISSUER_KEY_Y,
            true
        );
    }

    function testEnrollsWalletWithValidProof() public {
        (
            uint256[2] memory a,
            uint256[2][2] memory b,
            uint256[2] memory c,
            uint256[5] memory signals
        ) = validProof();

        /*
         * Enrollment must be submitted by the wallet included in the
         * provider-signed credential.
         */
        vm.prank(SUBJECT_WALLET);

        policyVerifier.enroll(
            a,
            b,
            c,
            signals
        );

        (
            bool eligible,
            bytes32 storedProvider,
            uint64 storedExpiry
        ) = policyVerifier.eligibility(
            SUBJECT_WALLET
        );

        bytes32 expectedProvider =
            policyVerifier.getProviderId(
                ISSUER_KEY_X,
                ISSUER_KEY_Y
            );

        assertTrue(eligible);
        assertEq(storedProvider, expectedProvider);
        assertEq(
            uint256(storedExpiry),
            EXPIRY
        );

        assertTrue(
            policyVerifier.isEligible(
                SUBJECT_WALLET
            )
        );
    }

    function validProof()
        internal
        pure
        returns (
            uint256[2] memory a,
            uint256[2][2] memory b,
            uint256[2] memory c,
            uint256[5] memory signals
        )
    {
        a = [
            uint256(
                0x04a1bacca5f6ad0f611e18702e98a53ca55ce369e6f52c1d1b5b2a9e8c56bc6f
            ),
            uint256(
                0x0bfb9b3cd5a6d89c762c3a023e0c7ec7f3a4d29834ddaa265b8a0622340b45b7
            )
        ];

        b = [
            [
                uint256(
                    0x11b162c68df0beb87a7966b4ad058fee53a5974aad43707af50cd0f9a6626c18
                ),
                uint256(
                    0x222d59f4bd860c2c016255b74029a253d7073e4d952972114ecc652f84f37191
                )
            ],
            [
                uint256(
                    0x129e94136163efdaadfcd24647b3fded9935e74789a747f0e729ebb590d1e9a3
                ),
                uint256(
                    0x097db3518099103f3c9e1e5dc75c152061e3449812838e926be00d202b5ccce8
                )
            ]
        ];

        c = [
            uint256(
                0x1074d4a423960c8751481c4c19c5e0dc676ac8ef1d6ce39fc1c1209f1059ad7d
            ),
            uint256(
                0x25033955d8555175ff92bb150c6a7ea82cb2607e201d92504346958752c66acd
            )
        ];

        signals = [
            ISSUER_KEY_X,
            ISSUER_KEY_Y,
            uint256(uint160(SUBJECT_WALLET)),
            JURISDICTION,
            EXPIRY
        ];
    }

    function testRejectsUnaccreditedProvider() public {
        (
            uint256[2] memory a,
            uint256[2][2] memory b,
            uint256[2] memory c,
            uint256[5] memory signals
        ) = validProof();

        policyVerifier.setProviderAccreditation(
            ISSUER_KEY_X,
            ISSUER_KEY_Y,
            false
        );

        vm.prank(SUBJECT_WALLET);
        vm.expectRevert("invalid proof or policy");

        policyVerifier.enroll(a, b, c, signals);
    }

    function testRejectsWrongSubmittingWallet() public {
        (
            uint256[2] memory a,
            uint256[2][2] memory b,
            uint256[2] memory c,
            uint256[5] memory signals
        ) = validProof();

        address wrongWallet =
            0x2222222222222222222222222222222222222222;

        vm.prank(wrongWallet);
        vm.expectRevert("invalid proof or policy");

        policyVerifier.enroll(a, b, c, signals);
    }

    function testRejectsExpiredCredential() public {
        (
            uint256[2] memory a,
            uint256[2][2] memory b,
            uint256[2] memory c,
            uint256[5] memory signals
        ) = validProof();

        vm.warp(EXPIRY + 1);

        vm.prank(SUBJECT_WALLET);
        vm.expectRevert("invalid proof or policy");

        policyVerifier.enroll(a, b, c, signals);
    }

    function testRejectsModifiedProof() public {
        (
            uint256[2] memory a,
            uint256[2][2] memory b,
            uint256[2] memory c,
            uint256[5] memory signals
        ) = validProof();

        a[0] += 1;

        vm.prank(SUBJECT_WALLET);
        vm.expectRevert("invalid proof or policy");

        policyVerifier.enroll(a, b, c, signals);
    }       

    function testRejectsWrongRequiredJurisdiction() public {
        (
            uint256[2] memory a,
            uint256[2][2] memory b,
            uint256[2] memory c,
            uint256[5] memory signals
        ) = validProof();

        /*
        * Deploy a host policy requiring a different jurisdiction.
        * The proof itself remains valid for jurisdiction 124, but it does
        * not satisfy this host policy.
        */
        KycResidentPolicyVerifier otherPolicy =
            new KycResidentPolicyVerifier(
                address(groth16Verifier),
                840
            );

        otherPolicy.setProviderAccreditation(
            ISSUER_KEY_X,
            ISSUER_KEY_Y,
            true
        );

        vm.prank(SUBJECT_WALLET);
        vm.expectRevert("invalid proof or policy");

        otherPolicy.enroll(a, b, c, signals);
    }         

    function testBenchmarkTotalVerifierDeploymentGas()
        public
    {
        uint256 gasBefore = gasleft();

        KycResidentGroth16Verifier deployedGroth16Verifier =
            new KycResidentGroth16Verifier();

        KycResidentPolicyVerifier deployedPolicyVerifier =
            new KycResidentPolicyVerifier(
                address(deployedGroth16Verifier),
                JURISDICTION
            );

        uint256 deploymentGas =
            gasBefore - gasleft();

        assertEq(
            address(deployedPolicyVerifier.verifier()),
            address(deployedGroth16Verifier)
        );

        emit log_named_uint(
            "KYC resident total verifier deployment gas",
            deploymentGas
        );
    }

    function testBenchmarkSuccessfulEnrollmentGas()
        public
    {
        (
            uint256[2] memory a,
            uint256[2][2] memory b,
            uint256[2] memory c,
            uint256[5] memory signals
        ) = validProof();

        vm.prank(SUBJECT_WALLET);

        uint256 gasBefore = gasleft();

        policyVerifier.enroll(
            a,
            b,
            c,
            signals
        );

        uint256 enrollmentGas =
            gasBefore - gasleft();

        assertTrue(
            policyVerifier.isEligible(
                SUBJECT_WALLET
            )
        );

        emit log_named_uint(
            "KYC resident successful enrollment gas",
            enrollmentGas
        );
    }            
}
