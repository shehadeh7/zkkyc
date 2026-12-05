// SPDX-License-Identifier: GPL-3.0-or-later
pragma solidity ^0.8.20;

import {Test} from "forge-std/Test.sol";
import {
    KycProfessionalInvestorGroth16Verifier
} from "../src/KycProfessionalInvestorGroth16Verifier.sol";
import {
    KycProfessionalInvestorPolicyVerifier
} from "../src/KycProfessionalInvestorPolicyVerifier.sol";

contract KycProfessionalInvestorPolicyVerifierTest is Test {
    KycProfessionalInvestorGroth16Verifier internal groth16Verifier;
    KycProfessionalInvestorPolicyVerifier internal policyVerifier;

    address internal constant SUBJECT_WALLET =
        0x1111111111111111111111111111111111111111;

    uint256 internal constant EXPIRY = 1_800_000_000;

    uint256 internal constant ISSUER_KEY_X =
        0x027a55901857fd48c57a5be30283ab7c3ff4581440460334cacbbc6dc3c17945;

    uint256 internal constant ISSUER_KEY_Y =
        0x2ca7257909119389ebaea68d94609439acd447cc9b5e48e74a377c0df890ca56;

    function setUp() public {
        groth16Verifier = new KycProfessionalInvestorGroth16Verifier();

        /*
         * This test contract deploys the policy verifier, so it becomes
         * the regulator.
         */
        policyVerifier = new KycProfessionalInvestorPolicyVerifier(
            address(groth16Verifier)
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
            uint256[4] memory signals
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
            uint256[4] memory signals
        )
    {
        a = [
            uint256(
                0x1514d1b4e4aec1108b1d3e942245029ac7467e14358702b566e63869b6018b8a
            ),
            uint256(
                0x0519b17e926f5e5b9cf0ac8290284761a71c5ebd6778d4fb7c784e9e87092d5d
            )
        ];

        b = [
            [
                uint256(
                    0x29d7a39ff0ddfc71fc90be82d77991470c8fa31ce908c386ec879f2e063bc329
                ),
                uint256(
                    0x2e98df314ede91bf61428bd4320c99f77ad08154b855c0852a9e644ce6e47386
                )
            ],
            [
                uint256(
                    0x10808ac5a74b92303a1541b7ba15f036e732db37c8632957692f14853bf43156
                ),
                uint256(
                    0x129060e450e108c086a9efdef0fb0be52d53f42fb051b940bc7b63ac0f898018
                )
            ]
        ];

        c = [
            uint256(
                0x25570206ad5ee03b3ea6ed884c16710f3222ae6aa3279ec331dccd75258f0e21
            ),
            uint256(
                0x161ca546fcdc0d8295f5d8e66415553fcf71dea1bfbebde8d468be14c0e91406
            )
        ];

        signals = [
            ISSUER_KEY_X,
            ISSUER_KEY_Y,
            uint256(uint160(SUBJECT_WALLET)),
            EXPIRY
        ];
    }

    function testRejectsUnaccreditedProvider() public {
        (
            uint256[2] memory a,
            uint256[2][2] memory b,
            uint256[2] memory c,
            uint256[4] memory signals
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
            uint256[4] memory signals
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
            uint256[4] memory signals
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
            uint256[4] memory signals
        ) = validProof();

        a[0] += 1;

        vm.prank(SUBJECT_WALLET);
        vm.expectRevert("invalid proof or policy");

        policyVerifier.enroll(a, b, c, signals);
    }      

    function testBenchmarkTotalVerifierDeploymentGas()
        public
    {
        uint256 gasBefore = gasleft();

        KycProfessionalInvestorGroth16Verifier
            deployedGroth16Verifier =
                new KycProfessionalInvestorGroth16Verifier();

        KycProfessionalInvestorPolicyVerifier
            deployedPolicyVerifier =
                new KycProfessionalInvestorPolicyVerifier(
                    address(deployedGroth16Verifier)
                );

        uint256 deploymentGas =
            gasBefore - gasleft();

        assertEq(
            address(deployedPolicyVerifier.verifier()),
            address(deployedGroth16Verifier)
        );

        emit log_named_uint(
            "KYC professional investor total verifier deployment gas",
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
            uint256[4] memory signals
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
            "KYC professional investor successful enrollment gas",
            enrollmentGas
        );
    }                  
}
