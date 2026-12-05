// SPDX-License-Identifier: GPL-3.0-or-later
pragma solidity ^0.8.20;

import {Test} from "forge-std/Test.sol";

import {
    TaxResidentEncryptedTinGroth16Verifier
} from "../src/TaxResidentEncryptedTinGroth16Verifier.sol";

import {
    TaxResidentEncryptedTinPolicyVerifier
} from "../src/TaxResidentEncryptedTinPolicyVerifier.sol";

contract TaxResidentEncryptedTinPolicyVerifierTest is Test {
    TaxResidentEncryptedTinGroth16Verifier
        internal groth16Verifier;

    TaxResidentEncryptedTinPolicyVerifier
        internal policyVerifier;

    address internal constant SUBJECT_WALLET =
        0x1111111111111111111111111111111111111111;

    uint256 internal constant JURISDICTION = 124;
    uint256 internal constant EXPIRY = 1_800_000_000;

    uint256 internal constant ISSUER_KEY_X =
        0x027a55901857fd48c57a5be30283ab7c3ff4581440460334cacbbc6dc3c17945;

    uint256 internal constant ISSUER_KEY_Y =
        0x2ca7257909119389ebaea68d94609439acd447cc9b5e48e74a377c0df890ca56;

    uint256 internal constant TAX_AUTHORITY_KEY_X =
        0x2dc80687918eed8024bb2545ec6bf39035a6dc5b436d831bf367da434e140d42;

    uint256 internal constant TAX_AUTHORITY_KEY_Y =
        0x21632f1c315a544453a0a3d9e6c7e4d28e61797538fc515fcebd8a4a64612895;

    uint256 internal constant SENDER_KEY_X =
        0x2332011090130807bcd9a204354a459873e1ee0873a362d97fc2ccc1f2c5b588;

    uint256 internal constant SENDER_KEY_Y =
        0x03a37a8623ff0aa6639f53155bee484c982f5caf0b298328b03da1e58b9a542e;

    uint256 internal constant CIPHERTEXT_0 =
        0x28b6fd31416e7ac405bde3a7cdeea1d308f39b937b605b5e01dfc6c8399b41ce;

    uint256 internal constant CIPHERTEXT_1 =
        0x2bc3d64e9fdd4619915459c8b8b1d35d2feaf6e3d6b3ee319a2a81f7ba13e194;

    function setUp() public {
        /*
         * Keep the local blockchain timestamp before the signed
         * credential expiry.
         */
        vm.warp(1_700_000_000);

        groth16Verifier =
            new TaxResidentEncryptedTinGroth16Verifier();

        policyVerifier =
            new TaxResidentEncryptedTinPolicyVerifier(
                address(groth16Verifier),
                JURISDICTION,
                TAX_AUTHORITY_KEY_X,
                TAX_AUTHORITY_KEY_Y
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
            uint256[11] memory signals
        ) = validProof();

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

        (
            uint256 senderKeyX,
            uint256 senderKeyY,
            uint256 ciphertext0,
            uint256 ciphertext1
        ) = policyVerifier.encryptedTins(
            SUBJECT_WALLET
        );

        assertEq(senderKeyX, SENDER_KEY_X);
        assertEq(senderKeyY, SENDER_KEY_Y);
        assertEq(ciphertext0, CIPHERTEXT_0);
        assertEq(ciphertext1, CIPHERTEXT_1);
    }

    function testGeneratedVerifierAcceptsValidProof()
        public
        view
    {
        (
            uint256[2] memory a,
            uint256[2][2] memory b,
            uint256[2] memory c,
            uint256[11] memory signals
        ) = validProof();

        assertTrue(
            groth16Verifier.verifyProof(
                a,
                b,
                c,
                signals
            )
        );
    }

    function testRejectsUnaccreditedProvider() public {
        (
            uint256[2] memory a,
            uint256[2][2] memory b,
            uint256[2] memory c,
            uint256[11] memory signals
        ) = validProof();

        policyVerifier.setProviderAccreditation(
            ISSUER_KEY_X,
            ISSUER_KEY_Y,
            false
        );

        vm.prank(SUBJECT_WALLET);
        vm.expectRevert("invalid proof or policy");

        policyVerifier.enroll(
            a,
            b,
            c,
            signals
        );
    }

    function testRejectsWrongSubmittingWallet() public {
        (
            uint256[2] memory a,
            uint256[2][2] memory b,
            uint256[2] memory c,
            uint256[11] memory signals
        ) = validProof();

        address wrongWallet =
            0x2222222222222222222222222222222222222222;

        vm.prank(wrongWallet);
        vm.expectRevert("invalid proof or policy");

        policyVerifier.enroll(
            a,
            b,
            c,
            signals
        );
    }

    function testRejectsExpiredCredential() public {
        (
            uint256[2] memory a,
            uint256[2][2] memory b,
            uint256[2] memory c,
            uint256[11] memory signals
        ) = validProof();

        vm.warp(EXPIRY + 1);

        vm.prank(SUBJECT_WALLET);
        vm.expectRevert("invalid proof or policy");

        policyVerifier.enroll(
            a,
            b,
            c,
            signals
        );
    }

    function testRejectsModifiedProof() public {
        (
            uint256[2] memory a,
            uint256[2][2] memory b,
            uint256[2] memory c,
            uint256[11] memory signals
        ) = validProof();

        a[0] += 1;

        vm.prank(SUBJECT_WALLET);
        vm.expectRevert("invalid proof or policy");

        policyVerifier.enroll(
            a,
            b,
            c,
            signals
        );
    }

    function testRejectsWrongRequiredJurisdiction()
        public
    {
        (
            uint256[2] memory a,
            uint256[2][2] memory b,
            uint256[2] memory c,
            uint256[11] memory signals
        ) = validProof();

        TaxResidentEncryptedTinPolicyVerifier
            otherPolicy =
                new TaxResidentEncryptedTinPolicyVerifier(
                    address(groth16Verifier),
                    840,
                    TAX_AUTHORITY_KEY_X,
                    TAX_AUTHORITY_KEY_Y
                );

        otherPolicy.setProviderAccreditation(
            ISSUER_KEY_X,
            ISSUER_KEY_Y,
            true
        );

        vm.prank(SUBJECT_WALLET);
        vm.expectRevert("invalid proof or policy");

        otherPolicy.enroll(
            a,
            b,
            c,
            signals
        );
    }

    function testRejectsWrongTaxAuthority()
        public
    {
        (
            uint256[2] memory a,
            uint256[2][2] memory b,
            uint256[2] memory c,
            uint256[11] memory signals
        ) = validProof();

        /*
         * Deploy a host policy configured with a different tax
         * authority. The proof remains valid cryptographically, but
         * it does not satisfy this host policy.
         */
        TaxResidentEncryptedTinPolicyVerifier
            otherPolicy =
                new TaxResidentEncryptedTinPolicyVerifier(
                    address(groth16Verifier),
                    JURISDICTION,
                    TAX_AUTHORITY_KEY_X + 1,
                    TAX_AUTHORITY_KEY_Y
                );

        otherPolicy.setProviderAccreditation(
            ISSUER_KEY_X,
            ISSUER_KEY_Y,
            true
        );

        vm.prank(SUBJECT_WALLET);
        vm.expectRevert("invalid proof or policy");

        otherPolicy.enroll(
            a,
            b,
            c,
            signals
        );
    }

    function validProof()
        internal
        pure
        returns (
            uint256[2] memory a,
            uint256[2][2] memory b,
            uint256[2] memory c,
            uint256[11] memory signals
        )
    {
        a = [
            uint256(
                0x28a0382ea52191388a4e74ceb5f7a221852c2c9ddbfdd13715dae92b65f1eaa1
            ),
            uint256(
                0x20ad4025439227d07b072c83165f9c9658d55d47eb619111ae5a94b8262c2d52
            )
        ];

        b = [
            [
                uint256(
                    0x04f28eed70a094d8a328af91c0e4a3d471c4ff0f23cc729977e8144196c1da5e
                ),
                uint256(
                    0x174c9447ef14d6249d0ac480c69e01517acb0a5afa5a9c2ac8ba7babdd13a3ce
                )
            ],
            [
                uint256(
                    0x2b456269a994617325f872a6992d801f9d4b90b8d7053685332e3bdc6018d9cb
                ),
                uint256(
                    0x20da5ee513787be472c4f8e526bd652e7983532098bc7664cd8cf2bb91918ee9
                )
            ]
        ];

        c = [
            uint256(
                0x22f393db16566384e89d55424bde414851f3da09cf5f5ecf03e2c4b7fd5548dd
            ),
            uint256(
                0x2fa9c8660b2aea8befd859c76813162998c117e60bec8d98c6c5034719cb9c04
            )
        ];

        signals = [
            SENDER_KEY_X,
            SENDER_KEY_Y,
            CIPHERTEXT_0,
            CIPHERTEXT_1,
            ISSUER_KEY_X,
            ISSUER_KEY_Y,
            uint256(uint160(SUBJECT_WALLET)),
            JURISDICTION,
            TAX_AUTHORITY_KEY_X,
            TAX_AUTHORITY_KEY_Y,
            EXPIRY
        ];
    }

    function testBenchmarkTotalVerifierDeploymentGas()
        public
    {
        uint256 gasBefore = gasleft();

        TaxResidentEncryptedTinGroth16Verifier
            deployedGroth16Verifier =
                new TaxResidentEncryptedTinGroth16Verifier();

        TaxResidentEncryptedTinPolicyVerifier
            deployedPolicyVerifier =
                new TaxResidentEncryptedTinPolicyVerifier(
                    address(deployedGroth16Verifier),
                    JURISDICTION,
                    TAX_AUTHORITY_KEY_X,
                    TAX_AUTHORITY_KEY_Y
                );

        uint256 deploymentGas =
            gasBefore - gasleft();

        assertEq(
            address(deployedPolicyVerifier.verifier()),
            address(deployedGroth16Verifier)
        );

        emit log_named_uint(
            "Tax resident encrypted TIN total verifier deployment gas",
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
            uint256[11] memory signals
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
            "Tax resident encrypted TIN successful enrollment gas",
            enrollmentGas
        );
    }    
}
