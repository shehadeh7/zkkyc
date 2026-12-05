// SPDX-License-Identifier: GPL-3.0-or-later
pragma solidity ^0.8.20;

import {Test} from "forge-std/Test.sol";
import {
    Groth16Verifier
} from "../src/KycCheckedGroth16Verifier.sol";
import {
    KycCheckedPolicyVerifier
} from "../src/KycCheckedPolicyVerifier.sol";

contract KycCheckedPolicyVerifierTest is Test {
    Groth16Verifier internal groth16Verifier;
    KycCheckedPolicyVerifier internal policyVerifier;

    address internal constant SUBJECT_WALLET =
        0x1111111111111111111111111111111111111111;

    uint256 internal constant EXPIRY = 1_800_000_000;

    uint256 internal constant ISSUER_KEY_X =
        0x239d9722ca0a6099b65310005dc7f296de02cbb21f44473dc6d2aa7a44132806;

    uint256 internal constant ISSUER_KEY_Y =
        0x0cfcd8d991423d6ec0c673c879a4ba4737829586b34f03eeaae5a6e08e9fc37d;

    function setUp() public {
        groth16Verifier = new Groth16Verifier();

        /*
         * This test contract deploys the policy verifier, so it becomes
         * the regulator.
         */
        policyVerifier = new KycCheckedPolicyVerifier(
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
                0x086eec7988bf5ffc3aa8db7e600b1d826ba3891bf4e5cf70949a752c9ea3eb8f
            ),
            uint256(
                0x1111cd8ae586caca3c898095abefe62c4351f61fbc4070cc02697d556e554b78
            )
        ];

        b = [
            [
                uint256(
                    0x239f83d8f3c27ed27e29f4c3db0529e0f7f5788e0cbc52648d9731be56b60846
                ),
                uint256(
                    0x0c412aa9bbb55421cf7a0ae2ecce8f4176524fde633e0483c5a88c5960df0991
                )
            ],
            [
                uint256(
                    0x0d77a1b86c28cce59fe562253d60cf1370ac6a2fa29a89c4c9e128a1506ebed5
                ),
                uint256(
                    0x2d3ef7ebc2a9fc42a4f9df828dcf0f289a037c98f96db11b5649db2da598a082
                )
            ]
        ];

        c = [
            uint256(
                0x1468cd5252cea836f5f9c233bf3c41563da0e3b7c1cead71cbacc999185bfdbc
            ),
            uint256(
                0x1b5e0d405f85f3c9d97dcc85e7342b92a6ce85b0a0d4697b88ebf551a2c770fc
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

        Groth16Verifier deployedGroth16Verifier =
            new Groth16Verifier();

        KycCheckedPolicyVerifier deployedPolicyVerifier =
            new KycCheckedPolicyVerifier(
                address(deployedGroth16Verifier)
            );

        uint256 deploymentGas =
            gasBefore - gasleft();

        /*
        * Prevent unused-variable warnings and confirm that the wrapper
        * points to the verifier deployed during this measurement.
        */
        assertEq(
            address(deployedPolicyVerifier.verifier()),
            address(deployedGroth16Verifier)
        );

        emit log_named_uint(
            "KYC total verifier deployment gas",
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
            "KYC successful enrollment gas",
            enrollmentGas
        );
    }                       
}
