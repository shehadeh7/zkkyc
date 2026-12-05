// SPDX-License-Identifier: GPL-3.0-or-later
pragma solidity ^0.8.20;

/*
 * Interface for the verifier generated from:
 * circuits/taxResidentEncryptedTin.circom
 *
 * Public signal order:
 *   signals[0]  = senderPubKey[0]
 *   signals[1]  = senderPubKey[1]
 *   signals[2]  = encryptedTin[0]
 *   signals[3]  = encryptedTin[1]
 *   signals[4]  = issuerPk[0]
 *   signals[5]  = issuerPk[1]
 *   signals[6]  = subjectWallet
 *   signals[7]  = requiredJurisdiction
 *   signals[8]  = taxAuthorityPk[0]
 *   signals[9]  = taxAuthorityPk[1]
 *   signals[10] = expiry
 */
interface ITaxResidentEncryptedTinVerifier {
    function verifyProof(
        uint256[2] calldata a,
        uint256[2][2] calldata b,
        uint256[2] calldata c,
        uint256[11] calldata signals
    ) external view returns (bool);
}

contract TaxResidentEncryptedTinPolicyVerifier {
    struct EligibilityRecord {
        bool eligible;
        bytes32 provider;
        uint64 expiry;
    }

    /*
     * The sender public key is part of the encrypted-TIN package.
     * The tax authority needs it to derive the ECDH shared key.
     */
    struct EncryptedTin {
        uint256 senderKeyX;
        uint256 senderKeyY;
        uint256 ciphertext0;
        uint256 ciphertext1;
    }

    ITaxResidentEncryptedTinVerifier public immutable verifier;
    address public immutable regulator;

    uint256 public immutable jurisdiction;
    uint256 public immutable taxAuthorityKeyX;
    uint256 public immutable taxAuthorityKeyY;

    mapping(bytes32 => bool) public accreditedProviders;
    mapping(address => EligibilityRecord) public eligibility;
    mapping(address => EncryptedTin) public encryptedTins;

    event ProviderAccreditationUpdated(
        bytes32 indexed provider,
        bool accredited
    );

    event EligibilityGranted(
        address indexed wallet,
        bytes32 indexed provider,
        uint64 expiry,
        uint256 jurisdiction
    );

    constructor(
        address verifier_,
        uint256 jurisdiction_,
        uint256 taxAuthorityKeyX_,
        uint256 taxAuthorityKeyY_
    ) {
        require(
            verifier_ != address(0),
            "verifier is zero address"
        );

        verifier =
            ITaxResidentEncryptedTinVerifier(verifier_);

        regulator = msg.sender;
        jurisdiction = jurisdiction_;
        taxAuthorityKeyX = taxAuthorityKeyX_;
        taxAuthorityKeyY = taxAuthorityKeyY_;
    }

    modifier onlyRegulator() {
        require(
            msg.sender == regulator,
            "caller is not regulator"
        );
        _;
    }

    function getProviderId(
        uint256 issuerKeyX,
        uint256 issuerKeyY
    ) public pure returns (bytes32) {
        return keccak256(
            abi.encode(
                issuerKeyX,
                issuerKeyY
            )
        );
    }

    function setProviderAccreditation(
        uint256 issuerKeyX,
        uint256 issuerKeyY,
        bool accredited
    ) external onlyRegulator {
        bytes32 provider = getProviderId(
            issuerKeyX,
            issuerKeyY
        );

        accreditedProviders[provider] = accredited;

        emit ProviderAccreditationUpdated(
            provider,
            accredited
        );
    }

    function verifyProof(
        uint256[2] calldata a,
        uint256[2][2] calldata b,
        uint256[2] calldata c,
        uint256[11] calldata signals,
        address submittingWallet
    ) public view returns (bool) {
        uint256 issuerKeyX = signals[4];
        uint256 issuerKeyY = signals[5];
        uint256 subjectWallet = signals[6];
        uint256 requiredJurisdiction = signals[7];
        uint256 proofTaxAuthorityKeyX = signals[8];
        uint256 proofTaxAuthorityKeyY = signals[9];
        uint256 expiry = signals[10];

        if (
            subjectWallet !=
            uint256(uint160(submittingWallet))
        ) {
            return false;
        }

        if (requiredJurisdiction != jurisdiction) {
            return false;
        }

        if (
            proofTaxAuthorityKeyX !=
                taxAuthorityKeyX ||
            proofTaxAuthorityKeyY !=
                taxAuthorityKeyY
        ) {
            return false;
        }

        if (expiry <= block.timestamp) {
            return false;
        }

        if (expiry > type(uint64).max) {
            return false;
        }

        bytes32 provider = getProviderId(
            issuerKeyX,
            issuerKeyY
        );

        if (!accreditedProviders[provider]) {
            return false;
        }

        return verifier.verifyProof(
            a,
            b,
            c,
            signals
        );
    }

    function enroll(
        uint256[2] calldata a,
        uint256[2][2] calldata b,
        uint256[2] calldata c,
        uint256[11] calldata signals
    ) external {
        require(
            verifyProof(
                a,
                b,
                c,
                signals,
                msg.sender
            ),
            "invalid proof or policy"
        );

        bytes32 provider = getProviderId(
            signals[4],
            signals[5]
        );

        uint64 expiry = uint64(signals[10]);

        eligibility[msg.sender] =
            EligibilityRecord({
                eligible: true,
                provider: provider,
                expiry: expiry
            });

        encryptedTins[msg.sender] =
            EncryptedTin({
                senderKeyX: signals[0],
                senderKeyY: signals[1],
                ciphertext0: signals[2],
                ciphertext1: signals[3]
            });

        emit EligibilityGranted(
            msg.sender,
            provider,
            expiry,
            jurisdiction
        );
    }

    function isEligible(
        address wallet
    ) external view returns (bool) {
        EligibilityRecord storage record =
            eligibility[wallet];

        return record.eligible
            && block.timestamp < record.expiry;
    }
}
