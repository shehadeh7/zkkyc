// SPDX-License-Identifier: GPL-3.0-or-later
pragma solidity ^0.8.20;

/*
 * Interface for the verifier generated specifically from
 * circuits/kycChecked.circom.
 *
 * Public signal order:
 *   signals[0] = issuerPk[0]
 *   signals[1] = issuerPk[1]
 *   signals[2] = subjectWallet
 *   signals[3] = expiry
 */
interface IKycProfessionalInvestorVerifier {
    function verifyProof(
        uint256[2] calldata a,
        uint256[2][2] calldata b,
        uint256[2] calldata c,
        uint256[4] calldata signals
    ) external view returns (bool);
}

/*
 * Application and policy checks remain separate from the
 * automatically generated Groth16 verifier.
 */
contract KycProfessionalInvestorPolicyVerifier {
    struct EligibilityRecord {
        bool eligible;
        bytes32 provider;
        uint64 expiry;
    }

    IKycProfessionalInvestorVerifier public immutable verifier;
    address public immutable regulator;

    /*
     * The host regulator controls this list.
     *
     * A provider is identified by the hash of both coordinates of its
     * BabyJubJub public key.
     */
    mapping(bytes32 => bool) public accreditedProviders;

    /*
     * The wallet address is the mapping key, so it is not duplicated
     * inside EligibilityRecord.
     */
    mapping(address => EligibilityRecord) public eligibility;

    event ProviderAccreditationUpdated(
        bytes32 indexed provider,
        bool accredited
    );

    event EligibilityGranted(
        address indexed wallet,
        bytes32 indexed provider,
        uint64 expiry
    );

    constructor(address verifier_) {
        require(
            verifier_ != address(0),
            "verifier is zero address"
        );

        verifier = IKycProfessionalInvestorVerifier(verifier_);
        regulator = msg.sender;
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

    /*
     * Read-only verification including the application policy checks.
     *
     * This follows the initial PolicyVerifier pattern, but checks only
     * values that exist in the KYC-only circuit.
     */
    function verifyProof(
        uint256[2] calldata a,
        uint256[2][2] calldata b,
        uint256[2] calldata c,
        uint256[4] calldata signals,
        address submittingWallet
    ) public view returns (bool) {
        uint256 issuerKeyX = signals[0];
        uint256 issuerKeyY = signals[1];
        uint256 subjectWallet = signals[2];
        uint256 expiry = signals[3];

        if (
            subjectWallet !=
            uint256(uint160(submittingWallet))
        ) {
            return false;
        }

        if (expiry <= block.timestamp) {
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
        uint256[4] calldata signals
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

        uint256 expiry = signals[3];

        require(
            expiry <= type(uint64).max,
            "expiry exceeds uint64"
        );

        bytes32 provider = getProviderId(
            signals[0],
            signals[1]
        );

        eligibility[msg.sender] =
            EligibilityRecord({
                eligible: true,
                provider: provider,
                expiry: uint64(expiry)
            });

        emit EligibilityGranted(
            msg.sender,
            provider,
            uint64(expiry)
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
