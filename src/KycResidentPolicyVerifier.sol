// SPDX-License-Identifier: GPL-3.0-or-later
pragma solidity ^0.8.20;

/*
 * Interface for the verifier generated from:
 * circuits/kycResident.circom
 *
 * Public signal order:
 *   signals[0] = issuerPk[0]
 *   signals[1] = issuerPk[1]
 *   signals[2] = subjectWallet
 *   signals[3] = requiredJurisdiction
 *   signals[4] = expiry
 */
interface IKycResidentVerifier {
    function verifyProof(
        uint256[2] calldata a,
        uint256[2][2] calldata b,
        uint256[2] calldata c,
        uint256[5] calldata signals
    ) external view returns (bool);
}

contract KycResidentPolicyVerifier {
    struct EligibilityRecord {
        bool eligible;
        bytes32 provider;
        uint64 expiry;
    }

    IKycResidentVerifier public immutable verifier;
    address public immutable regulator;

    /*
     * Jurisdiction required by this host policy.
     *
     * For example, ISO 3166-1 numeric code 124 represents Canada.
     */
    uint256 public immutable jurisdiction;

    /*
     * Providers are identified by the hash of the two coordinates
     * of their BabyJubJub public key.
     */
    mapping(bytes32 => bool) public accreditedProviders;

    /*
     * The wallet is the mapping key, so it is not duplicated inside
     * EligibilityRecord.
     */
    mapping(address => EligibilityRecord) public eligibility;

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
        uint256 jurisdiction_
    ) {
        require(
            verifier_ != address(0),
            "verifier is zero address"
        );

        verifier = IKycResidentVerifier(verifier_);
        regulator = msg.sender;
        jurisdiction = jurisdiction_;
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
     * Performs the application-level checks and then invokes the
     * generated Groth16 verifier.
     */
    function verifyProof(
        uint256[2] calldata a,
        uint256[2][2] calldata b,
        uint256[2] calldata c,
        uint256[5] calldata signals,
        address submittingWallet
    ) public view returns (bool) {
        uint256 issuerKeyX = signals[0];
        uint256 issuerKeyY = signals[1];
        uint256 subjectWallet = signals[2];
        uint256 requiredJurisdiction = signals[3];
        uint256 expiry = signals[4];

        if (
            subjectWallet !=
            uint256(uint160(submittingWallet))
        ) {
            return false;
        }

        if (requiredJurisdiction != jurisdiction) {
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
        uint256[5] calldata signals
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
            signals[0],
            signals[1]
        );

        uint64 expiry = uint64(signals[4]);

        eligibility[msg.sender] =
            EligibilityRecord({
                eligible: true,
                provider: provider,
                expiry: expiry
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
