pragma circom 2.2.2;

include "../node_modules/circomlib/circuits/poseidon.circom";
include "../node_modules/circomlib/circuits/eddsaposeidon.circom";

template KycResident() {
    // Public inputs
    signal input issuerPk[2];
    signal input subjectWallet;
    signal input requiredJurisdiction;
    signal input expiry;

    // Private credential attributes
    signal input kycChecked;
    signal input residenceJurisdiction;

    // Private provider signature
    signal input sigR8[2];
    signal input sigS;

    /*
     * Provider-signed credential:
     *   schema ID,
     *   subject wallet,
     *   KYC status,
     *   residence jurisdiction,
     *   expiry.
     */
    component contentHash = Poseidon(5);

    contentHash.inputs[0] <== 3;
    contentHash.inputs[1] <== subjectWallet;
    contentHash.inputs[2] <== kycChecked;
    contentHash.inputs[3] <== residenceJurisdiction;
    contentHash.inputs[4] <== expiry;

    component signature = EdDSAPoseidonVerifier();

    signature.enabled <== 1;
    signature.Ax <== issuerPk[0];
    signature.Ay <== issuerPk[1];
    signature.R8x <== sigR8[0];
    signature.R8y <== sigR8[1];
    signature.S <== sigS;
    signature.M <== contentHash.out;

    // Regulatory predicates
    kycChecked === 1;
    residenceJurisdiction === requiredJurisdiction;
}

component main {
    public [
        issuerPk,
        subjectWallet,
        requiredJurisdiction,
        expiry
    ]
} = KycResident();
