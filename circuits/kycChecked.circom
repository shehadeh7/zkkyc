pragma circom 2.2.2;

include "../node_modules/circomlib/circuits/poseidon.circom";
include "../node_modules/circomlib/circuits/eddsaposeidon.circom";

template KycChecked() {
    // Public inputs
    signal input issuerPk[2];
    signal input subjectWallet;
    signal input expiry;

    // Private credential attribute
    signal input kycChecked;

    // Private provider signature
    signal input sigR8[2];
    signal input sigS;

    /*
     * The provider signs:
     *   schema identifier,
     *   subject wallet,
     *   KYC status,
     *   expiry.
     */
    component contentHash = Poseidon(4);

    contentHash.inputs[0] <== 1; // KYC credential schema ID
    contentHash.inputs[1] <== subjectWallet;
    contentHash.inputs[2] <== kycChecked;
    contentHash.inputs[3] <== expiry;

    component signature = EdDSAPoseidonVerifier();

    signature.enabled <== 1;
    signature.Ax <== issuerPk[0];
    signature.Ay <== issuerPk[1];
    signature.R8x <== sigR8[0];
    signature.R8y <== sigR8[1];
    signature.S <== sigS;
    signature.M <== contentHash.out;

    // Regulatory predicate
    kycChecked === 1;
}

component main {
    public [
        issuerPk,
        subjectWallet,
        expiry
    ]
} = KycChecked();
