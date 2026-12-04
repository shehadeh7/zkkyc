pragma circom 2.2.2;

include "../node_modules/circomlib/circuits/poseidon.circom";
include "../node_modules/circomlib/circuits/eddsaposeidon.circom";

template KycProfessionalInvestor() {
    signal input issuerPk[2];
    signal input subjectWallet;
    signal input expiry;

    signal input kycChecked;
    signal input professionalInvestor;

    signal input sigR8[2];
    signal input sigS;

    component contentHash = Poseidon(5);

    contentHash.inputs[0] <== 2;
    contentHash.inputs[1] <== subjectWallet;
    contentHash.inputs[2] <== kycChecked;
    contentHash.inputs[3] <== professionalInvestor;
    contentHash.inputs[4] <== expiry;

    component signature = EdDSAPoseidonVerifier();

    signature.enabled <== 1;
    signature.Ax <== issuerPk[0];
    signature.Ay <== issuerPk[1];
    signature.R8x <== sigR8[0];
    signature.R8y <== sigR8[1];
    signature.S <== sigS;
    signature.M <== contentHash.out;

    kycChecked === 1;
    professionalInvestor === 1;
}

component main {
    public [
        issuerPk,
        subjectWallet,
        expiry
    ]
} = KycProfessionalInvestor();
