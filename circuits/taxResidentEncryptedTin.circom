pragma circom 2.2.2;

include "../node_modules/circomlib/circuits/poseidon.circom";
include "../node_modules/circomlib/circuits/eddsaposeidon.circom";
include "../node_modules/circomlib/circuits/bitify.circom";
include "../node_modules/circomlib/circuits/comparators.circom";
include "../vendor/zk-certificates/circuits/encryptionProof.circom";

template TaxResidentEncryptedTin() {
    // Public inputs.
    signal input issuerPk[2];
    signal input subjectWallet;
    signal input requiredJurisdiction;
    signal input taxAuthorityPk[2];
    signal input expiry;

    // Private credential attributes.
    signal input kycChecked;
    signal input taxResidenceJurisdiction;
    signal input tinEncoded;
    signal input tinLength;

    // Private provider signature.
    signal input sigR8[2];
    signal input sigS;

    // Private ephemeral key used to encrypt the TIN.
    signal input encryptionPrivateKey;

    // Public encryption package.
    signal output senderPubKey[2];
    signal output encryptedTin[2];

    // Regulatory predicates.
    kycChecked === 1;
    taxResidenceJurisdiction === requiredJurisdiction;

    /*
     * Validate the reversible TIN encoding:
     *
     * - 1 to 31 bytes;
     * - printable ASCII;
     * - unused bytes must be zero.
     *
     * The encoding treats the TIN as a string, preserving leading zeros.
     */
    component tinBits = Num2Bits(248);
    tinBits.in <== tinEncoded;

    component lengthBits = Num2Bits(5);
    lengthBits.in <== tinLength;

    component emptyTin = IsZero();
    emptyTin.in <== tinLength;
    emptyTin.out === 0;

    signal tinBytes[31];

    component usedByte[31];
    component lowerAscii[31];
    component upperAscii[31];

    for (var k = 0; k < 31; k++) {
        var byteValue = 0;

        for (var b = 0; b < 8; b++) {
            byteValue +=
                tinBits.out[8 * k + b] * (1 << b);
        }

        tinBytes[k] <== byteValue;

        // usedByte is 1 when k < tinLength.
        usedByte[k] = LessThan(5);
        usedByte[k].in[0] <== k;
        usedByte[k].in[1] <== tinLength;

        // All bytes after tinLength must be zero.
        tinBytes[k] *
            (1 - usedByte[k].out) === 0;

        // Every used byte must satisfy 32 <= byte < 127.
        lowerAscii[k] = GreaterEqThan(8);
        lowerAscii[k].in[0] <== tinBytes[k];
        lowerAscii[k].in[1] <== 32;

        upperAscii[k] = LessThan(8);
        upperAscii[k].in[0] <== tinBytes[k];
        upperAscii[k].in[1] <== 127;

        usedByte[k].out *
            (1 - lowerAscii[k].out) === 0;

        usedByte[k].out *
            (1 - upperAscii[k].out) === 0;
    }

    /*
     * Provider-signed credential:
     *
     *   schema ID,
     *   subject wallet,
     *   KYC status,
     *   tax-residence jurisdiction,
     *   encoded TIN,
     *   TIN length,
     *   expiry.
     */
    component contentHash = Poseidon(7);

    contentHash.inputs[0] <== 4;
    contentHash.inputs[1] <== subjectWallet;
    contentHash.inputs[2] <== kycChecked;
    contentHash.inputs[3] <== taxResidenceJurisdiction;
    contentHash.inputs[4] <== tinEncoded;
    contentHash.inputs[5] <== tinLength;
    contentHash.inputs[6] <== expiry;

    component signature = EdDSAPoseidonVerifier();

    signature.enabled <== 1;
    signature.Ax <== issuerPk[0];
    signature.Ay <== issuerPk[1];
    signature.R8x <== sigR8[0];
    signature.R8y <== sigR8[1];
    signature.S <== sigS;
    signature.M <== contentHash.out;

    /*
     * Galactica EncryptionProof:
     *
     * msg[0] = packed TIN;
     * msg[1] = TIN length.
     */
    component encryption = EncryptionProof();

    encryption.senderPrivKey <==
        encryptionPrivateKey;

    encryption.receiverPubKey[0] <==
        taxAuthorityPk[0];

    encryption.receiverPubKey[1] <==
        taxAuthorityPk[1];

    encryption.msg[0] <== tinEncoded;
    encryption.msg[1] <== tinLength;

    for (var j = 0; j < 2; j++) {
        senderPubKey[j] <==
            encryption.senderPubKey[j];

        encryptedTin[j] <==
            encryption.encryptedMsg[j];
    }
}

component main {
    public [
        issuerPk,
        subjectWallet,
        requiredJurisdiction,
        taxAuthorityPk,
        expiry
    ]
} = TaxResidentEncryptedTin();
