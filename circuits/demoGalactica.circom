pragma circom 2.2.2;

include "../node_modules/circomlib/circuits/eddsaposeidon.circom";
include "../vendor/zk-certificates/circuits/encryptionProof.circom";
include "../vendor/zk-certificates/circuits/setOperations.circom";

// Custom composition; the imported encryption and membership circuits are
// unmodified Galactica components. Every predicate uses the same private fields.
template DemoGalactica() {
    signal input issuerPk[2];
    signal input taxAuthorityPk[2];
    signal input allowedTaxResidences[3];
    signal input nonce;

    signal input tinEncoded;
    signal input tinLength;
    signal input kycChecked;
    signal input professionalInvestor;
    signal input taxResidence;
    signal input sigR8[2];
    signal input sigS;
    signal input encryptionPrivateKey;

    signal output senderPubKey[2];
    signal output encryptedMsg[2];
    signal output nonceBinding;

    // The signed boolean must specifically attest that KYC was checked.
    kycChecked === 1;

    // Professional-investor status must also be asserted by the signed credential.
    professionalInvestor === 1;

    // Reversible TIN encoding: 1..31 printable ASCII bytes, packed big-endian.
    // Numeric-looking TINs remain strings, preserving leading zero characters.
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
            byteValue += tinBits.out[8*k+b] * (1 << b);
        }
        tinBytes[k] <== byteValue;
        usedByte[k] = LessThan(5);
        usedByte[k].in[0] <== k;
        usedByte[k].in[1] <== tinLength;
        tinBytes[k] * (1-usedByte[k].out) === 0;
        lowerAscii[k] = GreaterEqThan(8);
        lowerAscii[k].in[0] <== tinBytes[k];
        lowerAscii[k].in[1] <== 32;
        upperAscii[k] = LessThan(8);
        upperAscii[k].in[0] <== tinBytes[k];
        upperAscii[k].in[1] <== 127;
        usedByte[k].out * (1-lowerAscii[k].out) === 0;
        usedByte[k].out * (1-upperAscii[k].out) === 0;
    }

    // Schema/domain tag 3 identifies the four-attribute credential.
    component contentHash = Poseidon(6);
    contentHash.inputs[0] <== 3;
    contentHash.inputs[1] <== kycChecked;
    contentHash.inputs[2] <== professionalInvestor;
    contentHash.inputs[3] <== taxResidence;
    contentHash.inputs[4] <== tinEncoded;
    contentHash.inputs[5] <== tinLength;

    component signature = EdDSAPoseidonVerifier();
    signature.enabled <== 1;
    signature.Ax <== issuerPk[0];
    signature.Ay <== issuerPk[1];
    signature.R8x <== sigR8[0];
    signature.R8y <== sigR8[1];
    signature.S <== sigS;
    signature.M <== contentHash.out;

    component membership = Inclusion(3);
    membership.value <== taxResidence;
    for (var i = 0; i < 3; i++) {
        membership.list[i] <== allowedTaxResidences[i];
    }
    membership.valid === 1;
    // Do not allow duplicate entries, which would alter Inclusion's count.
    component duplicate[3];
    duplicate[0] = IsEqual();
    duplicate[0].in[0] <== allowedTaxResidences[0];
    duplicate[0].in[1] <== allowedTaxResidences[1];
    duplicate[0].out === 0;
    duplicate[1] = IsEqual();
    duplicate[1].in[0] <== allowedTaxResidences[0];
    duplicate[1].in[1] <== allowedTaxResidences[2];
    duplicate[1].out === 0;
    duplicate[2] = IsEqual();
    duplicate[2].in[0] <== allowedTaxResidences[1];
    duplicate[2].in[1] <== allowedTaxResidences[2];
    duplicate[2].out === 0;

    component encryption = EncryptionProof();
    encryption.senderPrivKey <== encryptionPrivateKey;
    encryption.receiverPubKey[0] <== taxAuthorityPk[0];
    encryption.receiverPubKey[1] <== taxAuthorityPk[1];
    encryption.msg[0] <== tinEncoded;
    encryption.msg[1] <== tinLength;
    for (var j = 0; j < 2; j++) {
        senderPubKey[j] <== encryption.senderPubKey[j];
        encryptedMsg[j] <== encryption.encryptedMsg[j];
    }

    component binding = Poseidon(3);
    binding.inputs[0] <== nonce;
    binding.inputs[1] <== encryptedMsg[0];
    binding.inputs[2] <== encryptedMsg[1];
    nonceBinding <== binding.out;
}

component main {public [issuerPk, taxAuthorityPk, allowedTaxResidences, nonce]} = DemoGalactica();
