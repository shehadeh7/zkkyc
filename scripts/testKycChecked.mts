import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { buildEddsa, buildPoseidon } from "circomlibjs";

const root = fileURLToPath(new URL("../", import.meta.url));

/*
 * This must match the generated artifact names.
 *
 * For:
 *   circuits/kycChecked.circom
 *
 * Circom normally generates:
 *   kycChecked.r1cs
 *   kycChecked_js/kycChecked.wasm
 */
const circuitName = "kycChecked";

const buildDirectory = path.join(
    root,
    "build",
    "kyc-checked",
);

const wasmPath = path.join(
    buildDirectory,
    `${circuitName}_js`,
    `${circuitName}.wasm`,
);

const inputPath = path.join(
    buildDirectory,
    "valid-input.json",
);

const witnessPath = path.join(
    buildDirectory,
    "valid-witness.wtns",
);

const snarkjsCliPath = path.join(
    root,
    "node_modules",
    "snarkjs",
    "cli.js",
);

function requireFile(filePath: string): void {
    if (!fs.existsSync(filePath)) {
        throw new Error(`Required file does not exist: ${filePath}`);
    }
}

requireFile(wasmPath);
requireFile(snarkjsCliPath);

console.log("Building BabyJubJub EdDSA and Poseidon...");

const eddsa = await buildEddsa();
const poseidon = await buildPoseidon();

/*
 * Generate a demonstration provider key.
 *
 * For this witness test, generating a fresh provider key on every run
 * is fine. Later benchmarks should use a fixed fixture so that every run
 * uses identical inputs.
 */
const providerPrivateKey = randomBytes(32);
const providerPublicKey = eddsa.prv2pub(providerPrivateKey);

/*
 * Credential fields expected by kycChecked.circom.
 *
 * schemaId must match contentHash.inputs[0] in the circuit.
 * The subject wallet is encoded as the integer value of the address.
 */
const credential = {
    schemaId: 1n,
    subjectWallet: BigInt(
        "0x1111111111111111111111111111111111111111",
    ),
    kycChecked: 1n,
    expiry: 1_800_000_000n,
};

/*
 * This field order must exactly match the circuit:
 *
 * contentHash.inputs[0] <== 1;
 * contentHash.inputs[1] <== subjectWallet;
 * contentHash.inputs[2] <== kycChecked;
 * contentHash.inputs[3] <== expiry;
 */
const messageHash = poseidon([
    credential.schemaId,
    credential.subjectWallet,
    credential.kycChecked,
    credential.expiry,
]);

const signature = eddsa.signPoseidon(
    providerPrivateKey,
    messageHash,
);

const signatureIsValid = eddsa.verifyPoseidon(
    messageHash,
    signature,
    providerPublicKey,
);

assert.equal(
    signatureIsValid,
    true,
    "The provider signature did not verify in JavaScript",
);

/*
 * circomlibjs represents curve coordinates as field elements.
 * Convert them to ordinary decimal strings for the Circom input JSON.
 */
const field = eddsa.F;

const input = {
    issuerPk: [
        field.toObject(providerPublicKey[0]).toString(),
        field.toObject(providerPublicKey[1]).toString(),
    ],
    subjectWallet: credential.subjectWallet.toString(),
    expiry: credential.expiry.toString(),
    kycChecked: credential.kycChecked.toString(),
    sigR8: [
        field.toObject(signature.R8[0]).toString(),
        field.toObject(signature.R8[1]).toString(),
    ],
    sigS: signature.S.toString(),
};

fs.mkdirSync(buildDirectory, {
    recursive: true,
});

fs.writeFileSync(
    inputPath,
    JSON.stringify(input, null, 2),
);

console.log("Provider signature verified in JavaScript.");
console.log(`Circuit input written to ${inputPath}`);
console.log("Calculating witness with snarkjs...");

const witnessResult = spawnSync(
    process.execPath,
    [
        snarkjsCliPath,
        "wtns",
        "calculate",
        wasmPath,
        inputPath,
        witnessPath,
    ],
    {
        cwd: root,
        stdio: "inherit",
    },
);

if (witnessResult.error) {
    throw witnessResult.error;
}

if (witnessResult.status !== 0) {
    throw new Error(
        `Witness generation failed with status ${witnessResult.status}`,
    );
}

requireFile(witnessPath);

console.log("Witness generated successfully.");
console.log(`Witness written to ${witnessPath}`);
