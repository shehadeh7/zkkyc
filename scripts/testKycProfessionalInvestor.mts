import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { buildEddsa, buildPoseidon } from "circomlibjs";

const root = fileURLToPath(new URL("../", import.meta.url));

const circuitName = "kycProfessionalInvestor";

const buildDirectory = path.join(
    root,
    "build",
    "kyc-professional-investor",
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
        throw new Error(
            `Required file does not exist: ${filePath}`,
        );
    }
}

requireFile(wasmPath);
requireFile(snarkjsCliPath);

const eddsa = await buildEddsa();
const poseidon = await buildPoseidon();

/*
 * Fixed provider key for reproducible credential inputs.
 * Use only as a local test fixture.
 */
const providerPrivateKey = Buffer.from(
    "000102030405060708090a0b0c0d0e0f" +
        "101112131415161718191a1b1c1d1e1f",
    "hex",
);

const providerPublicKey =
    eddsa.prv2pub(providerPrivateKey);

const credential = {
    schemaId: 2n,
    subjectWallet: BigInt(
        "0x1111111111111111111111111111111111111111",
    ),
    kycChecked: 1n,
    professionalInvestor: 1n,
    expiry: 1_800_000_000n,
};

/*
 * This ordering must exactly match contentHash in
 * kycProfessionalInvestor.circom.
 */
const messageHash = poseidon([
    credential.schemaId,
    credential.subjectWallet,
    credential.kycChecked,
    credential.professionalInvestor,
    credential.expiry,
]);

const signature = eddsa.signPoseidon(
    providerPrivateKey,
    messageHash,
);

assert.equal(
    eddsa.verifyPoseidon(
        messageHash,
        signature,
        providerPublicKey,
    ),
    true,
    "Provider signature did not verify",
);

const field = eddsa.F;

const input = {
    issuerPk: [
        field.toObject(providerPublicKey[0]).toString(),
        field.toObject(providerPublicKey[1]).toString(),
    ],
    subjectWallet:
        credential.subjectWallet.toString(),
    expiry: credential.expiry.toString(),
    kycChecked: credential.kycChecked.toString(),
    professionalInvestor:
        credential.professionalInvestor.toString(),
    sigR8: [
        field.toObject(signature.R8[0]).toString(),
        field.toObject(signature.R8[1]).toString(),
    ],
    sigS: signature.S.toString(),
};

fs.writeFileSync(
    inputPath,
    JSON.stringify(input, null, 2),
);

console.log("Provider signature verified.");
console.log(`Input written to ${inputPath}`);
console.log("Calculating witness...");

const result = spawnSync(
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

if (result.error) {
    throw result.error;
}

if (result.status !== 0) {
    throw new Error(
        `Witness generation failed with status ${result.status}`,
    );
}

requireFile(witnessPath);

console.log("Witness generated successfully.");
console.log(`Witness written to ${witnessPath}`);
