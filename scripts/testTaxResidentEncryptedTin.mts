import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import createBlakeHash from "blake-hash";
import {
    buildBabyjub,
    buildEddsa,
    buildPoseidon,
} from "circomlibjs";
import { Scalar, utils } from "ffjavascript";

const root = fileURLToPath(
    new URL("../", import.meta.url),
);

const circuitName = "taxResidentEncryptedTin";

const buildDirectory = path.join(
    root,
    "build",
    "tax-resident-encrypted-tin",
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

function fieldToString(
    field: any,
    value: any,
): string {
    return field.toObject(value).toString();
}

/*
 * Convert a 32-byte private-key seed to the BabyJub scalar format
 * used by Galactica's encryption circuits.
 */
function formatPrivKeyForBabyJub(
    privateKey: Buffer,
    eddsaInstance: any,
): bigint {
    if (privateKey.length !== 32) {
        throw new Error(
            "BabyJub private-key seed must be exactly 32 bytes",
        );
    }

    const privateKeyHash = createBlakeHash("blake512")
        .update(privateKey)
        .digest();

    const pruned = eddsaInstance.pruneBuffer(
        privateKeyHash.subarray(0, 32),
    );

    return Scalar.shr(
        utils.leBuff2int(pruned),
        3,
    );
}

/*
 * Pack the TIN in the little-endian byte order expected by:
 *
 *     tinBits.out[8 * byteIndex + bitIndex]
 *
 * This treats the TIN as a string, so leading zero characters are
 * preserved.
 */
function packTin(tin: string): {
    encoded: bigint;
    length: bigint;
} {
    const bytes = Buffer.from(tin, "utf8");

    if (bytes.length === 0 || bytes.length > 31) {
        throw new Error(
            "TIN must contain between 1 and 31 bytes",
        );
    }

    for (const byte of bytes) {
        if (byte < 32 || byte >= 127) {
            throw new Error(
                "TIN must contain printable ASCII characters only",
            );
        }
    }

    let encoded = 0n;

    for (
        let byteIndex = 0;
        byteIndex < bytes.length;
        byteIndex++
    ) {
        encoded |=
            BigInt(bytes[byteIndex]) <<
            BigInt(8 * byteIndex);
    }

    return {
        encoded,
        length: BigInt(bytes.length),
    };
}

requireFile(wasmPath);
requireFile(snarkjsCliPath);

console.log(
    "Building EdDSA, Poseidon, and BabyJub components...",
);

const eddsa = await buildEddsa();
const poseidon = await buildPoseidon();
const babyJub = await buildBabyjub();

/*
 * Fixed provider seed for a reproducible local fixture.
 * This is not a production provider key.
 */
const providerPrivateKey = Buffer.from(
    "000102030405060708090a0b0c0d0e0f" +
        "101112131415161718191a1b1c1d1e1f",
    "hex",
);

/*
 * Fixed tax-authority seed for a reproducible local fixture.
 * This is not a production tax-authority key.
 */
const taxAuthorityPrivateKey = Buffer.from(
    "202122232425262728292a2b2c2d2e2f" +
        "303132333435363738393a3b3c3d3e3f",
    "hex",
);

const providerPublicKey =
    eddsa.prv2pub(providerPrivateKey);

/*
 * Derive the tax authority's BabyJub public key using the same
 * private-seed formatting used by Galactica's key-management code.
 */
const taxAuthorityScalar =
    formatPrivKeyForBabyJub(
        taxAuthorityPrivateKey,
        eddsa,
    );

const taxAuthorityPublicKey =
    babyJub.mulPointEscalar(
        babyJub.Base8,
        taxAuthorityScalar,
    );

/*
 * Fixed ephemeral encryption scalar for a reproducible local fixture.
 *
 * It is private circuit input and must be nonzero.
 */
const encryptionPrivateKey = 123456789n;

/*
 * A string TIN is used so that its leading zero is preserved.
 */
const tin = packTin("0123456789");

const credential = {
    schemaId: 4n,

    subjectWallet: BigInt(
        "0x1111111111111111111111111111111111111111",
    ),

    kycChecked: 1n,
    taxResidenceJurisdiction: 124n,
    tinEncoded: tin.encoded,
    tinLength: tin.length,
    expiry: 1_800_000_000n,
};

/*
 * ISO 3166-1 numeric code 124 represents Canada.
 */
const requiredJurisdiction = 124n;

/*
 * This ordering must exactly match contentHash in:
 *
 * circuits/taxResidentEncryptedTin.circom
 *
 *     schema ID,
 *     subject wallet,
 *     KYC flag,
 *     tax-residence jurisdiction,
 *     encoded TIN,
 *     TIN length,
 *     expiry.
 */
const messageHash = poseidon([
    credential.schemaId,
    credential.subjectWallet,
    credential.kycChecked,
    credential.taxResidenceJurisdiction,
    credential.tinEncoded,
    credential.tinLength,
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
    /*
     * Public circuit inputs.
     */
    issuerPk: [
        fieldToString(
            field,
            providerPublicKey[0],
        ),
        fieldToString(
            field,
            providerPublicKey[1],
        ),
    ],

    subjectWallet:
        credential.subjectWallet.toString(),

    requiredJurisdiction:
        requiredJurisdiction.toString(),

    taxAuthorityPk: [
        fieldToString(
            babyJub.F,
            taxAuthorityPublicKey[0],
        ),
        fieldToString(
            babyJub.F,
            taxAuthorityPublicKey[1],
        ),
    ],

    expiry:
        credential.expiry.toString(),

    /*
     * Private credential inputs.
     */
    kycChecked:
        credential.kycChecked.toString(),

    taxResidenceJurisdiction:
        credential.taxResidenceJurisdiction.toString(),

    tinEncoded:
        credential.tinEncoded.toString(),

    tinLength:
        credential.tinLength.toString(),

    /*
     * Private provider signature.
     */
    sigR8: [
        fieldToString(
            field,
            signature.R8[0],
        ),
        fieldToString(
            field,
            signature.R8[1],
        ),
    ],

    sigS:
        signature.S.toString(),

    /*
     * Private ephemeral encryption scalar.
     */
    encryptionPrivateKey:
        encryptionPrivateKey.toString(),
};

fs.mkdirSync(
    buildDirectory,
    {
        recursive: true,
    },
);

fs.writeFileSync(
    inputPath,
    JSON.stringify(input, null, 2),
);

console.log("Provider signature verified.");
console.log(
    `Required jurisdiction: ${requiredJurisdiction}`,
);
console.log(`TIN length: ${credential.tinLength}`);
console.log(`Input written to ${inputPath}`);
console.log("Calculating witness...");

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
        `Witness generation failed with status ` +
            `${witnessResult.status}`,
    );
}

requireFile(witnessPath);

console.log("Witness generated successfully.");
console.log(`Witness written to ${witnessPath}`);
