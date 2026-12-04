import fs from "node:fs";
import path from "node:path";
import {
    createHash,
    randomBytes,
} from "node:crypto";
import { spawnSync } from "node:child_process";
import { performance } from "node:perf_hooks";
import { fileURLToPath } from "node:url";

const root = fileURLToPath(
    new URL("../", import.meta.url),
);

const circuitName = "kycProfessionalInvestor";

const sourcePath = path.join(
    root,
    "circuits",
    `${circuitName}.circom`,
);

const buildDirectory = path.join(
    root,
    "build",
    "kyc-professional-investor",
);

const r1csPath = path.join(
    buildDirectory,
    `${circuitName}.r1cs`,
);

const wasmPath = path.join(
    buildDirectory,
    `${circuitName}_js`,
    `${circuitName}.wasm`,
);

const finalZkeyPath = path.join(
    buildDirectory,
    `${circuitName}.zkey`,
);

const initialZkeyPath = path.join(
    buildDirectory,
    `${circuitName}_initial.zkey`,
);

const verificationKeyPath = path.join(
    buildDirectory,
    "verification_key.json",
);

const verifierPath = path.join(
    buildDirectory,
    "Groth16Verifier.sol",
);

const metricsPath = path.join(
    buildDirectory,
    "setup_metrics.json",
);

const circomCliPath = path.join(
    root,
    "node_modules",
    "circom2",
    "cli.js",
);

const snarkjsCliPath = path.join(
    root,
    "node_modules",
    "snarkjs",
    "cli.js",
);

const ptauPath = path.join(
    root,
    "build",
    "powersOfTau28_hez_final_15.ptau",
);

const ptauUrl =
    "https://storage.googleapis.com/zkevm/ptau/" +
    "powersOfTau28_hez_final_15.ptau";

fs.mkdirSync(buildDirectory, {
    recursive: true,
});

function requireFile(filePath) {
    if (!fs.existsSync(filePath)) {
        throw new Error(
            `Required file does not exist: ${filePath}`,
        );
    }
}

requireFile(sourcePath);
requireFile(circomCliPath);
requireFile(snarkjsCliPath);

/*
 * Include the circuit and package lock in the fingerprint.
 *
 * The package lock captures the pinned circomlib version containing
 * the Poseidon and EdDSA-Poseidon components imported by this circuit.
 */
const sources = [
    sourcePath,
    path.join(root, "package-lock.json"),
];

const hash = createHash("sha256");

for (const source of sources.sort()) {
    requireFile(source);

    hash.update(
        path.relative(root, source),
    );

    hash.update(
        fs.readFileSync(source),
    );
}

const sourceFingerprint = hash.digest("hex");

const expectedOutputs = [
    r1csPath,
    wasmPath,
    finalZkeyPath,
    verificationKeyPath,
    verifierPath,
];

if (fs.existsSync(metricsPath)) {
    const existingMetrics = JSON.parse(
        fs.readFileSync(metricsPath, "utf8"),
    );

    const setupIsCurrent =
        existingMetrics.source_sha256 ===
            sourceFingerprint &&
        expectedOutputs.every((filePath) =>
            fs.existsSync(filePath),
        );

    if (setupIsCurrent) {
        console.log(
            "KYC-professional-investor setup is current; " +
            "reusing the existing circuit keys and verifier.",
        );

        process.exit(0);
    }
}

function runNodeCommand(label, args) {
    const logPath = path.join(
        buildDirectory,
        `${label}.log`,
    );

    const log = fs.openSync(logPath, "w");
    const start = performance.now();

    console.log(`${label}...`);

    const result = spawnSync(
        process.execPath,
        args,
        {
            cwd: root,
            stdio: [
                "ignore",
                log,
                log,
            ],
        },
    );

    fs.closeSync(log);

    if (result.error) {
        throw result.error;
    }

    if (result.status !== 0) {
        throw new Error(
            `${label} failed. See ${logPath}`,
        );
    }

    return performance.now() - start;
}

const timings = {};

/*
 * Compile the circuit again so that the R1CS, WASM and proving key
 * are guaranteed to correspond to the same source fingerprint.
 */
timings.circuit_compile_ms = runNodeCommand(
    "compile",
    [
        circomCliPath,
        sourcePath,
        "--r1cs",
        "--wasm",
        "--sym",
        "--inspect",
        "-o",
        buildDirectory,
    ],
);

let phase1Source = "cached public parameters";

if (!fs.existsSync(ptauPath)) {
    console.log(
        "Downloading public phase-one parameters " +
        "(power 15, about 36 MiB)...",
    );

    const temporaryPtauPath = `${ptauPath}.download`;

    const downloadResult = spawnSync(
        "curl",
        [
            "--fail",
            "--location",
            "--retry",
            "2",
            "--silent",
            "--show-error",
            "--output",
            temporaryPtauPath,
            ptauUrl,
        ],
        {
            cwd: root,
            stdio: "inherit",
        },
    );

    if (
        !downloadResult.error &&
        downloadResult.status === 0
    ) {
        fs.renameSync(
            temporaryPtauPath,
            ptauPath,
        );

        phase1Source = ptauUrl;
    } else {
        fs.rmSync(
            temporaryPtauPath,
            { force: true },
        );

        console.log(
            "Public parameter download unavailable; " +
            "generating local demonstration parameters.",
        );

        phase1Source =
            "locally generated power-15 demonstration " +
            "parameters; not a production ceremony";

        const phase1InitialPath = path.join(
            buildDirectory,
            "pot15_0.ptau",
        );

        const phase1ContributionPath = path.join(
            buildDirectory,
            "pot15_1.ptau",
        );

        timings.phase1_new_ms = runNodeCommand(
            "phase1_new",
            [
                snarkjsCliPath,
                "powersoftau",
                "new",
                "bn128",
                "15",
                phase1InitialPath,
            ],
        );

        timings.phase1_contribution_ms =
            runNodeCommand(
                "phase1_contribution",
                [
                    snarkjsCliPath,
                    "powersoftau",
                    "contribute",
                    phase1InitialPath,
                    phase1ContributionPath,
                    "--name=KYC checked local phase 1",
                    `-e=${randomBytes(64).toString("hex")}`,
                ],
            );

        timings.phase1_prepare_ms = runNodeCommand(
            "phase1_prepare",
            [
                snarkjsCliPath,
                "powersoftau",
                "prepare",
                "phase2",
                phase1ContributionPath,
                ptauPath,
            ],
        );

        fs.rmSync(
            phase1InitialPath,
            { force: true },
        );

        fs.rmSync(
            phase1ContributionPath,
            { force: true },
        );
    }
}

timings.groth16_setup_ms = runNodeCommand(
    "groth16_setup",
    [
        snarkjsCliPath,
        "groth16",
        "setup",
        r1csPath,
        ptauPath,
        initialZkeyPath,
    ],
);

timings.phase2_contribution_ms =
    runNodeCommand(
        "phase2_contribution",
        [
            snarkjsCliPath,
            "zkey",
            "contribute",
            initialZkeyPath,
            finalZkeyPath,
            "--name=KYC professional investor local benchmark contribution",
            `-e=${randomBytes(64).toString("hex")}`,
        ],
    );

runNodeCommand(
    "verification_key",
    [
        snarkjsCliPath,
        "zkey",
        "export",
        "verificationkey",
        finalZkeyPath,
        verificationKeyPath,
    ],
);

runNodeCommand(
    "solidity_verifier",
    [
        snarkjsCliPath,
        "zkey",
        "export",
        "solidityverifier",
        finalZkeyPath,
        verifierPath,
    ],
);

fs.writeFileSync(
    metricsPath,
    JSON.stringify(
        {
            circuit: circuitName,
            source_sha256: sourceFingerprint,
            setup_kind:
                "local demonstration Groth16 phase 2",
            phase1_source: phase1Source,
            attempted_public_ptau_url: ptauUrl,
            timings,
            note:
                "Setup timings are excluded from " +
                "per-proof benchmark timings.",
        },
        null,
        2,
    ),
);

fs.rmSync(
    initialZkeyPath,
    { force: true },
);

console.log("");
console.log("KYC-professional-investor setup complete.");
console.log(`Proving key: ${finalZkeyPath}`);
console.log(`Verification key: ${verificationKeyPath}`);
console.log(`Solidity verifier: ${verifierPath}`);
console.log(`Setup metrics: ${metricsPath}`);
