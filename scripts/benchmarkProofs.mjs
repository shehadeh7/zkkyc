import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { performance } from "node:perf_hooks";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { Interface } from "ethers";

const root = fileURLToPath(
    new URL("../", import.meta.url),
);

const snarkjsCliPath = path.join(
    root,
    "node_modules",
    "snarkjs",
    "cli.js",
);

const warmupRuns = 5;
const measuredRuns = 30;

const circuits = [
    {
        name: "KYC-checked",
        buildDirectory: "kyc-checked",
        circuitName: "kycChecked",
        publicSignalCount: 4,
    },
    {
        name: "KYC + professional investor",
        buildDirectory: "kyc-professional-investor",
        circuitName: "kycProfessionalInvestor",
        publicSignalCount: 4,
    },
    {
        name: "KYC + residence",
        buildDirectory: "kyc-resident",
        circuitName: "kycResident",
        publicSignalCount: 5,
    },
    {
        name: "KYC + tax residence + encrypted TIN",
        buildDirectory: "tax-resident-encrypted-tin",
        circuitName: "taxResidentEncryptedTin",
        publicSignalCount: 11,
    },
];

function requireFile(filePath) {
    if (!fs.existsSync(filePath)) {
        throw new Error(
            `Required file does not exist: ${filePath}`,
        );
    }
}

function percentile(sortedValues, percentileValue) {
    if (sortedValues.length === 0) {
        throw new Error(
            "Cannot calculate a percentile for an empty array",
        );
    }

    const index =
        (percentileValue / 100) *
        (sortedValues.length - 1);

    const lowerIndex = Math.floor(index);
    const upperIndex = Math.ceil(index);

    if (lowerIndex === upperIndex) {
        return sortedValues[lowerIndex];
    }

    const fraction = index - lowerIndex;

    return (
        sortedValues[lowerIndex] +
        fraction *
            (
                sortedValues[upperIndex] -
                sortedValues[lowerIndex]
            )
    );
}

function calculateStatistics(values) {
    const sorted = [...values].sort(
        (left, right) => left - right,
    );

    const mean =
        values.reduce(
            (total, value) => total + value,
            0,
        ) / values.length;

    const variance =
        values.reduce(
            (total, value) =>
                total + Math.pow(value - mean, 2),
            0,
        ) / values.length;

    return {
        runs: values.length,
        meanMs: mean,
        medianMs: percentile(sorted, 50),
        standardDeviationMs: Math.sqrt(variance),
        p95Ms: percentile(sorted, 95),
        minimumMs: sorted[0],
        maximumMs: sorted[sorted.length - 1],
    };
}

function runProof(
    zkeyPath,
    witnessPath,
    proofPath,
    publicPath,
) {
    const start = performance.now();

    const result = spawnSync(
        process.execPath,
        [
            snarkjsCliPath,
            "groth16",
            "prove",
            zkeyPath,
            witnessPath,
            proofPath,
            publicPath,
        ],
        {
            cwd: root,
            stdio: [
                "ignore",
                "ignore",
                "pipe",
            ],
            encoding: "utf8",
        },
    );

    const elapsedMs =
        performance.now() - start;

    if (result.error) {
        throw result.error;
    }

    if (result.status !== 0) {
        throw new Error(
            [
                "Proof generation failed.",
                `Exit status: ${result.status}`,
                result.stderr,
            ].join("\n"),
        );
    }

    return elapsedMs;
}

/*
 * Convert snarkjs proof.json into the parameter ordering expected by
 * the generated Solidity verifier.
 *
 * snarkjs' Solidity calldata exporter reverses each inner pi_b pair.
 */
function proofToSolidityArguments(proof) {
    const a = [
        proof.pi_a[0],
        proof.pi_a[1],
    ];

    const b = [
        [
            proof.pi_b[0][1],
            proof.pi_b[0][0],
        ],
        [
            proof.pi_b[1][1],
            proof.pi_b[1][0],
        ],
    ];

    const c = [
        proof.pi_c[0],
        proof.pi_c[1],
    ];

    return {
        a,
        b,
        c,
    };
}

function calculateEnrollmentCalldataSize(
    publicSignalCount,
    proofPath,
    publicPath,
) {
    const proof = JSON.parse(
        fs.readFileSync(proofPath, "utf8"),
    );

    const publicSignals = JSON.parse(
        fs.readFileSync(publicPath, "utf8"),
    );

    if (
        publicSignals.length !==
        publicSignalCount
    ) {
        throw new Error(
            `Expected ${publicSignalCount} public signals, ` +
            `but found ${publicSignals.length}`,
        );
    }

    const {
        a,
        b,
        c,
    } = proofToSolidityArguments(proof);

    const enrollmentInterface = new Interface([
        [
            "function enroll(",
            "uint256[2] a,",
            "uint256[2][2] b,",
            "uint256[2] c,",
            `uint256[${publicSignalCount}] signals`,
            ")",
        ].join(""),
    ]);

    const calldata =
        enrollmentInterface.encodeFunctionData(
            "enroll",
            [
                a,
                b,
                c,
                publicSignals,
            ],
        );

    /*
     * Remove the leading "0x" before counting hexadecimal bytes.
     */
    return (calldata.length - 2) / 2;
}

requireFile(snarkjsCliPath);

const temporaryDirectory = fs.mkdtempSync(
    path.join(
        os.tmpdir(),
        "zkkyc-proof-benchmark-",
    ),
);

const results = [];

try {
    for (const circuit of circuits) {
        const buildDirectory = path.join(
            root,
            "build",
            circuit.buildDirectory,
        );

        const zkeyPath = path.join(
            buildDirectory,
            `${circuit.circuitName}.zkey`,
        );

        const witnessPath = path.join(
            buildDirectory,
            "valid-witness.wtns",
        );

        requireFile(zkeyPath);
        requireFile(witnessPath);

        console.log("");
        console.log(`Benchmarking ${circuit.name}`);
        console.log(
            `Warm-up runs: ${warmupRuns}`,
        );

        for (
            let run = 1;
            run <= warmupRuns;
            run++
        ) {
            const proofPath = path.join(
                temporaryDirectory,
                `${circuit.circuitName}-warmup-${run}-proof.json`,
            );

            const publicPath = path.join(
                temporaryDirectory,
                `${circuit.circuitName}-warmup-${run}-public.json`,
            );

            runProof(
                zkeyPath,
                witnessPath,
                proofPath,
                publicPath,
            );

            console.log(
                `  Warm-up ${run}/${warmupRuns}`,
            );
        }

        console.log(
            `Measured runs: ${measuredRuns}`,
        );

        const measuredTimes = [];

        let lastProofPath;
        let lastPublicPath;

        for (
            let run = 1;
            run <= measuredRuns;
            run++
        ) {
            const proofPath = path.join(
                temporaryDirectory,
                `${circuit.circuitName}-measured-${run}-proof.json`,
            );

            const publicPath = path.join(
                temporaryDirectory,
                `${circuit.circuitName}-measured-${run}-public.json`,
            );

            const elapsedMs = runProof(
                zkeyPath,
                witnessPath,
                proofPath,
                publicPath,
            );

            measuredTimes.push(elapsedMs);

            lastProofPath = proofPath;
            lastPublicPath = publicPath;

            console.log(
                `  Run ${run}/${measuredRuns}: ` +
                `${elapsedMs.toFixed(2)} ms`,
            );
        }

        const statistics =
            calculateStatistics(measuredTimes);

        const enrollmentCalldataBytes =
            calculateEnrollmentCalldataSize(
                circuit.publicSignalCount,
                lastProofPath,
                lastPublicPath,
            );

        const result = {
            policy: circuit.name,
            publicSignals:
                circuit.publicSignalCount,
            proofTime: statistics,
            enrollmentCalldataBytes,
        };

        results.push(result);

        console.log(
            `Median proof time: ` +
            `${statistics.medianMs.toFixed(2)} ms`,
        );

        console.log(
            `Enrollment calldata size: ` +
            `${enrollmentCalldataBytes} bytes`,
        );
    }
} finally {
    fs.rmSync(
        temporaryDirectory,
        {
            recursive: true,
            force: true,
        },
    );
}

const resultsPath = path.join(
    root,
    "proof_benchmark_results.json",
);

fs.writeFileSync(
    resultsPath,
    JSON.stringify(
        {
            benchmarkDefinition: {
                proofTime:
                    "snarkjs groth16 prove only; " +
                    "witness generation and setup excluded",
                proofSize:
                    "ABI-encoded enroll() calldata, " +
                    "including the 4-byte function selector, " +
                    "Groth16 proof, and public signals",
                warmupRuns,
                measuredRuns,
            },
            environment: {
                node: process.version,
                platform: process.platform,
                architecture: process.arch,
                cpu: os.cpus()[0]?.model ?? "unknown",
                logicalCpuCount: os.cpus().length,
                totalMemoryBytes: os.totalmem(),
            },
            results,
        },
        null,
        2,
    ),
);

console.log("");
console.log("Benchmark complete.");
console.log(`Results written to ${resultsPath}`);

console.log("");
console.log(
    [
        "Policy",
        "Median proof time (ms)",
        "Calldata size (bytes)",
    ].join(" | "),
);

console.log(
    [
        "---",
        "---:",
        "---:",
    ].join(" | "),
);

for (const result of results) {
    console.log(
        [
            result.policy,
            result.proofTime.medianMs.toFixed(2),
            result.enrollmentCalldataBytes,
        ].join(" | "),
    );
}
