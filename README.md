# Two-issuer KYC, professional investor and tax benchmark (wrapper v4)

A standalone command-line demo with four issuer-signed attributes:

```ts
{
  KYC_checked: true,
  Professional_investor: true,
  Tax_residence: '124',
  Tax_ID: '00123456789'
}
```

The TIN above is fictional demonstration data. It is a string, preserving leading zeros and letters. This implementation supports 1..31 printable ASCII characters.

The flow follows the original crypto-wasm demo: initialize, create a schema descriptor, sign, verify/save/reload, build a presentation, verify locally and in Solidity, decrypt as the tax authority, and record benchmark results.

## What the one combined proof establishes

1. The prover possesses a valid signature over all four attributes from either of two approved issuers.
2. The signed `KYC_checked` flag is true.
3. The signed `Professional_investor` flag is true.
4. The hidden signed `Tax_residence` belongs to the public allowed set.
5. The public ciphertext correctly encrypts the **same signed TIN** for the configured tax authority.

The KYC and professional-investor flags, exact tax residence, TIN, and signature are private circuit inputs. Acceptance establishes that both flags are true and residence is in the allowed set. The exact residence and TIN are not public outputs. The ciphertext, ephemeral encryption public key, issuer key, tax-authority key, allowed set, and nonce are public.

Only the tax authority's **public key** is needed to create the presentation. The demo uses the authority's secret key afterward to verify decryption recovers exactly the signed TIN. The encrypted payload contains the reversible TIN encoding and its byte length; it does not include the KYC or tax-residence plaintext.

## Run

The v4.2 packaging update replaces the bundled `ganache@7.9.2` distribution with an npm alias to `@ganache/core@0.10.2`, keeping the existing programmatic provider API. The lockfile contains no `ganache/node_modules` bundled tree. The credential circuit and Solidity policy rules are unchanged. This targets the bundled-dependency installation failures reported on Windows; native Windows execution has not been verified.

For an existing failed installation, close terminals/debuggers running this demo and remove only this project's `node_modules` before installing. If Windows reports that folder is locked, restart Windows once to release the old handle, then reopen this project in VS Code and retry:

```powershell
if (Test-Path node_modules) { Remove-Item -Recurse -Force node_modules -ErrorAction Stop }
npm ci
npm run setup
npm run check
npm run demo -- --runs 10
```

Do not delete `package-lock.json`. A fresh recipient only needs the standard commands below. The included setup artifacts match the new lockfile.

Use Node.js 20 or later. From the extracted project:

```bash
npm ci
npm run setup
npm run demo -- --runs 3
```

No DID, MetaMask, frontend, external RPC account, testnet funds, or live tax-authority service is required. Contracts execute on an in-process Ganache EVM. The tax authority is a generated demonstration keypair.

`npm run setup` reuses the included compiled circuit, local demonstration proving key, and generated verifier when their source fingerprint matches. On a rebuild it creates the circuit-specific setup. It attempts to download public phase-one parameters using `curl`; if unavailable, it generates local demonstration parameters. Setup is excluded from per-presentation timings.

For additional samples, use `npm run demo -- --runs 10`. Static checking is `npm run check`.

## Configure the sample

In `demo_galactica.ts`, change `subject` in `main()` to your desired fictional data. `KYC_checked` and `Professional_investor` are booleans; `Tax_residence` is a country-code string; `Tax_ID` is text.

Each proof selects a signing issuer in its `Policy` input. The verifier independently configures two trusted issuer keys:

```ts
const verifierPolicy = {
  approvedIssuerKeys: [issuerA.publicKey, issuerB.publicKey],
  taxAuthorityPk: taxAuthority.publicKey,
  allowedTaxResidences: ['124', '826', '840'],
  nonce: /* fresh verifier challenge */
};
```

The per-proof input is:

```ts
{
  issuerPk: issuerA.publicKey, // or issuerB.publicKey
  taxAuthorityPk: taxAuthority.publicKey,
  allowedTaxResidences: ['124', '826', '840'],
  nonce: /* fresh verifier challenge */
}
```

The verifier must select the issuer allowlist and common policy independently of an untrusted prover. A valid proof from any third issuer is rejected by the wrapper even if the raw cryptographic verifier accepts it. Professional-investor status is an issuer-signed eligibility flag, not a separate self-assertion. The credential and circuit remain version 3, including the professional-investor check. Wrapper version 4 adds a two-key allowlist entirely in Solidity; it reuses the same circuit, proving key and generated Groth16 verifier.

The configured authority is one explicit recipient; this demo does not automatically map a hidden tax residence to a jurisdiction's authority. Changing the values of the three allowed country codes does not require a new circuit. Changing the number of entries does require recompilation and new circuit-specific parameters.

## Functions and files

Read `FUNCTION_REFERENCE.md` for concrete inputs, outputs, descriptions, source links, and identification of custom helpers versus existing dependency APIs.

| File | Purpose |
|---|---|
| `demo_galactica.ts` | Main flow, high-level helper functions, benchmark instrumentation, decryption and rejection checks |
| `circuits/demoGalactica.circom` | Signature, KYC=true, professional-investor=true, tax-residence membership, TIN encoding/encryption, and nonce binding |
| `contracts/PolicyVerifier.sol` | Checks either approved issuer key, tax-authority key, allowed set, nonce and replay policy; anyone can submit a valid proof |
| `build/Groth16Verifier.sol` | Autogenerated cryptographic verifier |
| `vendor/zk-certificates/` | Galactica component sources pinned to a specific commit |
| `lib/keyManagement.ts` | Two extracted Galactica key-formatting/ECDH functions, avoiding wallet dependencies |
| `results/credential.json` | Private wallet-side signed credential |
| `results/presentation.json` | Public proof and signals from issuer A |
| `results/presentation_issuer_b.json` | Valid proof from issuer B, accepted by the same wrapper |
| `results/presentation_unapproved_issuer.json` | Valid proof from issuer C, rejected by the wrapper |
| `results/verifier_policy.json` | Two approved public keys plus the common tax-authority key, allowed set and nonce |
| `results/tax_authority_decryption.json` | Private demonstration record confirming recovery of the signed TIN |
| `results/benchmark.json` | Environment, sizes, timing samples/statistics, gas, and checks |
| `results/timings.csv` | Per-run timings |

## Measurements

| Metric | Definition |
|---|---|
| Credential/token JSON bytes | Actual compact UTF-8 credential size, including schema name, four attributes, and signature; excludes the independently supplied issuer key and schema descriptor file |
| Signature packed bytes | Actual `eddsa.packSignature(...)` byte length |
| Proof JSON bytes | Actual compact JSON representation of the proof |
| Proof ABI bytes | Uncompressed Solidity ABI encoding of A, B and C; 256 bytes |
| Public signals ABI bytes | ABI encoding of 13 field elements; 416 bytes |
| Submission calldata bytes | Encoded `submit(...)` transaction input including selector; 676 bytes |
| Ciphertext body bytes | Two field elements representing encryption of the encoded TIN and its length; 64 bytes |
| Encryption envelope field bytes | Ciphertext plus ephemeral sender public key; 128 bytes |
| Signature issuance/verification | Hashing and the respective signature API operation; excludes issuer key generation |
| Encryption/decryption | ECDH plus MiMC and TIN encoding/decoding in the corresponding helper |
| Witness generation | `wtns.calculate` for the complete circuit |
| Proof generation | `groth16.prove` using a precomputed witness, including key/witness reads and prover initialization |
| Total presentation | Fresh seed, encryption, input preparation, witness generation and proving |
| Off-chain verification | Two-key issuer allowlist and common-policy checks plus `groth16.verify` |
| Verification gas estimate | Local EVM estimate of wrapper verification, including transaction overhead |
| Submission gas | Actual transaction receipt, including replay check, state update and event; no sender restriction |
| Setup/deployment | Recorded separately; excluded from per-presentation timing |

One warm-up is excluded. Timed samples use issuer A; the additional issuer B/C proofs are functional checks and are not included in timing summaries. Measured runs include mean, median, min, max and sample standard deviation (null for one sample). Proving is explicitly single-threaded. Timing depends on the machine/runtime; a short sample run demonstrates execution rather than definitive performance.

There is no ERC token minting: “token size” here means the signed credential object. Presentation and transaction sizes are separate.

## Contracts and scope

Galactica supplies `EncryptionProof`, `Inclusion`, and MiMC encryption/decryption. circomlib supplies the EdDSA primitives. The custom circuit composes them, and snarkjs generates the corresponding Solidity verifier. The small included application wrapper enforces the trusted policy. No pairing-verification implementation is handwritten.

The wrapper constructor is now:

```solidity
constructor(
  address verifier_,
  uint256[2][2] memory approvedIssuerKeys_,
  uint256[6] memory policy_
)
```

Each approved key is `[Ax, Ay]`; `policy_` contains tax-authority Ax/Ay, the three allowed residence codes, and the nonce. The wrapper compares the public issuer key at signals 5–6 against either complete approved pair, then compares signals 7–12 against the six policy entries. It still calls the generated verifier for the actual signature and other proof conditions. The issuer key is public, so its allowlist check needs no additional ZK membership circuit.

Both issuer A and B can pass the same deployed wrapper's read-only verification. The demo retains a single `used` flag for its one request: accepting a submission consumes that request for all issuers.

Proof submission is permissionless: the transaction sender can be any account, including a relayer. The contract does not identify the sender as the credential holder. This one-request demo accepts only one successful `submit` transaction per deployed wrapper via its `used` flag. Its read-only `verifyProof` function can be called repeatedly.

These are measurements of this custom composition of Galactica components, not of Galactica's native zkKYC format, registry, revocation or issuance workflow. This proves possession of a valid signature; it does not prove control of a separate holder wallet key. The issuer attests to KYC, professional-investor status and tax data; the circuit does not perform real-world KYC or validate a TIN against a government database.

The setup is for a local demonstration, not a production ceremony. The upstream MiMC source has an audit TODO; the execution/rejection checks do not constitute a cryptographic security audit.

The generated Solidity verifier and wrapper can be deployed on an EVM chain with BN254 pairing precompiles. This package tests local EVM execution only. Existing deployments for a different circuit cannot verify this custom proof.

## Separate Circuit Changes
### 1. Generate the circuit setup

This compiles circuits/kycChecked.circom and generates the Groth16 proving key, verification key, and Solidity verifier:

```bash
node scripts/setupKycChecked.mjs
```

### 2. Generate the signed credential and witness

```bash
node --import tsx scripts/testKycChecked.mts
```

### 3. Generate and verify the proof

```bash
node node_modules/snarkjs/cli.js groth16 prove \
build/kyc-checked/kycChecked.zkey \
build/kyc-checked/valid-witness.wtns \
build/kyc-checked/proof.json \
build/kyc-checked/public.json
```

```bash
node node_modules/snarkjs/cli.js groth16 verify \
build/kyc-checked/verification_key.json \
build/kyc-checked/public.json \
build/kyc-checked/proof.json
```

### 4. Export Solidity calldata
```bash
node node_modules/snarkjs/cli.js zkey export soliditycalldata \
build/kyc-checked/public.json \
build/kyc-checked/proof.json \
> build/kyc-checked/solidity-calldata.txt
```

If the proof or public inputs changed, copy the new values from solidity-calldata.txt into:

```
test/KycCheckedPolicyVerifier.t.sol
```

### 5. Copy the generated verifier
```bash
cp \
build/kyc-checked/Groth16Verifier.sol \
src/KycCheckedGroth16Verifier.sol
```

### 6. Build and test the Solidity contracts
```bash
forge build
Shell
forge test \
--match-contract KycCheckedPolicyVerifierTest \
-vv
```