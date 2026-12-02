# Function reference: four-feature credential v3, two-issuer wrapper v4

This guide describes the functions actually used. The general Galactica documentation describes its system architecture; it is not a comprehensive TypeScript API manual.

The main file is `demo_galactica.ts`. Functions such as `sign`, `buildPresentation`, and `verify_presentation` below are **helpers written for this demo**, not names exported by an official Galactica presentation-builder API.

## The flow, with inputs and outputs

| Demo helper | Inputs | Output and behavior |
|---|---|---|
| `systemInit()` | Prebuilt files from `npm run setup` | Initializes EdDSA and MiMC and loads the circuit verification key. Excluded from per-presentation timing. |
| `createSchema()` | None | Returns descriptive metadata for the fixed KYC/professional-investor/tax credential schema. The actual field encoding and signature relation are implemented by the TS code and circuit. |
| `sign(subject, issuerSecret)` | `{KYC_checked, Professional_investor, Tax_residence, Tax_ID}` as two booleans, a country-code string, and TIN text; issuer's 32-byte secret seed | A credential containing the attributes and an EdDSA signature. Signs `Poseidon(3, KYC_checked, Professional_investor, Tax_residence, encoded_TIN, TIN_byte_length)`; `3` is this demo's schema/domain tag. |
| `verifySignature(cred, expectedPk)` | Credential and trusted issuer public key `[Ax,Ay]` | Boolean. Public signature verification, not a ZK presentation. |
| `verify_and_store(cred, pk)` | Credential and issuer public key | Verifies, then saves `results/credential.json`. Contains private credential data. |
| `getcredential()` | Saved credential file | Reloaded credential, subsequently verified again. |
| `encrypt(cred, taxAuthorityPk, encryptionSeed)` | Signed TIN; tax authority's public key; fresh random 32-byte seed | Ephemeral sender public key and two ciphertext field elements carrying the packed TIN and its byte length. Does **not** need the tax authority's private key. This helper performs encryption; the ZK proof is created below. |
| `buildPresentation(cred, policy, sample?)` | Credential; selected signing-issuer key and tax-authority key; three allowed tax-residence codes; verifier nonce; optional timing object | `{proof, publicSignals}` for **one combined statement**: valid signature, KYC checked, professional-investor status, allowed tax residence, and the same signed TIN encrypted for the tax authority. Internally encrypts, calculates the witness, and generates the proof. The private signature and attributes are not included in the presentation. |
| `verify_presentation(pres, expectedVerifierPolicy)` | Presentation plus a `VerifierPolicy` with exactly two approved issuer keys and the common expected policy | Boolean. Requires the public issuer key to match either approved pair, checks the tax-authority key, allowed set and nonce, then verifies the combined proof. |
| `decrypt(pres, taxAuthoritySecret)` | Public presentation and tax authority's secret seed | Recovered TIN text, preserving leading zeros and letters. The demo asserts exact equality with the signed plaintext. |
| `onchain(pres, verifierPolicy, secondIssuerPres, unapprovedIssuerPres)` | Presentations from issuer A, approved issuer B, and unapproved issuer C; the verifier policy | Deploys one wrapper accepting A/B, verifies both, rejects a valid proof from C, tests permissionless submission/replay, and records gas/byte measurements. Internal demo driver. |

The signed subject is:

```ts
{ KYC_checked: true, Professional_investor: true, Tax_residence: '124', Tax_ID: '00123456789' }
```

`KYC_checked` and `Professional_investor` are issuer-signed booleans. The circuit requires both to be true. The professional-investor flag is included in the same signed message as tax residence and TIN, so it cannot be added or changed independently of the issuer signature. `Tax_residence` stays private and is checked against the public allowed set. `Tax_ID` is text, not a number. This demo reversibly packs 1..31 printable ASCII characters and signs both the packed value and its length. The encryption proof encrypts exactly those two signed values. No KYC, professional-investor, or tax-residence plaintext is included in the ciphertext.

`encodeTaxId(tin)` returns `{encoded, length}`; `decodeTaxId(encoded, length)` reconstructs the exact original text. Both are custom demo encoding helpers. The circuit also checks the byte length, printable ASCII range, and zero padding.

The per-proof `Policy` type selects the actual signing key:

```ts
type Policy = {
  issuerPk: [string, string];
  taxAuthorityPk: [string, string];
  allowedTaxResidences: [string, string, string];
  nonce: string;
};
```

The verifier policy is separate and includes two independently trusted public keys:

```ts
type VerifierPolicy = Omit<Policy, 'issuerPk'> & {
  approvedIssuerKeys: [[string, string], [string, string]];
};
```

The issuer can be either approved key. The raw SNARK verifier proves signature correctness under the supplied public issuer key; the off-chain helper and Solidity wrapper enforce whether that key is trusted. A third issuer can generate a mathematically valid proof but fails the trust check. The additional issuer B/C test proofs are outside the timing samples.

The tax authority is one configured recipient in this demo; its public key is selected explicitly, not derived from the hidden tax-residence code. The verifier must select these expected values independently. Reading a policy supplied by an untrusted prover and trusting it would defeat issuer/tax-authority/allowlist checking.

## Actual dependency functions and circuits

Galactica sources are pinned to commit `08dad664214dc96849cfb7e67130ed48b7699387`. The supplied `vendor/` folder contains the original source files, and `vendor/SHA256SUMS.json` records their hashes.

| Requirement | Dependency call or circuit | Description | Exact source |
|---|---|---|---|
| Initialize signature primitives | `buildEddsa()` | Builds the EdDSA object and its BabyJubJub/Poseidon operations | [circomlibjs EdDSA](https://github.com/iden3/circomlibjs/blob/v0.1.7/src/eddsa.js) |
| Issuer/recipient public key | `eddsa.prv2pub(secret)` | Derives the BabyJubJub public point from a 32-byte seed | [circomlibjs EdDSA](https://github.com/iden3/circomlibjs/blob/v0.1.7/src/eddsa.js) |
| Signature issuance | `eddsa.signPoseidon(secret, message)` | Signs the field element containing the hash of the credential attributes | [circomlibjs EdDSA](https://github.com/iden3/circomlibjs/blob/v0.1.7/src/eddsa.js) |
| Public signature verification | `eddsa.verifyPoseidon(message, signature, publicKey)` | Verifies a visible signature and message | [circomlibjs EdDSA](https://github.com/iden3/circomlibjs/blob/v0.1.7/src/eddsa.js) |
| Prove signature possession | `EdDSAPoseidonVerifier()` | Circom constraints verifying a private signature against the hash of private attributes and a public issuer key | [circomlib signature circuit](https://github.com/iden3/circomlib/blob/v2.0.5/circuits/eddsaposeidon.circom) |
| Format encryption scalar | `formatPrivKeyForBabyJub(seed, eddsa)` | Blake-512 hash, pruning, and right shift; the scalar format expected by Galactica's ECDH circuit. The standalone demo uses the extracted implementation in `lib/keyManagement.ts`. | [Galactica key management](https://github.com/Galactica-corp/galactica-monorepo/blob/08dad664214dc96849cfb7e67130ed48b7699387/packages/zk-certificates/lib/keyManagement.ts) |
| Derive shared encryption key | `generateEcdhSharedKey(secret, otherPublicKey, eddsa)` | Both sender and recipient derive the same ECDH key; extracted implementation included | [Galactica key management](https://github.com/Galactica-corp/galactica-monorepo/blob/08dad664214dc96849cfb7e67130ed48b7699387/packages/zk-certificates/lib/keyManagement.ts) |
| Encrypt and decrypt fields | `buildMimcSponge()`, `.encrypt(left,right,key)`, `.decrypt(left,right,key)` | Creates Galactica's MiMC object and encrypts/decrypts two field elements. Used directly from the vendored TS source. | [Galactica MiMC implementation](https://github.com/Galactica-corp/galactica-monorepo/blob/08dad664214dc96849cfb7e67130ed48b7699387/packages/zk-certificates/lib/mimcEncrypt.ts) |
| Prove encryption correctness | `EncryptionProof()` | Circuit inputs: `senderPrivKey`, `receiverPubKey[2]`, `msg[2]`. Outputs: `senderPubKey[2]`, `encryptedMsg[2]`. Our circuit wires its message inputs to the exact TIN encoding and length used by the signature check. | [Galactica encryption circuit](https://github.com/Galactica-corp/galactica-monorepo/blob/08dad664214dc96849cfb7e67130ed48b7699387/packages/zk-certificates/circuits/encryptionProof.circom) |
| Prove set membership | `Inclusion(listSize)` | Circuit inputs: hidden `value` and public `list`. Output `valid` counts matching entries. Our circuit requires `valid === 1` and constrains entries to be distinct. | [Galactica set operations](https://github.com/Galactica-corp/galactica-monorepo/blob/08dad664214dc96849cfb7e67130ed48b7699387/packages/zk-certificates/circuits/setOperations.circom) |
| Calculate witness | `wtns.calculate(input, wasmPath, witnessPath)` | Executes the compiled circuit with private/public inputs to calculate all intermediate values | [snarkjs witness calculation](https://github.com/iden3/snarkjs/blob/v0.7.5/src/wtns_calculate.js) |
| Generate proof | `groth16.prove(zkeyPath, witnessPath, undefined, {singleThread:true})` | Generates `{proof, publicSignals}` from the existing witness | [snarkjs prover](https://github.com/iden3/snarkjs/blob/v0.7.5/src/groth16_prove.js) |
| Verify proof off-chain | `groth16.verify(vk, publicSignals, proof)` | Verifies the entire compiled relation | [snarkjs verifier](https://github.com/iden3/snarkjs/blob/v0.7.5/src/groth16_verify.js) |
| Export Solidity verifier | `snarkjs zkey export solidityverifier ...` | Generates the cryptographic verification contract for this exact circuit and verifying key | [snarkjs workflow](https://github.com/iden3/snarkjs#25-turn-the-verifier-into-a-smart-contract) |
| Format Solidity arguments | `groth16.exportSolidityCallData(proof, publicSignals)` | Formats A, B, C, and public signals with the G2 ordering expected by the generated Solidity verifier | [snarkjs exporter](https://github.com/iden3/snarkjs/blob/v0.7.5/src/groth16_exportsoliditycalldata.js) |

Galactica's native `ZkCertificate.signWithProvider()` uses its full zkCert structure, holder commitment, and its own message preprocessing. This custom demo uses the underlying signature primitive directly. Its credentials are **not native Galactica zkCerts**, and its custom proof cannot be sent to an unrelated existing Galactica verifier contract.

## Contracts: generated versus written for this demo

| Contract | How it is obtained | What it checks |
|---|---|---|
| `build/Groth16Verifier.sol` | Automatically exported by snarkjs for this circuit/key | Cryptographic validity of the combined signature, KYC=true, professional-investor=true, tax-residence membership, TIN encoding/encryption, and nonce-binding relation |
| `contracts/PolicyVerifier.sol` | Small custom application wrapper included here | Either of two approved issuer keys, tax authority, allowed set, nonce; permissionless one-time submission |

`PolicyVerifier.verifyProof(a,b,c,signals)` first checks that signals 5–6 match either approved issuer key; it then compares signals 7–12 with the stored common policy and calls the generated verifier. Anyone can call `submit(...)` with a valid proof; there is no requester address or transaction-sender restriction. `submit(...)` prevents replay for this one-request demo. The `used` flag belongs to the wrapper and does not alter cryptographic proof validity: read-only `verifyProof` can be called repeatedly. The constructor takes the generated verifier address, two approved public-key pairs (`uint256[2][2]`), and a six-element common policy (`uint256[6]`: tax-authority Ax/Ay, three residence codes, nonce). Issuer keys must differ. No circuit or proving-key change is needed for this wrapper update.

The underlying cryptographic verifier is generated rather than hand-implemented. A new deployment with the correct verifying key is needed for a new circuit/setup; an already-deployed verifier for a different circuit does not work.

## Public signals

| Index | Meaning |
|---|---|
| 0–1 | Ephemeral encryption sender public key |
| 2–3 | Ciphertext body |
| 4 | Poseidon binding of the nonce and ciphertext |
| 5–6 | Issuer public key |
| 7–8 | Tax authority public key |
| 9–11 | Allowed tax-residence country codes |
| 12 | Verifier nonce |

Private inputs are the KYC flag, professional-investor flag, tax-residence code, encoded TIN, TIN byte length, signature R8 coordinates and S, and the fresh encryption scalar. The circuit requires both signed eligibility flags to equal 1. The issuer key is public. This proves possession of a signed credential; it does not prove control of an identity wallet or possession of a separate holder secret.
