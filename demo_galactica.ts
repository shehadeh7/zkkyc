// Command-line cryptographic flow and benchmark. No DID, wallet UI, or RPC account.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import { fileURLToPath } from 'node:url';
import { randomBytes } from 'node:crypto';
import { performance } from 'node:perf_hooks';
import { buildEddsa } from 'circomlibjs';
import { groth16, wtns } from 'snarkjs';
import { AbiCoder, BrowserProvider, ContractFactory } from 'ethers';
import ganache from 'ganache';
import solc from 'solc';
import { formatPrivKeyForBabyJub, generateEcdhSharedKey } from './lib/keyManagement.ts';
import { buildMimcSponge } from './vendor/zk-certificates/lib/mimcEncrypt.ts';

const ROOT = fileURLToPath(new URL('./', import.meta.url));
const BUILD = path.join(ROOT, 'build');
const OUT = path.join(ROOT, 'results');
const WASM = path.join(BUILD, 'demoGalactica_js/demoGalactica.wasm');
const ZKEY = path.join(BUILD, 'demoGalactica.zkey');
const FIELD = 21888242871839275222246405745257275088548364400416034343698204186575808495617n;
const UPSTREAM = '08dad664214dc96849cfb7e67130ed48b7699387';
export type Point = [string, string];
export type Subject = {
  KYC_checked: boolean;
  Professional_investor: boolean;
  Tax_residence: string;
  Tax_ID: string;
};
export type Credential = {
  schema: 'KycProfessionalTaxDemo/v3';
  subject: Subject;
  signature: { R8: Point; S: string };
};
export type Policy = { issuerPk: Point; taxAuthorityPk: Point; allowedTaxResidences: [string,string,string]; nonce: string };
// Prover selects one issuerPk; verifier independently trusts exactly two keys.
export type VerifierPolicy = Omit<Policy, 'issuerPk'> & { approvedIssuerKeys: [Point, Point] };
export type Presentation = { proof: any; publicSignals: string[] };
type Measurements = Record<string, number>;

let eddsa: any, F: any, mimc: any, verificationKey: any;
let localChain: any;
const checks: Record<string, boolean> = {};
const samples: Measurements[] = [];

function save(name: string, data: unknown, pretty = false) {
  const text = JSON.stringify(data, null, pretty ? 2 : undefined);
  fs.writeFileSync(path.join(OUT, name), text);
  return Buffer.byteLength(text, 'utf8');
}
function field(x: string | number | bigint): string {
  const n = BigInt(x);
  assert(n >= 0n && n < FIELD, 'Non-canonical scalar-field element');
  return n.toString();
}
/** Reversible encoding, preserving leading zeros and letters. At most 31 ASCII bytes. */
export function encodeTaxId(tin: string): { encoded: string; length: string } {
  assert(typeof tin === 'string' && /^[\x20-\x7e]{1,31}$/.test(tin),
    'Tax_ID must contain 1..31 printable ASCII characters');
  const bytes = Buffer.from(tin, 'ascii');
  return {encoded: BigInt('0x'+bytes.toString('hex')).toString(), length: bytes.length.toString()};
}
export function decodeTaxId(encoded: string, length: string): string {
  const n = BigInt(field(encoded));
  const size = BigInt(field(length));
  assert(size>=1n && size<=31n, 'Invalid decrypted TIN length');
  const hex = n.toString(16).padStart(Number(size)*2, '0');
  assert(hex.length === Number(size)*2, 'Decrypted TIN exceeds its length');
  const bytes = Buffer.from(hex, 'hex');
  assert(bytes.every(b=>b>=32 && b<=126), 'Decrypted TIN is not printable ASCII');
  return bytes.toString('ascii');
}
function point(native: any[]): Point {
  return native.map((x: any) => F.toObject(x).toString()) as Point;
}
function newKeypair() {
  const secret = randomBytes(32);
  return { secret, publicKey: point(eddsa.prv2pub(secret)) };
}
function commonPolicyVector(p: Omit<Policy, 'issuerPk'>): string[] {
  const v = [...p.taxAuthorityPk, ...p.allowedTaxResidences, p.nonce].map(field);
  assert.equal(new Set(p.allowedTaxResidences.map(field)).size, 3, 'Policy entries must be distinct');
  return v;
}
function policyVector(p: Policy): string[] {
  return [...p.issuerPk.map(field), ...commonPolicyVector(p)];
}
function trustedPolicy(p: Policy, approvedIssuerKeys: [Point, Point]): VerifierPolicy {
  assert.notDeepEqual(approvedIssuerKeys[0].map(field),approvedIssuerKeys[1].map(field),
    'Approved issuer keys must differ');
  return {approvedIssuerKeys,taxAuthorityPk:p.taxAuthorityPk,
    allowedTaxResidences:p.allowedTaxResidences,nonce:p.nonce};
}
function hashSubject(s: Subject) {
  assert(typeof s.KYC_checked === 'boolean', 'KYC_checked must be a boolean');
  assert(typeof s.Professional_investor === 'boolean', 'Professional_investor must be a boolean');
  const tin = encodeTaxId(s.Tax_ID);
  return eddsa.poseidon([3, Number(s.KYC_checked), Number(s.Professional_investor), BigInt(field(s.Tax_residence)),
    BigInt(tin.encoded), BigInt(tin.length)]);
}
function measured<T>(fn: () => T): { value: T; ms: number } {
  const t = performance.now(); const value = fn();
  return { value, ms: performance.now() - t };
}
async function timed<T>(fn: () => Promise<T>): Promise<{value: T; ms: number}> {
  const t = performance.now(); const value = await fn();
  return { value, ms: performance.now() - t };
}
function pass(name: string, condition: unknown) {
  assert(condition, name); checks[name] = true;
}

// Same high-level sequence as the supplied crypto-wasm demo.
export async function systemInit() {
  assert(fs.existsSync(ZKEY), 'Run npm run setup first');
  fs.mkdirSync(OUT, {recursive: true});
  eddsa = await buildEddsa();
  F = eddsa.poseidon.F;
  mimc = await buildMimcSponge();
  verificationKey = JSON.parse(fs.readFileSync(path.join(BUILD, 'verification_key.json'), 'utf8'));
}
export function createSchema() {
  return {
    name: 'KycProfessionalTaxDemo/v3', signatureHash: 'Poseidon(3, KYC_checked, Professional_investor, Tax_residence, encoded_TIN, TIN_byte_length)',
    attributes: { KYC_checked: 'boolean', Professional_investor: 'boolean', Tax_residence: 'country code as scalar',
      Tax_ID: '1..31 printable ASCII characters, reversibly encoded into a scalar plus byte length' },
    proofStatements: ['valid issuer signature', 'KYC_checked === true',
      'Professional_investor === true',
      'Tax_residence in allowedTaxResidences',
      'ciphertext encrypts the same signed Tax_ID for the configured tax authority'],
  };
}
export function sign(subject: Subject, issuerSecret: Buffer): Credential {
  const normalized: Subject = {
    KYC_checked: subject.KYC_checked, Professional_investor: subject.Professional_investor,
    Tax_residence: field(subject.Tax_residence), Tax_ID: subject.Tax_ID,
  };
  const sig = eddsa.signPoseidon(issuerSecret, hashSubject(normalized));
  return {schema: 'KycProfessionalTaxDemo/v3', subject: normalized,
    signature: {R8: point(sig.R8), S: sig.S.toString()}};
}
export function verifySignature(cred: Credential, expectedPk: Point): boolean {
  if (cred.schema !== 'KycProfessionalTaxDemo/v3') return false;
  return eddsa.verifyPoseidon(hashSubject(cred.subject), {
    R8: cred.signature.R8.map(x => F.e(BigInt(x))), S: BigInt(cred.signature.S),
  }, expectedPk.map(x => F.e(BigInt(x))));
}
export function verify_and_store(cred: Credential, pk: Point) {
  assert(verifySignature(cred, pk));
  save('credential.json', cred);
}
export function getcredential(): Credential {
  return JSON.parse(fs.readFileSync(path.join(OUT, 'credential.json'), 'utf8'));
}
function proofInput(cred: Credential, p: Policy, encryptionSeed: Buffer) {
  policyVector(p);
  const tin = encodeTaxId(cred.subject.Tax_ID);
  return {
    issuerPk: p.issuerPk, taxAuthorityPk: p.taxAuthorityPk,
    allowedTaxResidences: p.allowedTaxResidences, nonce: p.nonce,
    kycChecked: cred.subject.KYC_checked ? '1' : '0',
    professionalInvestor: cred.subject.Professional_investor ? '1' : '0',
    taxResidence: field(cred.subject.Tax_residence),
    tinEncoded: tin.encoded, tinLength: tin.length,
    sigR8: cred.signature.R8, sigS: cred.signature.S,
    encryptionPrivateKey: formatPrivKeyForBabyJub(encryptionSeed, eddsa).toString(),
  };
}
export function encrypt(cred: Credential, taxAuthorityPk: Point, encryptionSeed: Buffer) {
  const key = generateEcdhSharedKey(encryptionSeed, taxAuthorityPk.map(x => F.e(BigInt(x))), eddsa);
  const tin = encodeTaxId(cred.subject.Tax_ID);
  const c = mimc.encrypt(tin.encoded, tin.length, key[0]);
  return {senderPubKey: point(eddsa.prv2pub(encryptionSeed)),
    encryptedMsg: [mimc.F.toObject(c.xL).toString(), mimc.F.toObject(c.xR).toString()] as Point};
}
export function decrypt(pres: Presentation, taxAuthoritySecret: Buffer): string {
  const key = generateEcdhSharedKey(taxAuthoritySecret,
    pres.publicSignals.slice(0,2).map(x => F.e(BigInt(x))), eddsa);
  const m = mimc.decrypt(pres.publicSignals[2], pres.publicSignals[3], key[0]);
  return decodeTaxId(mimc.F.toObject(m.xL).toString(), mimc.F.toObject(m.xR).toString());
}
export async function buildPresentation(cred: Credential, policy: Policy, sample: Measurements = {}): Promise<Presentation> {
  const begin = performance.now();
  const seed = randomBytes(32);
  const encrypted = measured(() => encrypt(cred, policy.taxAuthorityPk, seed));
  sample.encryption_ms = encrypted.ms;
  const input = proofInput(cred, policy, seed);
  const witness = path.join(BUILD, 'demo.wtns');
  sample.witness_generation_ms = (await timed(() => wtns.calculate(input, WASM, witness))).ms;
  const proven = await timed(() => groth16.prove(ZKEY, witness, undefined, {singleThread: true}));
  sample.proof_generation_ms = proven.ms;
  const pres = proven.value as Presentation;
  sample.total_presentation_ms = performance.now() - begin;
  fs.rmSync(witness, {force: true});
  assert.equal(pres.publicSignals.length, 13);
  assert.deepEqual(pres.publicSignals.slice(0,2), encrypted.value.senderPubKey);
  assert.deepEqual(pres.publicSignals.slice(2,4), encrypted.value.encryptedMsg);
  assert.deepEqual(pres.publicSignals.slice(5), policyVector(policy));
  return pres;
}
export async function verify_presentation(pres: Presentation, expected: VerifierPolicy): Promise<boolean> {
  if (pres.publicSignals.length !== 13) return false;
  const issuerApproved = expected.approvedIssuerKeys.some(key =>
    key.every((x,i) => field(x) === field(pres.publicSignals[5+i])));
  if (!issuerApproved) return false;
  const expectedVector = commonPolicyVector(expected);
  if (!expectedVector.every((x,i) => x === field(pres.publicSignals[7+i]))) return false;
  return groth16.verify(verificationKey, pres.publicSignals, pres.proof);
}

async function onchain(pres: Presentation, policy: VerifierPolicy,
  secondIssuerPres: Presentation, unapprovedIssuerPres: Presentation) {
  const compilation = await timed(async () => {
    const input = {language: 'Solidity', sources: {
      'Groth16Verifier.sol': {content: fs.readFileSync(path.join(BUILD,'Groth16Verifier.sol'),'utf8')},
      'PolicyVerifier.sol': {content: fs.readFileSync(path.join(ROOT,'contracts/PolicyVerifier.sol'),'utf8')},
    }, settings: {optimizer: {enabled:true,runs:200}, evmVersion:'shanghai',
      outputSelection:{'*':{'*':['abi','evm.bytecode.object','evm.deployedBytecode.object']}}}};
    const output = JSON.parse(solc.compile(JSON.stringify(input)));
    const errors = (output.errors || []).filter((e:any) => e.severity === 'error');
    assert.equal(errors.length, 0, JSON.stringify(errors));
    return output.contracts;
  });
  localChain = ganache.provider({logging:{quiet:true}, chain:{hardfork:'shanghai'},
    wallet:{totalAccounts:2}, miner:{blockGasLimit:30000000}});
  const provider = new BrowserProvider(localChain as any);
  provider.pollingInterval = 25;
  const deployer = await provider.getSigner(0);
  const submitter = await provider.getSigner(1);
  const c = compilation.value;
  const v = c['Groth16Verifier.sol'].Groth16Verifier;
  const deployment = await timed(async () => {
    const verifier = await new ContractFactory(v.abi, '0x'+v.evm.bytecode.object, deployer).deploy();
    await verifier.waitForDeployment();
    return verifier;
  });
  const verifier = deployment.value;
  const verifierReceipt = await verifier.deploymentTransaction()!.wait();
  const w = c['PolicyVerifier.sol'].PolicyVerifier;
  const factory = new ContractFactory(w.abi, '0x'+w.evm.bytecode.object, deployer);
  const verifierAddress = await verifier.getAddress();
  await assert.rejects(() => factory.deploy(verifierAddress,
    [policy.approvedIssuerKeys[0],policy.approvedIssuerKeys[0]],commonPolicyVector(policy)));
  checks.duplicate_approved_issuer_keys_rejected = true;
  const contract: any = await factory
    .deploy(verifierAddress, policy.approvedIssuerKeys, commonPolicyVector(policy));
  await contract.waitForDeployment();
  const wrapperReceipt = await contract.deploymentTransaction().wait();
  const args = JSON.parse('['+await groth16.exportSolidityCallData(pres.proof,pres.publicSignals)+']');
  const secondArgs = JSON.parse('['+await groth16.exportSolidityCallData(secondIssuerPres.proof,secondIssuerPres.publicSignals)+']');
  const unapprovedArgs = JSON.parse('['+await groth16.exportSolidityCallData(unapprovedIssuerPres.proof,unapprovedIssuerPres.publicSignals)+']');
  pass('solidity_verifier_accepts_valid_combined_proof', await contract.verifyProof(...args));
  pass('same_wrapper_accepts_second_approved_issuer', await contract.verifyProof(...secondArgs));
  const rawVerifier: any = verifier;
  pass('unapproved_issuer_proof_valid_in_generated_verifier', await rawVerifier.verifyProof(...unapprovedArgs));
  pass('wrapper_rejects_valid_proof_from_unapproved_issuer', !(await contract.verifyProof(...unapprovedArgs)));
  const substitutedIssuerSignals = [...args[3]];
  substitutedIssuerSignals[5] = policy.approvedIssuerKeys[1][0];
  substitutedIssuerSignals[6] = policy.approvedIssuerKeys[1][1];
  pass('cannot_substitute_other_approved_key_into_existing_proof',
    !(await contract.verifyProof(args[0],args[1],args[2],substitutedIssuerSignals)));
  const verifyGas = await contract.verifyProof.estimateGas(...args);
  const badSignals = [...args[3]];
  badSignals[2] = (BigInt(badSignals[2])+1n).toString();
  pass('solidity_verifier_rejects_changed_ciphertext', !(await contract.verifyProof(args[0],args[1],args[2],badSignals)));
  for (const [name,index] of [['issuer',5],['tax_authority',7],['membership_set',9],['nonce',12]] as const) {
    const changed = [...args[3]]; changed[index] = (BigInt(changed[index])+1n).toString();
    pass('policy_wrapper_rejects_changed_'+name, !(await contract.verifyProof(args[0],args[1],args[2],changed)));
  }
  // A different account can relay a valid proof; no requester is configured.
  await contract.connect(submitter).submit.staticCall(...args);
  await contract.connect(submitter).submit.staticCall(...secondArgs);
  checks.non_deployer_can_submit_valid_proof = true;
  await assert.rejects(() => contract.connect(submitter).submit.staticCall(args[0],args[1],args[2],badSignals));
  checks.invalid_proof_submission_rejected = true;
  const txTime = await timed(async () => {
    const tx = await contract.connect(submitter).submit(...args); return tx.wait();
  });
  pass('local_evm_transaction_records_acceptance', await contract.used());
  await assert.rejects(() => contract.submit.staticCall(...args));
  checks.replayed_submission_rejected = true;
  await assert.rejects(() => contract.submit.staticCall(...secondArgs));
  checks.second_issuer_cannot_reuse_consumed_request = true;
  const coder = AbiCoder.defaultAbiCoder();
  const proofOnly = coder.encode(['uint256[2]','uint256[2][2]','uint256[2]'], args.slice(0,3));
  const signalsOnly = coder.encode(['uint256[13]'], [args[3]]);
  const calldata = contract.interface.encodeFunctionData('submit',args);
  save('solidity_calldata.json', {a:args[0],b:args[1],c:args[2],publicSignals:args[3],submitCalldata:calldata});
  return {
    chain:'in-process Ganache EVM', hardfork:'shanghai', external_network:false,
    compiler:solc.version(), optimizer_runs:200,
    solidity_compile_ms:compilation.ms, verifier_deploy_ms:deployment.ms,
    verifier_deployment_gas:verifierReceipt!.gasUsed.toString(),
    policy_wrapper_deployment_gas:wrapperReceipt.gasUsed.toString(),
    verification_call_gas_estimate:verifyGas.toString(),
    submission_gas_used:txTime.value.gasUsed.toString(),
    local_submission_wall_ms:txTime.ms,
    verifier_runtime_bytecode_bytes:v.evm.deployedBytecode.object.length/2,
    proof_abi_bytes:(proofOnly.length-2)/2,
    public_signals_abi_bytes:(signalsOnly.length-2)/2,
    submission_calldata_bytes:(calldata.length-2)/2,
    note:'Verification estimate includes transaction overhead. Submission is permissionless; it checks replay, stores used, and emits an event. Deployment/setup are separate.',
    approved_issuer_count:2,
  };
}

async function invalidWitnessChecks(issuerSecret: Buffer, cred: Credential, policy: Policy) {
  console.log('\nTesting incorrect situations: the following inputs MUST be rejected.');
  console.log('Circuit ERROR messages during this section are expected rejection diagnostics.');
  const badWitness = path.join(BUILD,'invalid.wtns');
  const input = proofInput(cred,policy,randomBytes(32));
  async function rejected(name: string, data: unknown) {
    console.log(`\n[Expected rejection] ${name}`);
    // Circuit assertions can print diagnostics for these intentionally invalid cases.
    await assert.rejects(() => wtns.calculate(data,WASM,badWitness));
    fs.rmSync(badWitness,{force:true}); checks[name] = true;
    console.log(`[PASS] Invalid input rejected: ${name}`);
  }
  await rejected('invalid_signature_rejected_by_circuit', {...input,sigS:(BigInt(input.sigS)+1n).toString()});
  await rejected('signed_tin_cannot_be_substituted_before_encryption', {...input,tinEncoded:encodeTaxId('00123456780').encoded});
  await rejected('signed_tin_length_cannot_be_substituted', {...input,tinLength:(BigInt(input.tinLength)+1n).toString()});
  const unchecked = sign({...cred.subject, KYC_checked:false},issuerSecret);
  assert(verifySignature(unchecked,policy.issuerPk));
  await rejected('valid_signature_with_kyc_unchecked_rejected', proofInput(unchecked,policy,randomBytes(32)));
  const retailInvestor = sign({...cred.subject, Professional_investor:false},issuerSecret);
  assert(verifySignature(retailInvestor,policy.issuerPk));
  const retailInput = proofInput(retailInvestor,policy,randomBytes(32));
  await rejected('valid_signature_with_professional_investor_false_rejected', retailInput);
  await rejected('professional_investor_cannot_be_changed_without_issuer_signature',
    {...retailInput, professionalInvestor:'1'});
  pass('professional_investor_is_bound_to_issuer_signature', !verifySignature(
    {...cred,subject:{...cred.subject,Professional_investor:false}},policy.issuerPk));
  const unapproved = sign({...cred.subject, Tax_residence:'36'},issuerSecret);
  assert(verifySignature(unapproved,policy.issuerPk));
  await rejected('valid_signature_on_nonmember_tax_residence_rejected', proofInput(unapproved,policy,randomBytes(32)));
  await rejected('duplicate_membership_policy_entries_rejected', {...input,allowedTaxResidences:['124','124','840']});
  console.log('\nIncorrect-input tests passed: every invalid case was rejected.\n');
}
function summarize(rows: Measurements[]) {
  return Object.fromEntries(Object.keys(rows[0]).map(k => {
    const values = rows.map(x=>x[k]); const sorted=[...values].sort((a,b)=>a-b);
    const mean=values.reduce((a,b)=>a+b,0)/values.length;
    const median=sorted.length%2 ? sorted[(sorted.length-1)/2] : (sorted[sorted.length/2-1]+sorted[sorted.length/2])/2;
    return [k,{n:values.length,mean,median,min:sorted[0],max:sorted.at(-1),
      sample_std:values.length>1?Math.sqrt(values.reduce((s,x)=>s+(x-mean)**2,0)/(values.length-1)):null}];
  }));
}

async function main() {
  const nIndex = process.argv.indexOf('--runs');
  const runs = nIndex<0 ? 3 : Number(process.argv[nIndex+1]);
  assert(Number.isInteger(runs) && runs>=1 && runs<=100, '--runs must be 1..100');
  console.log('Initializing command-line benchmark...');
  await systemInit(); save('schema.json',createSchema(),true);
  for (const tin of ['00123456789','AB-0012345','X'.repeat(31)]) {
    const encoded = encodeTaxId(tin);
    assert.equal(decodeTaxId(encoded.encoded,encoded.length),tin);
  }
  checks.text_tin_encoding_preserves_leading_zeros_and_letters = true;
  assert.throws(()=>encodeTaxId(''));
  assert.throws(()=>encodeTaxId('X'.repeat(32)));
  checks.invalid_tin_lengths_rejected = true;
  const issuer = newKeypair(); const secondIssuer = newKeypair();
  const unapprovedIssuer = newKeypair(); const taxAuthority = newKeypair();
  const approvedIssuerKeys: [Point, Point] = [issuer.publicKey,secondIssuer.publicKey];
  // Fictional demonstration TIN; the leading zeros are intentional.
  const subject: Subject = {KYC_checked:true,Professional_investor:true,Tax_residence:'124',Tax_ID:'00123456789'};
  let lastPres!: Presentation, lastPolicy!: Policy, lastCred!: Credential;
  for (let iteration=-1;iteration<runs;iteration++) {
    const m: Measurements = {};
    const issued = measured(()=>sign(subject,issuer.secret)); m.signature_issue_ms=issued.ms;
    const verified = measured(()=>verifySignature(issued.value,issuer.publicKey));
    m.signature_verification_ms=verified.ms; assert(verified.value);
    verify_and_store(issued.value,issuer.publicKey);
    const cred=getcredential(); assert(verifySignature(cred,issuer.publicKey));
    const p: Policy = {issuerPk:issuer.publicKey,taxAuthorityPk:taxAuthority.publicKey,
      allowedTaxResidences:['124','826','840'],nonce:BigInt('0x'+randomBytes(16).toString('hex')).toString()};
    const pres=await buildPresentation(cred,p,m);
    const verifiedPres=await timed(()=>verify_presentation(pres,trustedPolicy(p,approvedIssuerKeys)));
    assert(verifiedPres.value);m.offchain_verification_ms=verifiedPres.ms;
    const recovered=measured(()=>decrypt(pres,taxAuthority.secret)); m.decryption_ms=recovered.ms;
    assert.equal(recovered.value,cred.subject.Tax_ID);
    pass('tax_authority_decrypts_exact_signed_tin',true);
    const wrongKey=newKeypair();
    let wrongKeyRejected = false;
    try { wrongKeyRejected = decrypt(pres,wrongKey.secret)!==cred.subject.Tax_ID; }
    catch { wrongKeyRejected = true; }
    pass('different_tax_authority_key_does_not_recover_tin',wrongKeyRejected);
    if(iteration>=0) samples.push(m);
    console.log(iteration<0?'Warm-up verified.':`Run ${iteration+1}/${runs}: witness ${m.witness_generation_ms.toFixed(1)} ms; proof ${m.proof_generation_ms.toFixed(1)} ms; verify ${m.offchain_verification_ms.toFixed(1)} ms`);
    lastPres=pres;lastPolicy=p;lastCred=cred;
  }
  const sizes={
    credential_json_utf8_bytes:save('credential.json',lastCred),
    presentation_json_utf8_bytes:save('presentation.json',lastPres),
    proof_json_utf8_bytes:save('proof.json',lastPres.proof),
    public_signals_json_utf8_bytes:save('public_signals.json',lastPres.publicSignals),
    signature_packed_bytes:eddsa.packSignature({R8:lastCred.signature.R8.map(x=>F.e(BigInt(x))),S:BigInt(lastCred.signature.S)}).length,
    ciphertext_body_field_bytes:64, encryption_ephemeral_public_key_field_bytes:64,
    encryption_envelope_field_bytes:128,
  };
  save('policy.json',lastPolicy);
  const verifierPolicy = trustedPolicy(lastPolicy,approvedIssuerKeys);
  save('verifier_policy.json',verifierPolicy);
  save('tax_authority_decryption.json', {
    role:'tax authority', sample_only:true,
    recoveredTaxId:decrypt(lastPres,taxAuthority.secret),
    matchesSignedCredential:decrypt(lastPres,taxAuthority.secret)===lastCred.subject.Tax_ID,
    note:'Private demonstration result for the tax authority; not part of the public presentation.',
  },true);
  pass('valid_combined_proof_verifies_offchain',await verify_presentation(lastPres,verifierPolicy));
  const tampered={proof:lastPres.proof,publicSignals:[...lastPres.publicSignals]};
  tampered.publicSignals[2]=((BigInt(tampered.publicSignals[2])+1n)%FIELD).toString();
  pass('tampered_ciphertext_rejected_offchain',!(await verify_presentation(tampered,verifierPolicy)));
  pass('unexpected_nonce_rejected_offchain',!(await verify_presentation(lastPres,{...verifierPolicy,nonce:(BigInt(lastPolicy.nonce)+1n).toString()})));
  await invalidWitnessChecks(issuer.secret,lastCred,lastPolicy);
  console.log('Proving credentials from a second approved issuer and an unapproved issuer...');
  const secondCred = sign(subject,secondIssuer.secret);
  const secondPres = await buildPresentation(secondCred,{...lastPolicy,issuerPk:secondIssuer.publicKey});
  pass('second_approved_issuer_verifies_offchain',await verify_presentation(secondPres,verifierPolicy));
  assert.equal(decrypt(secondPres,taxAuthority.secret),secondCred.subject.Tax_ID);
  checks.second_issuer_tin_decryption_matches_signed_credential = true;
  const unapprovedCred = sign(subject,unapprovedIssuer.secret);
  const unapprovedPres = await buildPresentation(unapprovedCred,{...lastPolicy,issuerPk:unapprovedIssuer.publicKey});
  pass('unapproved_issuer_proof_is_cryptographically_valid_offchain',
    await groth16.verify(verificationKey,unapprovedPres.publicSignals,unapprovedPres.proof));
  pass('unapproved_issuer_rejected_offchain',!(await verify_presentation(unapprovedPres,verifierPolicy)));
  save('credential_issuer_b.json',secondCred);
  save('presentation_issuer_b.json',secondPres);
  save('presentation_unapproved_issuer.json',unapprovedPres);
  console.log('Compiling, deploying, and testing the Solidity verifier locally...');
  const evm=await onchain(lastPres,verifierPolicy,secondPres,unapprovedPres);
  const report={
    credential_schema:'KycProfessionalTaxDemo/v3',
    signed_attributes:['KYC_checked','Professional_investor','Tax_residence','Tax_ID'],
    wrapper_version:'two-approved-issuers/v4',
    approved_issuer_keys:approvedIssuerKeys,
    scope:'Signed KYC_checked, Professional_investor, Tax_residence and Tax_ID; proves KYC=true, professional investor=true, allowed tax residence, and encryption of the signed TIN for the configured tax authority. Wrapper accepts either of two approved issuer keys. Custom composition; no MetaMask, DID, registry, or token minting.',
    galactica_commit:UPSTREAM,
    environment:{node:process.version,platform:process.platform,arch:process.arch,cpu:os.cpus()[0]?.model,logical_cpus:os.cpus().length},
    configuration:{measured_runs:runs,warmup_runs:1,prover_single_thread:true,allowed_set_size:3,approved_issuer_count:2,
      timing_note:'Initialization, compilation, trusted setup, key generation, disk credential serialization, and deployment are excluded from per-operation samples. Witness generation includes the circuit computation. Proving time uses a precomputed witness. Total presentation includes explicit encryption, input preparation, witness generation and proving.'},
    setup:JSON.parse(fs.readFileSync(path.join(BUILD,'setup_metrics.json'),'utf8')),
    sizes:{...sizes,proof_abi_bytes:evm.proof_abi_bytes,public_signals_abi_bytes:evm.public_signals_abi_bytes,
      proof_and_public_signals_abi_bytes:evm.proof_abi_bytes+evm.public_signals_abi_bytes,
      submission_calldata_bytes:evm.submission_calldata_bytes},
    measurements_ms:summarize(samples),samples_ms:samples,evm,checks,
    size_note:'JSON sizes are actual compact UTF-8 serialization sizes for this sample. ABI sizes use uncompressed 32-byte field coordinates. The credential is a signed data object, not a minted ERC token. Keys, schema and proving artifacts are separate.',
  };
  save('benchmark.json',report,true);
  const csv='run,'+Object.keys(samples[0]).join(',')+'\n'+samples.map((m,i)=>[i+1,...Object.values(m)].join(',')).join('\n')+'\n';
  fs.writeFileSync(path.join(OUT,'timings.csv'),csv);
  console.log(JSON.stringify({sizes:report.sizes,measurements_ms:report.measurements_ms,
    verification_gas:evm.verification_call_gas_estimate,submission_gas:evm.submission_gas_used,
    checks_passed:Object.keys(checks).length},null,2));
  console.log('Saved results/benchmark.json and results/timings.csv');
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try { await main(); }
  finally {
    await localChain?.disconnect();
    await (globalThis as any).curve_bn128?.terminate();
    await (globalThis as any).curve_bls12381?.terminate();
  }
}
