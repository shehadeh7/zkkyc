# Verified results — packaging v4.2

Clean installation with npm 11.4.2 (scripts enabled), TypeScript checking, circuit setup, and the complete demonstration passed on Linux. Native Windows execution has not been tested.

The bundled ganache distribution was replaced by an alias to @ganache/core@0.10.2. No ganache/node_modules bundled entries remain in the lockfile. Proof rules and wrapper are unchanged. All 36 cryptographic and contract checks passed with three measured runs and one warm-up.

## Sizes

| Representation | Bytes |
|---|---:|
| credential_json_utf8_bytes | 407 |
| presentation_json_utf8_bytes | 1529 |
| proof_json_utf8_bytes | 724 |
| public_signals_json_utf8_bytes | 778 |
| signature_packed_bytes | 64 |
| ciphertext_body_field_bytes | 64 |
| encryption_ephemeral_public_key_field_bytes | 64 |
| encryption_envelope_field_bytes | 128 |
| proof_abi_bytes | 256 |
| public_signals_abi_bytes | 416 |
| proof_and_public_signals_abi_bytes | 672 |
| submission_calldata_bytes | 676 |

## Median milliseconds

| Measurement | ms |
|---|---:|
| signature_issue_ms | 24.297 |
| signature_verification_ms | 24.484 |
| encryption_ms | 24.592 |
| witness_generation_ms | 136.656 |
| proof_generation_ms | 2995.108 |
| total_presentation_ms | 3156.545 |
| offchain_verification_ms | 19.252 |
| decryption_ms | 14.585 |

See results/benchmark.json for gas measurements and the individual checks.
