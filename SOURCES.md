# Source provenance

Galactica upstream: https://github.com/Galactica-corp/galactica-monorepo

Pinned commit: `08dad664214dc96849cfb7e67130ed48b7699387`.

The `vendor/zk-certificates/` files were fetched directly from that commit. Their contents are unmodified; SHA-256 hashes are in `vendor/SHA256SUMS.json`. The standalone `lib/keyManagement.ts` extracts/adapts only `formatPrivKeyForBabyJub` and `generateEcdhSharedKey`, preserving their algorithm and avoiding full application/wallet dependencies.

Galactica's source files state GPL version 3 or later. This demo is distributed under GPL-3.0-or-later; the included LICENSE contains the GPL v3 text. Copyright notices on vendored files are retained. The custom circuit, orchestration, policy wrapper, documentation, and benchmark instrumentation were created for this demo.

Direct dependencies are pinned in `package.json` and transitive resolutions in `package-lock.json`. Their licenses and authors remain those supplied by each package.

The actual dependency functions and their upstream links are listed in `FUNCTION_REFERENCE.md`.
