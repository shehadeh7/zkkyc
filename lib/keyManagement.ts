// Extracted and adapted from Galactica keyManagement.ts, GPL-3.0-or-later.
// Upstream commit and unmodified original are in SOURCES.md and vendor/.
import createBlakeHash from 'blake-hash';
import { Scalar, utils } from 'ffjavascript';

/** Convert a 32-byte EdDSA seed to the scalar used by Galactica's circuits. */
export function formatPrivKeyForBabyJub(privKey: Buffer, eddsa: any): bigint {
  const pruned = eddsa.pruneBuffer(
    createBlakeHash('blake512').update(privKey).digest().slice(0, 32),
  );
  return Scalar.shr(utils.leBuff2int(pruned), 3);
}

/** Recipient secret + ephemeral sender public key derive the same ECDH key. */
export function generateEcdhSharedKey(privKey: Buffer, pubKey: any[], eddsa: any): string[] {
  return eddsa.babyJub.mulPointEscalar(pubKey, formatPrivKeyForBabyJub(privKey, eddsa))
    .map((x: any) => eddsa.F.toObject(x).toString());
}
