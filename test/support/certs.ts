/** Certificate-shaped DER around a public key, for tests that leave chain validation to the caller. */

function tlv(tag: number, ...parts: Uint8Array[]): Uint8Array {
  const len = parts.reduce((n, p) => n + p.length, 0);
  let head: number[];
  if (len < 128) head = [tag, len];
  else if (len < 256) head = [tag, 0x81, len];
  else head = [tag, 0x82, len >> 8, len & 0xff];
  const out = new Uint8Array(head.length + len);
  out.set(head);
  let at = head.length;
  for (const p of parts) {
    out.set(p, at);
    at += p.length;
  }
  return out;
}

/** A certificate-shaped DER structure around a subjectPublicKeyInfo. */
export function certAroundSpki(spki: Uint8Array): Uint8Array {
  const empty = tlv(0x30);
  const tbs = tlv(0x30, tlv(0xa0, tlv(0x02, new Uint8Array([2]))), tlv(0x02, new Uint8Array([1])), empty, empty, empty, empty, spki);
  return tlv(0x30, tbs, empty, tlv(0x03, new Uint8Array([0])));
}

export async function certFor(pub: CryptoKey): Promise<Uint8Array> {
  const spki = new Uint8Array(await crypto.subtle.exportKey("spki", pub));
  return certAroundSpki(spki);
}

export function ecKey(curve = "P-256"): Promise<CryptoKeyPair> {
  return crypto.subtle.generateKey({ name: "ECDSA", namedCurve: curve }, true, ["sign", "verify"]);
}

/**
 * The RFC 8410 section 3/4 subjectPublicKeyInfo of an Ed448 public key: the
 * OID 1.3.101.113 with the parameters absent, the raw 57-byte key in the BIT
 * STRING.
 */
export function ed448Spki(publicKey: Uint8Array): Uint8Array {
  return tlv(0x30, tlv(0x30, tlv(0x06, Uint8Array.of(0x2b, 0x65, 0x71))), tlv(0x03, new Uint8Array([0]), publicKey));
}

/**
 * The RFC 9881 section 2/4 subjectPublicKeyInfo of an ML-DSA public key: the
 * OID 2.16.840.1.101.3.4.3.17/18/19 with the parameters absent, the raw key
 * of the parameter set in the BIT STRING.
 */
export function mlDsaSpki(alg: "ML-DSA-44" | "ML-DSA-65" | "ML-DSA-87", publicKey: Uint8Array): Uint8Array {
  const oids = {
    "ML-DSA-44": [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x11],
    "ML-DSA-65": [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12],
    "ML-DSA-87": [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x13],
  } as const;
  return tlv(0x30, tlv(0x30, tlv(0x06, Uint8Array.of(...oids[alg]))), tlv(0x03, new Uint8Array([0]), publicKey));
}
