// The key forms of the algorithm registry of WMP Core section 5.4a: a public
// key as a JWS verifier that is not tied to WebCrypto's CryptoKey, the JWK
// forms a registry key travels in, and the RFC 7638 thumbprint over each key
// type's members.
//
// WebCrypto has no Ed448 in most browsers and ML-DSA only experimentally, so
// the registry's Ed448 keys are backed by @noble/curves and its ML-DSA keys by
// @noble/post-quantum (RFC 9964's parameter sets), while the curves WebCrypto
// does serve keep their native keys. Every key — whatever backs it — is one
// VerificationKey: the algorithm it verifies, the length of the signatures it
// verifies, its JWK members, and the verify itself.

import { ed448 } from "@noble/curves/ed448.js";
import { ml_dsa44, ml_dsa65, ml_dsa87, type DSA } from "@noble/post-quantum/ml-dsa.js";

/**
 * The JWS algorithms of the algorithm registry of WMP Core section 5.4a this
 * library implements: the ECDSA curves WebCrypto serves, Ed25519 under the
 * JOSE name `EdDSA` it already signs as (section 5.4a: the polymorphic name
 * is legacy, and the wire format proofs carry), the fully-specified `Ed448`
 * (RFC 9864 section 4.1.1) and the three ML-DSA identifiers (RFC 9964
 * section 8.1.4). Identifiers the registry lists but this library does not
 * implement — ES256K, the Brainpool and RSA families — fail closed (section
 * 5.4a: "it MUST refuse what it does not support, MUST NOT silently fall
 * back").
 */
export type RequestProofAlgorithm =
  | "ES256"
  | "ES384"
  | "ES512"
  | "EdDSA"
  | "Ed448"
  | "ML-DSA-44"
  | "ML-DSA-65"
  | "ML-DSA-87";

/** The ML-DSA identifiers of RFC 9964 section 8.1.4, which name the parameter set (FIPS 204). */
export type MlDsaAlgorithm = "ML-DSA-44" | "ML-DSA-65" | "ML-DSA-87";

/**
 * The registry identifiers this library implements (WMP Core section 5.4a),
 * with the data each carries: the WebCrypto import/verify parameters for the
 * algorithms WebCrypto backs, and the length of a JWS signature — the wire
 * format's own size, never a buffer size a surface may assume (section 5.4a:
 * an ML-DSA-87 signature is 4,627 bytes, roughly fifty times an ES256 one).
 *
 * @internal
 */
export const ALGORITHMS: Record<
  RequestProofAlgorithm,
  {
    /** The WebCrypto key import and signature verify parameters, when WebCrypto backs the algorithm. */
    webcrypto?: { importParams: EcKeyImportParams | Algorithm; verifyParams: EcdsaParams | Algorithm };
    /** The length of one JWS signature of this algorithm, in bytes. */
    size: number;
  }
> = {
  // The R||S sizes of RFC 7518 section 3.4, one per curve.
  ES256: {
    webcrypto: { importParams: { name: "ECDSA", namedCurve: "P-256" }, verifyParams: { name: "ECDSA", hash: "SHA-256" } },
    size: 64,
  },
  ES384: {
    webcrypto: { importParams: { name: "ECDSA", namedCurve: "P-384" }, verifyParams: { name: "ECDSA", hash: "SHA-384" } },
    size: 96,
  },
  ES512: {
    webcrypto: { importParams: { name: "ECDSA", namedCurve: "P-521" }, verifyParams: { name: "ECDSA", hash: "SHA-512" } },
    size: 132,
  },
  // RFC 8037 section 3.1 gives both Edwards curves the one JOSE alg "EdDSA".
  // Only an Ed25519 key is mapped to it (section 5.4a: legacy): an Ed448 key
  // signs as the fully-specified "Ed448", because the polymorphic identifier
  // alone would not say which curve signed — exactly what RFC 9864's
  // fully-specified names exist to fix.
  EdDSA: { webcrypto: { importParams: { name: "Ed25519" }, verifyParams: { name: "Ed25519" } }, size: 64 },
  Ed448: { size: 114 },
  // The sizes of RFC 9964 section 5 Table 1 (FIPS 204 Table 2).
  "ML-DSA-44": { size: 2420 },
  "ML-DSA-65": { size: 3309 },
  "ML-DSA-87": { size: 4627 },
};

const CURVE_ALGORITHMS: Record<string, RequestProofAlgorithm> = {
  "P-256": "ES256",
  "P-384": "ES384",
  "P-521": "ES512",
};

/**
 * A public key of the algorithm registry of WMP Core section 5.4a, as a JWS
 * verifier. One key fits exactly one registry identifier — the proof's
 * `alg` and the key must agree — and the key is not tied to WebCrypto's
 * `CryptoKey`: an Ed448 key is backed by @noble/curves and an ML-DSA key by
 * @noble/post-quantum, whatever environment the code runs in.
 */
export interface VerificationKey {
  /** The one registry algorithm this key verifies. */
  alg: RequestProofAlgorithm;
  /**
   * The length of one signature of this algorithm, in bytes: the algorithm's
   * own wire-format size (RFC 7518 section 3.4 for ECDSA, RFC 8032 sections
   * 5.1.1 and 5.2.1 for the Edwards curves, RFC 9964 section 5 Table 1 for
   * ML-DSA), carried as data per key. Nothing on a surface that carries a
   * registry signature may assume one size for all algorithms (WMP Core
   * section 5.4a).
   */
  signatureLength: number;
  /**
   * The JWK members this key's thumbprint covers, in the form its key type
   * defines: EC, RSA and oct per RFC 7638 section 3.2, OKP per RFC 8037
   * section 2, AKP per RFC 9964 section 6.
   */
  jwk(): Record<string, unknown> | Promise<Record<string, unknown>>;
  /**
   * Verifies a JWS signature over `input`. For the algorithms of RFC 8037 the
   * input is the JWS signing input signed with pure EdDSA and the empty
   * context (RFC 8037 section 3.1.1); for ML-DSA the ctx parameter is the
   * empty string (RFC 9964 section 5).
   */
  verify(input: Uint8Array, signature: Uint8Array): boolean | Promise<boolean>;
}

const encoder = new TextEncoder();

/** @internal */
export function toBase64(bytes: Uint8Array): string {
  let s = "";
  for (const b of bytes) s += String.fromCodePoint(b);
  return btoa(s);
}

/** @internal */
export function fromBase64(s: string): Uint8Array {
  const bin = atob(s);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.codePointAt(i)!;
  return out;
}

/** @internal */
export function toBase64Url(bytes: Uint8Array): string {
  return toBase64(bytes).replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", "");
}

/**
 * Decodes base64url, refusing a non-canonical encoding (RFC 4648 section 3.3:
 * the unused bits of the last character are zero) or one padded with `=`, as
 * JWK members are (RFC 7515 section 2).
 */
function memberBytes(value: unknown, what: string): Uint8Array {
  if (typeof value !== "string" || value === "" || !/^[A-Za-z0-9_-]+$/.test(value) || value.length % 4 === 1) {
    throw new Error(`${what} is not base64url`);
  }
  const out = fromBase64(value.replaceAll("-", "+").replaceAll("_", "/"));
  if (toBase64Url(out) !== value) throw new Error(`${what} is not base64url`);
  return out;
}

/** A string member of a JWK: present, and a string. */
function stringMember(jwk: Record<string, unknown>, name: string): string {
  if (!Object.hasOwn(jwk, name) || typeof jwk[name] !== "string") throw new Error(`the JWK member ${name} is missing or not a string`);
  return jwk[name] as string;
}

/**
 * The one registry algorithm a WebCrypto key serves (WMP Core section 5.4a):
 * an ECDSA key on P-256, P-384 or P-521, or an Ed25519 key — the only Edwards
 * curve WebCrypto names. A key of any other type or curve has no identifier
 * here and is refused, never fallen back from (section 5.4a).
 *
 * @internal
 */
export function algorithmOfKey(key: CryptoKey): RequestProofAlgorithm | undefined {
  if (key.algorithm.name === "Ed25519") return "EdDSA";
  if (key.algorithm.name === "ECDSA") return CURVE_ALGORITHMS[(key.algorithm as EcKeyAlgorithm).namedCurve];
  return undefined;
}

/** The ML-DSA implementation of an RFC 9964 identifier, which names the parameter set (FIPS 204). */
function mlDsaOf(alg: MlDsaAlgorithm): DSA {
  switch (alg) {
    case "ML-DSA-44":
      return ml_dsa44;
    case "ML-DSA-65":
      return ml_dsa65;
    case "ML-DSA-87":
      return ml_dsa87;
  }
}

/** The length of an ML-DSA public key of one parameter set, in bytes (RFC 9964 section 5 Table 1). */
const ML_DSA_PUBLIC_KEY_LENGTHS: Record<MlDsaAlgorithm, number> = {
  "ML-DSA-44": 1312,
  "ML-DSA-65": 1952,
  "ML-DSA-87": 2592,
};

/** The JWK `alg` an AKP key carries: the identifier names the parameter set (RFC 9964 section 3). */
function mlDsaAlgorithmOf(alg: string): MlDsaAlgorithm {
  if (!Object.hasOwn(ML_DSA_PUBLIC_KEY_LENGTHS, alg)) throw new Error(`the AKP alg ${alg} is not an ML-DSA identifier of the registry (RFC 9964 section 8.1.4)`);
  return alg as MlDsaAlgorithm;
}

/**
 * A VerificationKey for an Ed448 public key (RFC 8032 section 5.2.1: 57
 * bytes), backed by @noble/curves. Its registry identifier is the
 * fully-specified `Ed448` (RFC 9864 section 4.1.1; WMP Core section 5.4a) —
 * never the polymorphic `EdDSA`, which a JWS header cannot resolve to a
 * curve.
 */
export function ed448VerificationKey(publicKey: Uint8Array): VerificationKey {
  if (publicKey.length !== 57) throw new Error("an Ed448 public key is 57 bytes (RFC 8032 section 5.2.1)");
  return {
    alg: "Ed448",
    signatureLength: ALGORITHMS.Ed448.size,
    jwk: () => ({ kty: "OKP", crv: "Ed448", x: toBase64Url(publicKey) }),
    // Pure EdDSA, the empty context (RFC 8037 section 3.1.1): no context is
    // ever passed, and RFC 8032 section 7.4's contextualized vectors refuse.
    verify: (input, signature) => {
      try {
        return ed448.verify(signature, input, publicKey);
      } catch {
        return false; // a signature or key the curve cannot parse does not verify
      }
    },
  };
}

/**
 * A VerificationKey for an ML-DSA public key, backed by @noble/post-quantum.
 * The `alg` names the parameter set (RFC 9964 section 3: an AKP key's `alg` is
 * REQUIRED; FIPS 204): an ML-DSA-44 key verifies no other identifier, and
 * its public key has the set's length, checked here per RFC 9964 section
 * 7.3 ("all algorithm-related key parameters MUST be validated").
 */
export function mlDsaVerificationKey(alg: MlDsaAlgorithm, publicKey: Uint8Array): VerificationKey {
  const want = ML_DSA_PUBLIC_KEY_LENGTHS[alg];
  if (publicKey.length !== want) {
    throw new Error(`an ${alg} public key is ${want} bytes (RFC 9964 section 5 Table 1)`);
  }
  const dsa = mlDsaOf(alg);
  return {
    alg,
    signatureLength: ALGORITHMS[alg].size,
    jwk: () => ({ kty: "AKP", alg, pub: toBase64Url(publicKey) }),
    // Pure ML-DSA, the ctx parameter the empty string (RFC 9964 section 5).
    verify: (input, signature) => {
      try {
        return dsa.verify(signature, input, publicKey);
      } catch {
        return false; // a signature or key the set cannot parse does not verify
      }
    },
  };
}

/**
 * A VerificationKey for a WebCrypto key: an ECDSA key on P-256, P-384 or
 * P-521, or an Ed25519 key. A key of any other type or curve is refused —
 * the registry lists what it serves, and this library implements no fallback
 * (WMP Core section 5.4a).
 */
export function webCryptoVerificationKey(key: CryptoKey): VerificationKey {
  const alg = algorithmOfKey(key);
  if (alg === undefined) throw new Error("unsupported key for a registry algorithm");
  return {
    alg,
    signatureLength: ALGORITHMS[alg].size,
    jwk: async () => {
      if (key.algorithm.name === "Ed25519") {
        // WebCrypto exports an OKP key raw; the JWK is RFC 8037 section 2's
        // three public members.
        const raw = new Uint8Array(await crypto.subtle.exportKey("raw", key));
        return { kty: "OKP", crv: "Ed25519", x: toBase64Url(raw) };
      }
      const jwk = (await crypto.subtle.exportKey("jwk", key)) as Record<string, unknown>;
      // exportKey may add optional members (key_ops, ext); a thumbprint
      // covers only the required ones (RFC 7638 section 3.2).
      const members: Record<string, unknown> = {};
      for (const name of ["crv", "kty", "x", "y"]) if (Object.hasOwn(jwk, name)) members[name] = jwk[name];
      return members;
    },
    verify: async (input, signature) => {
      if (signature.length !== ALGORITHMS[alg].size) return false;
      try {
        return await crypto.subtle.verify(ALGORITHMS[alg].webcrypto!.verifyParams, key, signature as BufferSource, input as BufferSource);
      } catch {
        return false;
      }
    },
  };
}

/**
 * The JWK members a key's thumbprint covers, in the form its key type
 * defines (RFC 7638 section 3.2, RFC 8037 section 2, RFC 9964 section 6) —
 * the form a DID Document's `publicKeyJwk` or a `cnf.jwk` carries, and what
 * RFC 7638's thumbprint hashes. A `CryptoKey` is wrapped; a VerificationKey
 * carries its own members.
 */
export async function verificationKeyJwk(key: CryptoKey | VerificationKey): Promise<Record<string, unknown>> {
  const vk = isVerificationKey(key) ? key : webCryptoVerificationKey(key);
  return vk.jwk();
}

/** Whether `key` is a VerificationKey rather than a WebCrypto `CryptoKey`. @internal */
export function isVerificationKey(key: CryptoKey | VerificationKey): key is VerificationKey {
  return typeof (key as VerificationKey).verify === "function";
}

// --- minimal DER reading: OIDs and subjectPublicKeyInfo --------------------

function readTlv(der: Uint8Array, at: number): { tag: number; start: number; end: number } {
  if (at + 2 > der.length) throw new Error("truncated");
  const tag = der[at];
  let len = der[at + 1];
  let start = at + 2;
  if (len & 0x80) {
    const n = len & 0x7f;
    if (n === 0 || n > 4 || start + n > der.length) throw new Error("bad length");
    len = 0;
    for (let i = 0; i < n; i++) len = len * 256 + der[start + i];
    start += n;
  }
  if (start + len > der.length) throw new Error("truncated");
  return { tag, start, end: start + len };
}

/**
 * Returns the DER subjectPublicKeyInfo of an X.509 certificate. @internal
 */
export function certificateSpki(der: Uint8Array): Uint8Array {
  const cert = readTlv(der, 0);
  if (cert.tag !== 0x30 || cert.end !== der.length) throw new Error("not a certificate");
  const tbs = readTlv(der, cert.start);
  if (tbs.tag !== 0x30) throw new Error("not a certificate");
  let at = tbs.start;
  let field = readTlv(der, at);
  if (field.tag === 0xa0) {
    // the explicit version
    at = field.end;
    field = readTlv(der, at);
  }
  // serialNumber, signature, issuer, validity, subject
  for (let i = 0; i < 5; i++) {
    at = field.end;
    if (at >= tbs.end) throw new Error("not a certificate");
    field = readTlv(der, at);
  }
  if (field.tag !== 0x30 || field.end > tbs.end) throw new Error("not a certificate");
  return der.slice(at, field.end);
}

/**
 * Reads a subjectPublicKeyInfo of the shape RFC 8410 section 3 and RFC 9881
 * section 2 define: `SEQUENCE { SEQUENCE { OID }, BIT STRING }` — the
 * AlgorithmIdentifier's parameters MUST be absent — and returns the OID's
 * content bytes and the raw public key the BIT STRING carries (its first
 * octet, the count of unused bits, zero).
 */
function readSpki(spki: Uint8Array): { oid: Uint8Array; key: Uint8Array } {
  const top = readTlv(spki, 0);
  if (top.tag !== 0x30 || top.end !== spki.length) throw new Error("not a subjectPublicKeyInfo");
  const alg = readTlv(spki, top.start);
  if (alg.tag !== 0x30) throw new Error("not a subjectPublicKeyInfo");
  const oid = readTlv(spki, alg.start);
  if (oid.tag !== 0x06 || oid.end !== alg.end) throw new Error("the algorithm parameters are not absent");
  const bits = readTlv(spki, alg.end);
  if (bits.tag !== 0x03 || bits.end !== top.end || spki[bits.start] !== 0) throw new Error("the public key is not a BIT STRING with no unused bits");
  return { oid: spki.slice(oid.start, oid.end), key: spki.slice(bits.start + 1, bits.end) };
}

const OID_HEX: Record<string, Uint8Array> = {
  // id-Ed448 = 1.3.101.113 (RFC 8410 section 3).
  Ed448: Uint8Array.of(0x2b, 0x65, 0x71),
  // id-ml-dsa-44/65/87 = 2.16.840.1.101.3.4.3.17/18/19 (RFC 9881 section 2).
  "ML-DSA-44": Uint8Array.of(0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x11),
  "ML-DSA-65": Uint8Array.of(0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12),
  "ML-DSA-87": Uint8Array.of(0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x13),
};

function equalBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}

/**
 * The verification key of a DER subjectPublicKeyInfo for one registry
 * algorithm (WMP Core section 5.4a): the leaf of a proof's `x5c` chain. The
 * ECDSA curves and Ed25519 import through WebCrypto; Ed448 reads its RFC
 * 8410 form (OID 1.3.101.113, the raw 57-byte key in the BIT STRING) and
 * ML-DSA its RFC 9881 form (OID 2.16.840.1.101.3.4.3.17/18/19, the raw key
 * of the parameter set) — no environment provides those as CryptoKeys.
 *
 * Throws when the key does not fit `alg`: the SPKI names its algorithm, and a
 * key of another algorithm is refused, never relabelled (section 5.4a).
 */
export async function verificationKeyFromSpki(spki: Uint8Array, alg: RequestProofAlgorithm): Promise<VerificationKey> {
  const webcrypto = ALGORITHMS[alg].webcrypto;
  if (webcrypto) {
    const key = await crypto.subtle.importKey("spki", spki as BufferSource, webcrypto.importParams, true, ["verify"]);
    return webCryptoVerificationKey(key);
  }
  const { oid, key } = readSpki(spki);
  const want = OID_HEX[alg];
  if (want === undefined || !equalBytes(oid, want)) {
    throw new Error(`the key is not an ${alg} key`);
  }
  return alg === "Ed448" ? ed448VerificationKey(key) : mlDsaVerificationKey(alg as MlDsaAlgorithm, key);
}

// --- JWK import --------------------------------------------------------------

/**
 * The JWK members that carry private material. A JWK that carries one is not
 * a public key: `d` MUST NOT be present in a public OKP key (RFC 8037 section
 * 2) nor a public EC key (RFC 7518 section 6.2.2), `priv` MUST NOT be
 * present in an AKP public key (RFC 9964 section 3), and the RSA private
 * parameters are private (RFC 7518 sections 6.3.2 and 6.3.3).
 */
const JWK_PRIVATE_MEMBERS = ["d", "dp", "dq", "oth", "p", "priv", "q", "qi"];

/**
 * The verification key of a public JWK — a DID Document's `publicKeyJwk`
 * behind a `kid`, a `cnf.jwk`, a key a deployment publishes — in the forms
 * the registry's key types define (WMP Core section 5.4a):
 *
 * - `kty` `EC` with `crv` `P-256`/`P-384`/`P-521` (RFC 7518 section 6.2),
 *   imported through WebCrypto;
 * - `kty` `OKP` with `crv` `Ed25519` (RFC 8037 section 2, through WebCrypto)
 *   or `crv` `Ed448` (RFC 8037 section 2, through @noble/curves);
 * - `kty` `AKP` with `alg` REQUIRED — one of RFC 9964's ML-DSA identifiers —
 *   and the raw public key in `pub` (RFC 9964 section 3, through
 *   @noble/post-quantum).
 *
 * Everything else is refused: the agreement curves X25519 and X448, which RFC
 * 8037 section 3.2 forbids for signing; key types the registry lists but
 * this library does not implement (the RSA family) and key types outside it
 * — fail closed (WMP Core section 5.4a) — and a JWK that carries private
 * material, which no public key arrives with.
 */
export async function verificationKeyFromJwk(jwk: Record<string, unknown>): Promise<VerificationKey> {
  for (const member of JWK_PRIVATE_MEMBERS) {
    if (Object.hasOwn(jwk, member)) throw new Error(`the JWK carries the private member ${member}`);
  }
  const kty = stringMember(jwk, "kty");
  if (kty === "EC") {
    const crv = stringMember(jwk, "crv");
    const alg = CURVE_ALGORITHMS[crv];
    if (alg === undefined) throw new Error(`the EC curve ${crv} is not in the registry of algorithms this library implements`);
    // Only the public members (RFC 7518 section 6.2.1): key_ops a publisher
    // set for another surface must not refuse the import here.
    const ec = { kty, crv, x: stringMember(jwk, "x"), y: stringMember(jwk, "y") };
    let key: CryptoKey;
    try {
      key = await crypto.subtle.importKey("jwk", ec as unknown as JsonWebKey, ALGORITHMS[alg].webcrypto!.importParams, true, ["verify"]);
    } catch {
      throw new Error("the EC JWK does not carry a public key of its curve");
    }
    return webCryptoVerificationKey(key);
  }
  if (kty === "OKP") {
    const crv = stringMember(jwk, "crv");
    if (crv === "Ed25519") {
      memberBytes(jwk.x, "x"); // canonical base64url, before WebCrypto's own reading
      let key: CryptoKey;
      try {
        key = await crypto.subtle.importKey("jwk", { kty, crv, x: stringMember(jwk, "x") } as unknown as JsonWebKey, { name: "Ed25519" }, true, ["verify"]);
      } catch {
        throw new Error("the OKP JWK does not carry an Ed25519 public key");
      }
      return webCryptoVerificationKey(key);
    }
    if (crv === "Ed448") {
      return ed448VerificationKey(memberBytes(jwk.x, "x"));
    }
    if (crv === "X25519" || crv === "X448") throw new Error(`the OKP curve ${crv} is an agreement curve and MUST NOT be used for signing (RFC 8037 section 3.2)`);
    throw new Error(`the OKP curve ${crv} is not in the registry of algorithms this library implements`);
  }
  if (kty === "AKP") {
    const alg = mlDsaAlgorithmOf(stringMember(jwk, "alg"));
    return mlDsaVerificationKey(alg, memberBytes(jwk.pub, "pub"));
  }
  throw new Error(`the key type ${kty} is not implemented for registry signatures (WMP Core section 5.4a: fail closed)`);
}

// --- RFC 7638 thumbprint -------------------------------------------------------

/**
 * The required thumbprint members of each JWK key type, in the lexicographic
 * order of RFC 7638 section 3.3: EC, RSA and oct per RFC 7638 section 3.2,
 * OKP per RFC 8037 section 2, AKP per RFC 9964 section 6.
 */
const THUMBPRINT_MEMBERS: Record<string, string[]> = {
  EC: ["crv", "kty", "x", "y"],
  RSA: ["e", "kty", "n"],
  oct: ["k", "kty"],
  OKP: ["crv", "kty", "x"],
  AKP: ["alg", "kty", "pub"],
};

/**
 * The base64url SHA-256 JWK thumbprint of RFC 7638 section 3: the hash of the
 * key's required members, lexicographically ordered, with no whitespace and
 * nothing escaped (RFC 7638 section 3.3). Every member of the key type's set
 * is required — a JWK that misses one has no thumbprint at all, never one
 * over the members that remain.
 */
export async function jwkThumbprint(jwk: Record<string, unknown>): Promise<string> {
  const kty = stringMember(jwk, "kty");
  const members = THUMBPRINT_MEMBERS[kty];
  if (members === undefined) throw new Error(`the key type ${kty} has no thumbprint members (RFC 7638 section 3.2)`);
  // RFC 7638 section 3.3: a member whose value needs escaping has no
  // thumbprint. The members a registry key carries are printable ASCII
  // without the quote and the backslash (RFC 7638 section 6's rule for
  // registered names and values).
  for (const name of members) {
    const value = stringMember(jwk, name);
    if (!/^[\x21\x23-\x5b\x5d-\x7e]*$/.test(value)) {
      throw new Error(`the JWK member ${name} is not representable in a thumbprint (RFC 7638 section 3.3)`);
    }
  }
  const canonical = `{${members.map((name) => JSON.stringify(name) + ":" + JSON.stringify(jwk[name])).join(",")}}`;
  const digest = await crypto.subtle.digest("SHA-256", encoder.encode(canonical) as BufferSource);
  return toBase64Url(new Uint8Array(digest));
}
