// Per-request proof for HTTPS sessions (WMP Core section 4.4.8).
//
// A compact JWS, modelled on DPoP (RFC 9449), that binds one HTTP request to
// one WMP session and proves possession of the key the session was
// authenticated with. It is sent as "Authorization: DPoP <proof>".
//
// The proof's `alg` is drawn from the algorithm registry (WMP Core section
// 5.4a); the key forms, the JWK import and the RFC 7638 thumbprint live in
// ./key.ts, one dispatch point for every registry algorithm this library
// implements.

import { ed448 } from "@noble/curves/ed448.js";
import { ml_dsa44, ml_dsa65, ml_dsa87 } from "@noble/post-quantum/ml-dsa.js";
import {
  ALGORITHMS,
  algorithmOfKey,
  certificateSpki,
  fromBase64,
  isVerificationKey,
  toBase64,
  toBase64Url,
  verificationKeyFromSpki,
  webCryptoVerificationKey,
  type MlDsaAlgorithm,
  type RequestProofAlgorithm,
  type VerificationKey,
} from "./key.js";

export {
  ALGORITHMS,
  algorithmOfKey,
  certificateSpki,
  fromBase64,
  isVerificationKey,
  toBase64,
  toBase64Url,
  verificationKeyFromSpki,
  webCryptoVerificationKey,
} from "./key.js";
export type { MlDsaAlgorithm, RequestProofAlgorithm, VerificationKey } from "./key.js";

/** The "typ" header parameter of a proof. */
export const REQUEST_PROOF_TYPE = "wmp-proof+jwt";
/** The Authorization scheme a proof is sent under. */
export const REQUEST_PROOF_SCHEME = "DPoP";
/** Default clock-skew tolerance in seconds (WMP Core section 8.5.1). */
export const REQUEST_PROOF_SKEW_SECONDS = 30;

/** A proof that does not pass verification. A server answers the request with 401. */
export class RequestProofError extends Error {
  constructor(reason: string) {
    super(`invalid request proof: ${reason}`);
    this.name = "RequestProofError";
  }
}

/** Signs the JWS signing input of a proof. */
export interface RequestProofSigner {
  /** The JWS "alg" of the signatures `sign` makes. */
  alg: RequestProofAlgorithm;
  /** Returns the JWS signature over `input` (for ECDSA the fixed-width R||S form). */
  sign(input: Uint8Array): Uint8Array | Promise<Uint8Array>;
}

/** The payload of a proof. */
export interface RequestProofClaims {
  /** The HTTP request method. */
  htm: string;
  /** The HTTP request URI without query and fragment. */
  htu: string;
  /** Issuance time, unix seconds. */
  iat: number;
  /** Unique identifier of this proof. */
  jti: string;
  /** The WMP session the proof is bound to. Absent in the proof of a wmp.session.create. */
  sid?: string;
  /** base64url SHA-256 of the access token the request also carries (RFC 9449 section 4.2). */
  ath?: string;
}

export interface CreateRequestProofOptions {
  signer: RequestProofSigner;
  /**
   * The certificate chain of the key, leaf first: DER bytes or base64 DER.
   * Set it for sessions authenticated with x5c.
   */
  x5c?: Array<string | Uint8Array>;
  /** The DID Document key id. Set it, instead of `x5c`, for signed_challenge sessions. */
  kid?: string;
  /** The HTTP method of the request. */
  method: string;
  /** The absolute request URL. Its query and fragment are left out of `htu`. */
  url: string;
  /** The WMP session of the request. Left out only for a wmp.session.create, whose proof carries no `sid`. */
  sessionId?: string;
  /** The bearer token the request also carries; its hash becomes `ath`. */
  accessToken?: string;
  /** Current time in unix seconds. Default: the system clock. */
  now?: () => number;
}

const encoder = new TextEncoder();
const decoder = new TextDecoder("utf-8", { fatal: true });

function fromBase64Url(s: string, what: string): Uint8Array {
  if (!/^[A-Za-z0-9_-]*$/.test(s) || s.length % 4 === 1) throw new RequestProofError(`${what} encoding`);
  const out = fromBase64(s.replaceAll("-", "+").replaceAll("_", "/"));
  // Canonical only: the unused bits of the last character are zero.
  if (toBase64Url(out) !== s) throw new RequestProofError(`${what} encoding`);
  return out;
}

async function tokenHash(token: string): Promise<string> {
  return toBase64Url(new Uint8Array(await crypto.subtle.digest("SHA-256", encoder.encode(token))));
}

/**
 * The `htu` form of a URL: scheme and host in lower case, the default port
 * removed. With `strip` the query and fragment are dropped; without it a URL
 * that carries either is refused.
 */
function normalizeUrl(raw: string, strip: boolean): string {
  let u: URL;
  try {
    u = new URL(raw);
  } catch {
    throw new Error("not an absolute URL");
  }
  if ((u.protocol !== "https:" && u.protocol !== "http:") || u.username !== "" || u.password !== "") {
    throw new Error("not an absolute http(s) URL");
  }
  if (!strip && (raw.includes("?") || raw.includes("#"))) {
    throw new Error("htu carries a query or fragment");
  }
  return `${u.protocol}//${u.host}${u.pathname}`;
}

/** The JCS (RFC 8785) serialisation of the claims. */
function canonicalClaims(c: RequestProofClaims): string {
  const members: Array<[string, string | number]> = [];
  if (c.ath !== undefined) members.push(["ath", c.ath]);
  members.push(["htm", c.htm], ["htu", c.htu], ["iat", c.iat], ["jti", c.jti]);
  if (c.sid !== undefined) members.push(["sid", c.sid]);
  const body = members.map(([k, v]) => JSON.stringify(k) + ":" + JSON.stringify(v)).join(",");
  return `{${body}}`;
}

/** A signer for a WebCrypto private key (ECDSA P-256, P-384, P-521 or Ed25519). */
export function webCryptoProofSigner(key: CryptoKey): RequestProofSigner {
  const alg = algorithmOfKey(key);
  if (alg === undefined) throw new Error("unsupported key for a request proof");
  const params = ALGORITHMS[alg].webcrypto!.verifyParams;
  return {
    alg,
    sign: async (input) => new Uint8Array(await crypto.subtle.sign(params, key, input as BufferSource)),
  };
}

/**
 * A signer for an Ed448 private key (RFC 8032 section 5.2.5: 57 bytes, the
 * `d` member of its RFC 8037 section 2 OKP JWK), backed by @noble/curves —
 * WebCrypto has no Ed448 in most browsers. The JWS `alg` is the
 * fully-specified `Ed448` (RFC 9864 section 4.1.1; WMP Core section 5.4a),
 * never the polymorphic `EdDSA`: the identifier alone could not say which
 * curve signed. Ed448 signs the JWS signing input itself, with pure EdDSA
 * and the empty context (RFC 8037 section 3.1.1); RFC 8032 section 7.4's
 * contextualized vectors do not verify through this signer.
 */
export function ed448ProofSigner(secretKey: Uint8Array): RequestProofSigner {
  // Validates the length and gives the public key; the signer refuses a
  // malformed key here, not at the first proof.
  ed448.getPublicKey(secretKey);
  return {
    alg: "Ed448",
    sign: (input) => ed448.sign(input, secretKey),
  };
}

/**
 * A signer for an ML-DSA private key, backed by @noble/post-quantum. The key
 * is the 32-byte seed of RFC 9964 section 4 (the `priv` member of an AKP
 * JWK), from which the parameter set's expanded private key is derived; `alg`
 * names the parameter set (FIPS 204) and an ML-DSA-44 key signs no other
 * identifier. ML-DSA signs the JWS signing input itself, pure, with the ctx
 * parameter the empty string (RFC 9964 section 5), and — FIPS 204 permits
 * deterministic and randomized signing, and a verifier cannot tell them
 * apart (RFC 9881 section 9) — deterministically: the signature is a function
 * of the key and the input alone, with no randomness source required at
 * signing time.
 */
export function mlDsaProofSigner(alg: MlDsaAlgorithm, seed: Uint8Array): RequestProofSigner {
  const dsa = alg === "ML-DSA-44" ? ml_dsa44 : alg === "ML-DSA-65" ? ml_dsa65 : ml_dsa87;
  const { secretKey } = dsa.keygen(seed);
  return {
    alg,
    sign: (input) => dsa.sign(input, secretKey, { extraEntropy: false }),
  };
}

/** Makes a compact JWS proof for one request. */
export async function createRequestProof(opts: CreateRequestProofOptions): Promise<string> {
  const hasChain = opts.x5c !== undefined && opts.x5c.length > 0;
  const hasKid = opts.kid !== undefined && opts.kid !== "";
  if (hasChain === hasKid) throw new Error("exactly one of x5c and kid is required");
  if (!opts.method) throw new Error("method is required");
  if (opts.sessionId === "") throw new Error("session id is empty");
  if (!(opts.signer.alg in ALGORITHMS)) throw new Error(`unsupported algorithm ${String(opts.signer.alg)}`);

  const header: Record<string, unknown> = { alg: opts.signer.alg, typ: REQUEST_PROOF_TYPE };
  if (hasKid) header.kid = opts.kid;
  else header.x5c = opts.x5c!.map((c) => (typeof c === "string" ? c : toBase64(c)));

  const claims: RequestProofClaims = {
    htm: opts.method,
    htu: normalizeUrl(opts.url, true),
    iat: opts.now ? Math.floor(opts.now()) : Math.floor(Date.now() / 1000),
    jti: toBase64Url(crypto.getRandomValues(new Uint8Array(16))),
  };
  if (opts.sessionId !== undefined) claims.sid = opts.sessionId;
  if (opts.accessToken) claims.ath = await tokenHash(opts.accessToken);

  const input = `${toBase64Url(encoder.encode(JSON.stringify(header)))}.${toBase64Url(encoder.encode(canonicalClaims(claims)))}`;
  const sig = await opts.signer.sign(encoder.encode(input));
  return `${input}.${toBase64Url(sig)}`;
}

/** The proof in an Authorization header value, or undefined when it does not use the DPoP scheme. */
export function requestProofFromHeader(authorization: string | null | undefined): string | undefined {
  const m = /^dpop +(\S+) *$/i.exec(authorization ?? "");
  return m ? m[1] : undefined;
}

/** What a proof must be bound to. */
export interface RequestProofExpectation {
  /** The method of the request the proof arrived on. */
  method: string;
  /** The URL the request was sent to, as the client saw it. */
  url: string;
  /**
   * The session the request names. When it is undefined and `noSession` is not
   * set the `sid` claim is not compared and the caller MUST compare the
   * returned `claims.sid` itself.
   */
  sessionId?: string;
  /** The request names no session (wmp.session.create): the proof must carry no `sid`. */
  noSession?: boolean;
  /**
   * The bearer token the request also carries. When set, the proof must carry
   * its hash in `ath`; when not, a proof with an `ath` is refused.
   */
  accessToken?: string;
}

export interface VerifyRequestProofOptions {
  /**
   * Validates an `x5c` chain (DER, leaf first) against the trust anchors and
   * throws when it does not hold. A proof with a chain is refused when this
   * is not set.
   */
  verifyChain?: (chain: Uint8Array[]) => void | Promise<void>;
  /**
   * Returns the public key of a `kid` (a DID Document key id), or undefined: a
   * WebCrypto `CryptoKey` or a {@link VerificationKey} — an Ed448 or ML-DSA
   * key WebCrypto does not serve, or the result of `verificationKeyFromJwk`.
   * A proof with a kid is refused when this is not set.
   */
  resolveKey?: (kid: string) => (CryptoKey | VerificationKey) | undefined | Promise<(CryptoKey | VerificationKey) | undefined>;
  /** Accepted algorithms. Default: every registry algorithm this library implements (WMP Core section 5.4a). */
  algorithms?: RequestProofAlgorithm[];
  /** Clock-skew tolerance on `iat`, seconds. Default 30. */
  skewSeconds?: number;
  /** Detects a proof presented twice. */
  replay?: RequestProofReplayCache;
  /** Current time in unix seconds. Default: the system clock. */
  now?: () => number;
}

/** Remembers proof identifiers for as long as a proof stays inside the skew window. */
export interface RequestProofReplayCache {
  /** Records `key` until `expires` (unix seconds) and reports whether it was already recorded. */
  seen(key: string, expires: number): boolean | Promise<boolean>;
}

/** A verified proof. */
export interface VerifiedRequestProof {
  alg: RequestProofAlgorithm;
  claims: RequestProofClaims;
  /** The validated `x5c` chain as DER, leaf first. Undefined for a `kid` proof. */
  chain?: Uint8Array[];
  /** The `kid` header. Undefined for an `x5c` proof. */
  kid?: string;
  /**
   * The verification key that verified the signature: a VerificationKey,
   * whatever backs the algorithm (a `CryptoKey` a resolver returned is
   * wrapped). The caller still matches the returned identity (the leaf
   * certificate's SAN, or the key id) to the principal the session was
   * created under.
   */
  key: VerificationKey;
}

function parseObject(bytes: Uint8Array, what: string): Record<string, unknown> {
  let v: unknown;
  try {
    v = JSON.parse(decoder.decode(bytes));
  } catch {
    throw new RequestProofError(`${what} is not JSON`);
  }
  if (typeof v !== "object" || v === null || Array.isArray(v)) throw new RequestProofError(`${what} is not a JSON object`);
  return v as Record<string, unknown>;
}

function stringMember(o: Record<string, unknown>, name: string): string {
  const v = Object.hasOwn(o, name) ? o[name] : undefined;
  if (typeof v !== "string" || v === "") throw new RequestProofError(`${name} is not a non-empty string`);
  return v;
}

// --- the key a proof names: the leaf of its x5c chain, or the key of its kid -

function parseChain(v: unknown): Uint8Array[] {
  if (!Array.isArray(v) || v.length === 0) throw new RequestProofError("x5c is not a non-empty array");
  return v.map((e) => {
    if (typeof e !== "string" || !/^[A-Za-z0-9+/]+={0,2}$/.test(e) || e.length % 4 !== 0) {
      throw new RequestProofError("x5c entry is not base64 DER");
    }
    return fromBase64(e);
  });
}

interface ProofKey {
  key: VerificationKey;
  chain?: Uint8Array[];
  kid?: string;
}

/** Checks the protected header and returns its algorithm. */
function headerAlgorithm(header: Record<string, unknown>, opts: VerifyRequestProofOptions): RequestProofAlgorithm {
  const alg = stringMember(header, "alg") as RequestProofAlgorithm;
  if (stringMember(header, "typ") !== REQUEST_PROOF_TYPE) throw new RequestProofError(`typ is not ${REQUEST_PROOF_TYPE}`);
  const accepted = opts.algorithms ?? (Object.keys(ALGORITHMS) as RequestProofAlgorithm[]);
  if (!Object.hasOwn(ALGORITHMS, alg) || !accepted.includes(alg)) throw new RequestProofError(`algorithm ${alg} is not accepted`);
  if (Object.hasOwn(header, "crit")) throw new RequestProofError("crit is not supported");
  return alg;
}

async function chainKey(header: Record<string, unknown>, alg: RequestProofAlgorithm, opts: VerifyRequestProofOptions): Promise<ProofKey> {
  const chain = parseChain(header.x5c);
  if (!opts.verifyChain) throw new RequestProofError("x5c proofs are not accepted");
  try {
    return { chain, key: await verificationKeyFromSpki(certificateSpki(chain[0]), alg) };
  } catch {
    throw new RequestProofError(`leaf key does not fit algorithm ${alg}`);
  }
}

async function resolvedKey(header: Record<string, unknown>, alg: RequestProofAlgorithm, opts: VerifyRequestProofOptions): Promise<ProofKey> {
  const kid = stringMember(header, "kid");
  if (!opts.resolveKey) throw new RequestProofError("kid proofs are not accepted");
  let key: (CryptoKey | VerificationKey) | undefined;
  try {
    key = await opts.resolveKey(kid);
  } catch {
    key = undefined;
  }
  if (!key) throw new RequestProofError("kid does not resolve");
  let vk: VerificationKey;
  try {
    vk = isVerificationKey(key) ? key : webCryptoVerificationKey(key);
  } catch {
    throw new RequestProofError(`key does not fit algorithm ${alg}`);
  }
  if (vk.alg !== alg) throw new RequestProofError(`key does not fit algorithm ${alg}`);
  return { kid, key: vk };
}

/** The key the header names: the leaf of its x5c chain, or the key of its kid. */
function proofKey(header: Record<string, unknown>, alg: RequestProofAlgorithm, opts: VerifyRequestProofOptions): Promise<ProofKey> {
  const hasChain = Object.hasOwn(header, "x5c");
  if (hasChain === Object.hasOwn(header, "kid")) throw new RequestProofError("exactly one of x5c and kid is required");
  return hasChain ? chainKey(header, alg, opts) : resolvedKey(header, alg, opts);
}

async function checkSignature(key: VerificationKey, input: string, sig: Uint8Array): Promise<void> {
  // The size is the algorithm's own, carried by the key — an ML-DSA-87 proof's
  // signature is 4,627 bytes and no fixed-size buffer may assume less (WMP
  // Core section 5.4a).
  if (sig.length !== key.signatureLength) throw new RequestProofError("signature length");
  let valid = false;
  try {
    valid = await key.verify(encoder.encode(input), sig);
  } catch {
    valid = false;
  }
  if (!valid) throw new RequestProofError("signature");
}

function parseClaims(payload: Record<string, unknown>): RequestProofClaims {
  const iat = Object.hasOwn(payload, "iat") ? payload.iat : undefined;
  if (typeof iat !== "number" || !Number.isSafeInteger(iat)) throw new RequestProofError("iat is not an integer");
  const claims: RequestProofClaims = {
    htm: stringMember(payload, "htm"),
    htu: stringMember(payload, "htu"),
    iat,
    jti: stringMember(payload, "jti"),
  };
  // `sid` is omitted on a wmp.session.create; when present it is a non-empty string.
  if (Object.hasOwn(payload, "sid")) claims.sid = stringMember(payload, "sid");
  if (Object.hasOwn(payload, "ath")) claims.ath = stringMember(payload, "ath");
  return claims;
}

/** Checks that the claims name the session, the request and the access token. */
async function checkBinding(claims: RequestProofClaims, expect: RequestProofExpectation): Promise<void> {
  if (expect.noSession && (expect.sessionId !== undefined || claims.sid !== undefined)) {
    throw new RequestProofError("sid on a request that names no session");
  }
  if (expect.sessionId !== undefined && claims.sid !== expect.sessionId) {
    throw new RequestProofError("sid does not name this session");
  }
  if (claims.htm !== expect.method) throw new RequestProofError("htm does not match the request");
  let claimed: string | undefined;
  try {
    claimed = normalizeUrl(claims.htu, false);
  } catch {
    claimed = undefined;
  }
  if (claimed === undefined || claimed !== normalizeUrl(expect.url, true)) {
    throw new RequestProofError("htu does not match the request");
  }
  const wantHash = expect.accessToken ? await tokenHash(expect.accessToken) : undefined;
  if (claims.ath !== wantHash) throw new RequestProofError("ath does not match the access token");
}

/**
 * Verifies a compact JWS proof (WMP Core section 4.4.8, verification steps 1
 * to 5) and throws RequestProofError when it does not pass. The caller still
 * matches the returned identity (the leaf certificate's SAN, or the key id) to
 * the principal the session was created under.
 */
export async function verifyRequestProof(
  proof: string,
  expect: RequestProofExpectation,
  opts: VerifyRequestProofOptions,
): Promise<VerifiedRequestProof> {
  const parts = proof.split(".");
  if (parts.length !== 3) throw new RequestProofError("not a three-segment compact JWS");
  const header = parseObject(fromBase64Url(parts[0], "header"), "header");
  const payloadBytes = fromBase64Url(parts[1], "payload");
  const sig = fromBase64Url(parts[2], "signature");

  const alg = headerAlgorithm(header, opts);
  const { key, chain, kid } = await proofKey(header, alg, opts);
  await checkSignature(key, `${parts[0]}.${parts[1]}`, sig);
  const claims = parseClaims(parseObject(payloadBytes, "payload"));
  await checkBinding(claims, expect);

  const now = opts.now ? opts.now() : Date.now() / 1000;
  const skew = opts.skewSeconds !== undefined && opts.skewSeconds > 0 ? opts.skewSeconds : REQUEST_PROOF_SKEW_SECONDS;
  if (claims.iat < now - skew || claims.iat > now + skew) {
    throw new RequestProofError("iat outside the clock-skew tolerance");
  }
  if (chain) {
    try {
      await opts.verifyChain!(chain);
    } catch (err) {
      throw new RequestProofError(`certificate chain: ${err instanceof Error ? err.message : String(err)}`);
    }
  }
  // Last, so that only an otherwise valid proof consumes its jti.
  if (opts.replay && (await opts.replay.seen(`${claims.sid ?? ""}\u0000${claims.jti}`, claims.iat + 2 * skew))) {
    throw new RequestProofError("jti was already used");
  }
  return { alg, claims, chain, kid, key };
}

/** An in-process replay cache. A deployment with several instances needs a shared one. */
export class MemoryRequestProofReplayCache implements RequestProofReplayCache {
  private readonly entries = new Map<string, number>();
  /** When expired entries are next removed: a lookup does not pay for the whole cache. */
  private sweepAt = 0;
  constructor(private readonly now: () => number = () => Date.now() / 1000) {}

  seen(key: string, expires: number): boolean {
    const now = this.now();
    if (now >= this.sweepAt) {
      for (const [k, exp] of this.entries) if (exp <= now) this.entries.delete(k);
      this.sweepAt = now + 1;
    }
    const known = this.entries.get(key);
    if (known !== undefined && known > now) return true;
    this.entries.set(key, expires);
    return false;
  }
}
