// The registry key forms of WMP Core section 5.4a: Ed448 (backed by
// @noble/curves) and the ML-DSA parameter sets (backed by @noble/post-quantum)
// as VerificationKeys — keys not tied to WebCrypto's CryptoKey — the SPKI
// form of an x5c leaf, the JWK import, and the RFC 7638 thumbprint.
//
// Known answers come from the published vectors of the RFCs the registry
// cites: RFC 8032 section 7.4 for pure Ed448, RFC 9964 section A.1 for
// ML-DSA, RFC 8037 sections A.2 and A.4 for the Ed25519 OKP key and JWS, RFC
// 8037 section A.3 and RFC 7638 section 3.1 for the thumbprints, and RFC 9881
// appendix C for the ML-DSA-44 seed and its public key's SPKI — never from a
// run of this code.

import { describe, it, expect } from "vitest";
import {
  ed448VerificationKey,
  mlDsaVerificationKey,
  webCryptoVerificationKey,
  verificationKeyFromSpki,
  verificationKeyFromJwk,
  verificationKeyJwk,
  jwkThumbprint,
} from "../src/key.js";
import { ed448ProofSigner, mlDsaProofSigner } from "../src/proof.js";
import { certAroundSpki, ed448Spki, mlDsaSpki } from "./support/certs.js";

/** The DER bytes of an RFC 7468 PEM block. */
function spkiPemBytes(pem: string): Uint8Array {
  return new Uint8Array(Buffer.from(pem.replace(/-----(BEGIN|END) PUBLIC KEY-----|\s+/g, ""), "base64"));
}


import {
  ED448_VECTORS,
  ED448_CTX_SIGNATURE,
  ML_DSA_EXAMPLES,
  ED25519,
  RFC7638_N,
  RFC9881_SEED,
  RFC9881_SPKI_PEM,
  hex,
  b64url,
  unb64url,
} from "./support/registry-vectors.js";

describe("Ed448 keys (RFC 8032 section 7.4, through @noble/curves)", () => {
  it.each(ED448_VECTORS)("verifies and reproduces the pure $name vector", async ({ sk, pk, message, signature }) => {
    const key = ed448VerificationKey(hex(pk));
    expect(key.alg).toBe("Ed448");
    expect(key.signatureLength).toBe(114);
    expect(await key.verify(hex(message), hex(signature))).toBe(true);
    // Pure EdDSA is deterministic: the signer reproduces the published signature.
    expect(ed448ProofSigner(hex(sk)).sign(hex(message))).toEqual(hex(signature));
  });

  it("refuses the contextualized vector: the proof signs pure, the empty context (RFC 8037 section 3.1.1)", async () => {
    const key = ed448VerificationKey(hex(ED448_VECTORS[1].pk));
    expect(await key.verify(hex("03"), hex(ED448_CTX_SIGNATURE))).toBe(false);
  });

  it("exports the OKP JWK members of RFC 8037 section 2", async () => {
    const key = ed448VerificationKey(hex(ED448_VECTORS[1].pk));
    await expect(verificationKeyJwk(key)).resolves.toEqual({
      kty: "OKP",
      crv: "Ed448",
      x: b64url(hex(ED448_VECTORS[1].pk)),
    });
  });

  it("refuses a public key of another length", () => {
    expect(() => ed448VerificationKey(hex(ED448_VECTORS[1].pk).slice(0, 56))).toThrow(/57 bytes/);
  });
});

describe("ML-DSA keys (RFC 9964 section A.1, through @noble/post-quantum)", () => {
  const pubLengths = { "ML-DSA-44": 1312, "ML-DSA-65": 1952, "ML-DSA-87": 2592 } as const;
  const sigLengths = { "ML-DSA-44": 2420, "ML-DSA-65": 3309, "ML-DSA-87": 4627 } as const;

  it.each(ML_DSA_EXAMPLES)("verifies the $alg JOSE example over its signing input", async ({ alg, pub, signingInput, signature }) => {
    const key = mlDsaVerificationKey(alg, hex(pub));
    expect(key.alg).toBe(alg);
    expect(key.signatureLength).toBe(sigLengths[alg]);
    expect(hex(pub)).toHaveLength(pubLengths[alg]);
    expect(await key.verify(new TextEncoder().encode(signingInput), hex(signature))).toBe(true);
  });

  it.each(ML_DSA_EXAMPLES)("computes the published $alg kid as the RFC 7638 thumbprint over alg/kty/pub", async ({ alg, kid, pub }) => {
    const jwk = { kty: "AKP", alg, pub: b64url(hex(pub)) };
    await expect(jwkThumbprint(jwk)).resolves.toBe(kid);
    // The key's own JWK members are the same set.
    await expect(jwkThumbprint(await mlDsaVerificationKey(alg, hex(pub)).jwk())).resolves.toBe(kid);
  });

  it.each(ML_DSA_EXAMPLES)("signs deterministically: the seed reproduces the $alg example's signature", ({ alg, seed, signingInput, signature }) => {
    // RFC 9964 section 4: the `priv` member is the 32-byte seed.
    expect(mlDsaProofSigner(alg, unb64url(seed)).sign(new TextEncoder().encode(signingInput))).toEqual(hex(signature));
  });

  it("carries the sizes of WMP Core section 5.4a: an ML-DSA-87 signature is 4,627 bytes", () => {
    const mldsa87 = ML_DSA_EXAMPLES.find((e) => e.alg === "ML-DSA-87")!;
    expect(mlDsaVerificationKey("ML-DSA-87", hex(mldsa87.pub)).signatureLength).toBe(4627);
    expect(hex(mldsa87.signature)).toHaveLength(4627);
  });

  it.each([
    ["ML-DSA-44", 1312],
    ["ML-DSA-65", 1952],
    ["ML-DSA-87", 2592],
  ] as const)("refuses a public key of another parameter set's length (%s)", (alg, len) => {
    const other = ML_DSA_EXAMPLES.find((e) => hex(e.pub).length !== len)!;
    expect(() => mlDsaVerificationKey(alg, hex(other.pub))).toThrow(/bytes/);
  });
});

describe("the SPKI form of a leaf key (RFC 8410, RFC 9881)", () => {
  it("reads the ML-DSA-44 public key of RFC 9881 C.2", async () => {
    const key = await verificationKeyFromSpki(spkiPemBytes(RFC9881_SPKI_PEM), "ML-DSA-44");
    expect(key.alg).toBe("ML-DSA-44");
    // RFC 9881 C.1's seed derives the C.2 public key: the published pair
    // round-trips through the SPKI.
    const seed = hex(RFC9881_SEED);
    const message = new TextEncoder().encode("It's a dangerous business, Frodo, going out your door.");
    const signature = mlDsaProofSigner("ML-DSA-44", seed).sign(message);
    expect(await key.verify(message, signature)).toBe(true);
  });

  it("reads an Ed448 public key in its RFC 8410 form", async () => {
    const key = await verificationKeyFromSpki(ed448Spki(hex(ED448_VECTORS[1].pk)), "Ed448");
    expect(key.alg).toBe("Ed448");
    expect(await key.verify(hex(ED448_VECTORS[1].message), hex(ED448_VECTORS[1].signature))).toBe(true);
  });

  it.each([
    ["an Ed448 SPKI asked as ML-DSA-44", () => verificationKeyFromSpki(ed448Spki(hex(ED448_VECTORS[1].pk)), "ML-DSA-44"), /not an ML-DSA-44 key/],
    ["an ML-DSA-44 SPKI asked as Ed448", () => verificationKeyFromSpki(spkiPemBytes(RFC9881_SPKI_PEM), "Ed448"), /not an Ed448 key/],
    ["an EC SPKI asked as Ed448", async () => {
      const keys = (await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"])) as CryptoKeyPair;
      return verificationKeyFromSpki(new Uint8Array(await crypto.subtle.exportKey("spki", keys.publicKey)), "Ed448");
    // The EC SPKI carries parameters (NULL) and an EC OID: it is not the
    // RFC 8410 form of an Ed448 key, whatever the leaf is asked as.
    }, /not an Ed448 key|parameters are not absent/],
  ] as const)("refuses %s", async (_name, make, reason) => {
    await expect(make()).rejects.toThrow(reason);
  });
});

describe("JWK import (RFC 8037 section 2, RFC 9964 section 3)", () => {
  it("imports the Ed25519 key of RFC 8037 A.2 and verifies the A.4 JWS", async () => {
    const key = await verificationKeyFromJwk({ kty: "OKP", crv: "Ed25519", x: ED25519.x });
    // Ed25519 keeps the legacy JOSE identifier it already signs as (WMP Core section 5.4a).
    expect(key.alg).toBe("EdDSA");
    expect(await key.verify(new TextEncoder().encode(ED25519.input), unb64url(ED25519.signature))).toBe(true);
  });

  it("imports an Ed448 OKP JWK (crv Ed448, the key in x)", async () => {
    const key = await verificationKeyFromJwk({ kty: "OKP", crv: "Ed448", x: b64url(hex(ED448_VECTORS[1].pk)) });
    expect(key.alg).toBe("Ed448");
    expect(await key.verify(hex(ED448_VECTORS[1].message), hex(ED448_VECTORS[1].signature))).toBe(true);
  });

  it.each(ML_DSA_EXAMPLES)("imports the $alg AKP JWK (alg REQUIRED, the raw key in pub)", async ({ alg, kid, pub, signingInput, signature }) => {
    const key = await verificationKeyFromJwk({ kty: "AKP", alg, pub: b64url(hex(pub)) });
    expect(key.alg).toBe(alg);
    expect(await key.verify(new TextEncoder().encode(signingInput), hex(signature))).toBe(true);
    // The kid the appendix publishes is the key's RFC 7638 thumbprint.
    await expect(jwkThumbprint(await verificationKeyJwk(key))).resolves.toBe(kid);
  });

  it("imports an EC JWK through WebCrypto", async () => {
    const keys = (await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-384" }, true, ["sign", "verify"])) as CryptoKeyPair;
    const published = await crypto.subtle.exportKey("jwk", keys.publicKey);
    const key = await verificationKeyFromJwk(published as Record<string, unknown>);
    expect(key.alg).toBe("ES384");
    const message = new TextEncoder().encode("a registry key is data, not a fixed size");
    const signature = new Uint8Array(await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-384" }, keys.privateKey, message));
    expect(await key.verify(message, signature)).toBe(true);
    expect(await key.verify(message, signature.slice(0, 95))).toBe(false);
  });

  it.each([
    ["the agreement curve X25519", { kty: "OKP", crv: "X25519", x: "asdf" }, /X25519.*MUST NOT be used for signing/],
    ["the agreement curve X448", { kty: "OKP", crv: "X448", x: "asdf" }, /X448.*MUST NOT be used for signing/],
    ["an unknown OKP curve", { kty: "OKP", crv: "P-256", x: "asdf" }, /not in the registry/],
    ["an Ed448 x of the wrong length", { kty: "OKP", crv: "Ed448", x: "AAAA" }, /57 bytes/],
    ["an AKP key without alg", { kty: "AKP", pub: "AAAA" }, /alg/],
    ["an AKP key with another identifier", { kty: "AKP", alg: "ES256", pub: "AAAA" }, /not an ML-DSA identifier/],
    ["an AKP pub of the wrong length", { kty: "AKP", alg: "ML-DSA-44", pub: b64url(new Uint8Array(1952)) }, /1312 bytes/],
    ["a pub that is not base64url", { kty: "AKP", alg: "ML-DSA-44", pub: "a?b" }, /base64url/],
    ["a pub that is not canonical base64url", { kty: "AKP", alg: "ML-DSA-44", pub: "AA=" }, /base64url/],
    ["an OKP key without x", { kty: "OKP", crv: "Ed448" }, /x/],
    ["RSA — registered but not implemented here (section 5.4a: fail closed)", { kty: "RSA", n: "AAAA", e: "AQAB" }, /not implemented/],
    ["a symmetric key", { kty: "oct", k: "AAAA" }, /not implemented/],
    ["a JWK without kty", { crv: "Ed448", x: "AAAA" }, /kty/],
  ])("refuses %s", async (_name, jwk, reason) => {
    await expect(verificationKeyFromJwk(jwk as Record<string, unknown>)).rejects.toThrow(reason);
  });

  it("refuses a JWK that carries private material — a public key never arrives with its private half", async () => {
    await expect(verificationKeyFromJwk({ kty: "OKP", crv: "Ed448", x: "AAAA", d: "AAAA" })).rejects.toThrow(/private member d/);
    await expect(verificationKeyFromJwk({ kty: "AKP", alg: "ML-DSA-44", pub: "AAAA", priv: "AAAA" })).rejects.toThrow(/private member priv/);
    await expect(verificationKeyFromJwk({ kty: "RSA", n: "AAAA", e: "AQAB", p: "AAAA" })).rejects.toThrow(/private member p/);
    await expect(verificationKeyFromJwk({ kty: "EC", crv: "P-256", x: "AAAA", y: "AAAA", d: "AAAA" })).rejects.toThrow(/private member d/);
  });
});

describe("the RFC 7638 thumbprint", () => {
  it("computes section 3.1's RSA digest from the members the type requires", async () => {
    // The original JWK carries kid, alg and use; the thumbprint covers only
    // the required members (RFC 7638 section 3.2).
    const jwk = { kty: "RSA", n: RFC7638_N, e: "AQAB", alg: "RS256", kid: "2011-04-29" };
    await expect(jwkThumbprint(jwk)).resolves.toBe("NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs");
  });

  it("computes RFC 8037 section A.3's OKP digest", async () => {
    await expect(jwkThumbprint({ kty: "OKP", crv: "Ed25519", x: ED25519.x })).resolves.toBe(
      "kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k",
    );
  });

  it.each([
    ["an EC key without y", { kty: "EC", crv: "P-256", x: "AAAA" }, /y/],
    ["an OKP key without x", { kty: "OKP", crv: "Ed448" }, /x/],
    ["an AKP key without pub", { kty: "AKP", alg: "ML-DSA-44" }, /pub/],
    ["an unknown key type", { kty: "P-256", crv: "P-256" }, /no thumbprint members/],
    ["a member that is not a string", { kty: "OKP", crv: "Ed448", x: 7 }, /not a string/],
    ["a member RFC 7638 section 3.3 leaves undefined (it needs escaping)", { kty: "OKP", crv: "Ed448", x: 'a"b' }, /not representable/],
  ])("refuses %s", async (_name, jwk, reason) => {
    await expect(jwkThumbprint(jwk as Record<string, unknown>)).rejects.toThrow(reason);
  });
});

describe("WebCrypto keys stay VerificationKeys", () => {
  it("wraps an Ed25519 key and exports its OKP JWK members", async () => {
    const keys = (await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"])) as CryptoKeyPair;
    const key = webCryptoVerificationKey(keys.publicKey);
    expect(key.alg).toBe("EdDSA");
    expect(await verificationKeyJwk(keys.publicKey)).toEqual(await key.jwk());
    // RFC 8037 section 2: the three public members.
    expect(Object.keys(await key.jwk()).sort()).toEqual(["crv", "kty", "x"]);
  });

  it("refuses a key of an algorithm outside the registry subset it implements", async () => {
    const key = (await crypto.subtle.generateKey({ name: "HMAC", hash: "SHA-256" }, false, ["sign"])) as CryptoKey;
    expect(() => webCryptoVerificationKey(key)).toThrow(/unsupported key/);
  });
});
