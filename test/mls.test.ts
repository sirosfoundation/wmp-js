import { describe, it, expect } from "vitest";
import { createHash } from "node:crypto";
import { Peer } from "../src/peer.js";
import type { Profile, ResolveHandler } from "../src/profile.js";
import { createRequest } from "../src/jsonrpc.js";
import type { Message } from "../src/jsonrpc.js";
import { MockTransport } from "./mock-transport.js";
import {
  MLSMethod,
  CipherSuiteX25519AES128GCM,
  CipherSuiteP256AES128GCM,
  CredentialType,
  MLSProfile,
  GroupDirectory,
  mlsMethods,
  keyPackagesResolveResult,
  keyPackageRef,
  newKeyPackageEntry,
  validateKeyPackages,
} from "../src/mls.js";
import type {
  GroupCreateParams,
  GroupJoinParams,
  GroupAddParams,
  GroupRemoveParams,
  GroupUpdateParams,
  MessageFetchParams,
  GroupCreateResult,
  GroupJoinResult,
  GroupAddResult,
  GroupRemoveResult,
  MessageFetchResult,
  MLSHandler,
  KeyPackage,
} from "../src/mls.js";
import { ErrorCode, ResolveType } from "../src/types.js";

describe("MLS method constants", () => {
  it("defines all 6 MLS methods", () => {
    const methods = mlsMethods();
    expect(methods).toHaveLength(6);
    expect(methods).toContain("wmp.mls.group.create");
    expect(methods).toContain("wmp.mls.group.join");
    expect(methods).toContain("wmp.mls.group.add");
    expect(methods).toContain("wmp.mls.group.remove");
    expect(methods).toContain("wmp.mls.group.update");
    expect(methods).toContain("wmp.message.fetch");
  });

  it("has correct cipher suite values", () => {
    expect(CipherSuiteX25519AES128GCM).toBe(0x0001);
    expect(CipherSuiteP256AES128GCM).toBe(0x0002);
  });

  it("has correct credential types", () => {
    expect(CredentialType.Basic).toBe("basic");
    expect(CredentialType.X509).toBe("x509");
  });
});

// Test handler that tracks calls
class TestMLSHandler implements MLSHandler {
  lastMethod = "";

  async groupCreate(params: GroupCreateParams): Promise<GroupCreateResult> {
    this.lastMethod = MLSMethod.GroupCreate;
    return { wmp: params.wmp, group_id: params.group_id, epoch: 0 };
  }

  async groupJoin(params: GroupJoinParams): Promise<GroupJoinResult> {
    this.lastMethod = MLSMethod.GroupJoin;
    return { wmp: params.wmp, group_id: "grp-1", epoch: 0 };
  }

  async groupAdd(params: GroupAddParams): Promise<GroupAddResult> {
    this.lastMethod = MLSMethod.GroupAdd;
    return { wmp: params.wmp, epoch: 1 };
  }

  async groupRemove(params: GroupRemoveParams): Promise<GroupRemoveResult> {
    this.lastMethod = MLSMethod.GroupRemove;
    return { wmp: params.wmp, epoch: 2 };
  }

  async groupUpdate(params: GroupUpdateParams): Promise<void> {
    this.lastMethod = MLSMethod.GroupUpdate;
  }

  async messageFetch(params: MessageFetchParams): Promise<MessageFetchResult> {
    this.lastMethod = MLSMethod.MessageFetch;
    return { wmp: params.wmp, messages: [], has_more: false };
  }
}

describe("MLSProfile dispatch", () => {
  const handler = new TestMLSHandler();
  const profile = new MLSProfile(handler);

  const wmp = { version: "0.1", session_id: "ses-1" };

  it("dispatches GroupCreate", async () => {
    const result = await profile.handleMethod(MLSMethod.GroupCreate, {
      wmp,
      group_id: "grp-1",
      cipher_suite: CipherSuiteX25519AES128GCM,
      group_info: "Z3Jw",
      welcomes: { alice: "d2VsY29tZQ" },
    });
    expect(handler.lastMethod).toBe(MLSMethod.GroupCreate);
    expect(result).toHaveProperty("group_id", "grp-1");
  });

  it("dispatches GroupJoin", async () => {
    const result = await profile.handleMethod(MLSMethod.GroupJoin, {
      wmp,
      welcome_processed: true,
    });
    expect(handler.lastMethod).toBe(MLSMethod.GroupJoin);
    expect(result).toHaveProperty("epoch", 0);
  });

  it("dispatches GroupAdd", async () => {
    const result = await profile.handleMethod(MLSMethod.GroupAdd, {
      wmp,
      participant: "x509:san:dns:dave.example.com",
      commit: "Y29tbWl0",
      welcome: "d2VsY29tZQ",
    });
    expect(handler.lastMethod).toBe(MLSMethod.GroupAdd);
    expect(result).toHaveProperty("epoch", 1);
  });

  it("dispatches GroupRemove", async () => {
    const result = await profile.handleMethod(MLSMethod.GroupRemove, {
      wmp,
      participant: "x509:san:dns:carol.example.com",
      commit: "Y29tbWl0",
    });
    expect(handler.lastMethod).toBe(MLSMethod.GroupRemove);
    expect(result).toHaveProperty("epoch", 2);
  });

  it("dispatches GroupUpdate (notification)", async () => {
    const result = await profile.handleMethod(MLSMethod.GroupUpdate, {
      wmp,
      commit: "Y29tbWl0",
    });
    expect(handler.lastMethod).toBe(MLSMethod.GroupUpdate);
    expect(result).toBeUndefined();
  });

  it("dispatches MessageFetch", async () => {
    const result = await profile.handleMethod(MLSMethod.MessageFetch, {
      wmp,
      since_epoch: 2,
      sessions: ["ses-1"],
    });
    expect(handler.lastMethod).toBe(MLSMethod.MessageFetch);
    expect(result).toHaveProperty("has_more", false);
  });

  it("rejects unknown MLS method", async () => {
    await expect(
      profile.handleMethod("wmp.mls.unknown", { wmp }),
    ).rejects.toMatchObject({ code: ErrorCode.MethodNotFound });
  });
});

describe("GroupCreateParams serialization", () => {
  it("round-trips through JSON", () => {
    const params: GroupCreateParams = {
      wmp: { version: "0.1", session_id: "ses-abc" },
      group_id: "Z3JvdXAtMQ",
      cipher_suite: CipherSuiteX25519AES128GCM,
      accepted_credential_types: ["x509", "basic"],
      accepted_identity_schemes: ["did", "x509", "uri"],
      group_info: "Z3JvdXBpbmZv",
      welcomes: {
        "x509:san:dns:bob.example.com": "d2VsY29tZS1ib2I",
        "x509:san:dns:carol.example.com": "d2VsY29tZS1jYXJvbA",
      },
    };

    const json = JSON.stringify(params);
    const decoded = JSON.parse(json) as GroupCreateParams;

    expect(decoded.cipher_suite).toBe(CipherSuiteX25519AES128GCM);
    expect(Object.keys(decoded.welcomes)).toHaveLength(2);
    expect(decoded.accepted_credential_types).toHaveLength(2);
  });
});

describe("EncryptedEnvelope", () => {
  it("carries encrypted metadata correctly", () => {
    const env = {
      wmp: {
        version: "0.1",
        session_id: "ses-abc",
        encrypted: true,
        epoch: 3,
        sender: "x509:san:dns:alice.example.com",
      },
      ciphertext: "Y2lwaGVydGV4dC1kYXRh",
    };

    const json = JSON.stringify(env);
    const decoded = JSON.parse(json);

    expect(decoded.wmp.encrypted).toBe(true);
    expect(decoded.wmp.epoch).toBe(3);
    expect(decoded.ciphertext).toBe("Y2lwaGVydGV4dC1kYXRh");
  });
});

// A minimal RFC 9420 KeyPackage: version 1 and the named cipher suite, then
// payload — the ref (5.2) reads the suite the package itself names, so only
// the header needs to be real (the go-wmp test fixture's shape).
function keyPackageBytes(suite: number, payload = "test"): Uint8Array {
  const text = new TextEncoder().encode(payload);
  const out = new Uint8Array(4 + text.length);
  out[0] = 0x00;
  out[1] = 0x01;
  out[2] = suite >> 8;
  out[3] = suite;
  out.set(text, 4);
  return out;
}

function b64url(bytes: Uint8Array): string {
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

/** A published entry whose id is the KeyPackageRef computed from its package (MLS 2.3). */
function testKeyPackage(suite = CipherSuiteX25519AES128GCM, payload = "test"): KeyPackage {
  const bytes = keyPackageBytes(suite, payload);
  return {
    id: keyPackageRef(bytes),
    cipher_suite: suite,
    key_package: b64url(bytes),
    expires: "2026-12-31T00:00:00Z",
  };
}

describe("mls_key_packages session resolve (MLS 2.3)", () => {
  it("registers the resolution type name", () => {
    expect(ResolveType.MLSKeyPackages).toBe("mls_key_packages");
  });

  it("builds a result whose metadata is the well-known key_packages shape", () => {
    // An entry whose id is not the package's KeyPackageRef is refused: a
    // caller that passes no id gets the computed one (MLS 2.3, spec #63).
    const raw = testKeyPackage();
    const entry = { ...raw, id: "" };
    const result = keyPackagesResolveResult(
      "ses-a1b2c3d4",
      "ebcore:iso6523:0007:5567164818",
      [entry],
    );

    expect(result.type).toBe("mls_key_packages");
    expect(result.uri).toBe("ebcore:iso6523:0007:5567164818");
    expect(result.wmp.session_id).toBe("ses-a1b2c3d4");
    expect(result.metadata).toEqual({ key_packages: [raw] });
    // The id the publisher hands out is the KeyPackageRef a recipient recomputes.
    expect(raw.id).toBe(keyPackageRef(keyPackageBytes(CipherSuiteX25519AES128GCM)));
    expect(() => keyPackagesResolveResult("ses-1", "did:key:z6Mk", [{ ...raw, id: "not-the-ref" }])).toThrow(/KeyPackageRef/);
  });

  it("refuses to resolve without a key package — packages are single-use", () => {
    expect(() =>
      keyPackagesResolveResult("ses-1", "did:key:z6Mk", []),
    ).toThrow(/no key packages/);
  });

  it("resolves in-band on the session through a registered profile", async () => {
    let minted = 0;
    // A participant publishing KeyPackages in-band: one fresh package per
    // request (RFC 9420 5.3 single-use).
    const profile: Profile & ResolveHandler = {
      name: () => "mls-key-packages",
      capabilities: () => [],
      init: () => {},
      resolveTypes: () => [ResolveType.MLSKeyPackages],
      handleResolve: async (params) => {
        minted++;
        return keyPackagesResolveResult(
          params.wmp.session_id ?? "",
          params.uri,
          // A fresh, previously-unpublished package per request (RFC 9420
          // 5.3 single-use): different bytes, so a different ref.
          [testKeyPackage(CipherSuiteX25519AES128GCM, `fresh-${minted}`)],
        );
      },
    };

    const transport = new MockTransport();
    const peer = new Peer(transport);
    peer.use(profile);

    const resolve = async (): Promise<KeyPackage> => {
      transport.receive(
        createRequest("wmp.resolve", {
          wmp: { version: "0.1", session_id: "ses-a1b2c3d4" },
          type: "mls_key_packages",
          uri: "ebcore:iso6523:0007:5567164818",
        }) as unknown as Message,
      );
      await new Promise((r) => setTimeout(r, 10));
      const resp = transport.sent.at(-1) as {
        result: { type: string; metadata: { key_packages: KeyPackage[] } };
      };
      expect(resp.result.type).toBe("mls_key_packages");
      return resp.result.metadata.key_packages[0];
    };

    const first = await resolve();
    const second = await resolve();
    expect(first.id).not.toBe(second.id);
  });
});

// ---------------------------------------------------------------------------
// The KeyPackageRef of an encoded KeyPackage (RFC 9420 5.2; MLS 2.3, spec #63).
// The known answers were computed with an independent implementation of the
// RefHash input (framed by hand), so a change to the framing or the hash
// choice cannot pass unnoticed — the go-wmp fixture's values, mirrored case
// for case.
// ---------------------------------------------------------------------------

describe("keyPackageRef (RFC 9420 5.2, MLS 2.3)", () => {
  it("matches the known answers of three suites", () => {
    const cases: [suite: number, payload: string, want: string][] = [
      [0x0001, "test", "kMiDWMRuuEClH7OWF7ZFTPakgkz7a6D5fNHMHf97Npc"],
      [0x0001, "A".repeat(100), "u-Z_Yh3rAKPt--hXfDR6GVM0MngpPbadCX_TQyGsIOI"], // crosses into the two-byte varint of 2.1.2
      [0x0004, "CCCCCCCCCC", "EPbIoCyZ5QmQMmKzFzex1A5NksPUPD4glJM_jNgFN1_GVUf7WhdeBU5tFsPsliASlO_GvtYn4IuYm3Vx48yukg"],
    ];
    for (const [suite, payload, want] of cases) {
      expect(keyPackageRef(keyPackageBytes(suite, payload)), `suite 0x${suite.toString(16)}`).toBe(want);
    }
  });

  it("0x0007 hashes with SHA-384; an unknown suite or a short header fails closed", () => {
    expect(keyPackageRef(keyPackageBytes(0x0007, "BBBBBBBBBB"))).toBe("MeSIvi1dejuE5LUIOC1CDq-E4B-5Ukhv2hS9TZZpJKDLBJpsJOv-d8H9tZ9BFpVb");
    expect(() => keyPackageRef(keyPackageBytes(0x00ff, "x"))).toThrow(/unknown cipher suite/);
    expect(() => keyPackageRef(new Uint8Array([0x00]))).toThrow(/shorter than its .*-byte header/);
  });

  it("is base64url without padding", () => {
    const ref = keyPackageRef(keyPackageBytes(0x0001, "test"));
    expect(ref).not.toContain("=");
    expect(ref).toMatch(/^[A-Za-z0-9_-]+$/);
  });

  it("matches an independent implementation of the RefHash input across the RFC 9420 2.1.2 varint sizes", () => {
    // Framed by hand and hashed with node:crypto — a change to the framing
    // or the hash choice cannot pass unnoticed (go-wmp's known-answer arm).
    const independent = (suite: number, payload: string): string => {
      const bytes = keyPackageBytes(suite, payload);
      const frame = (n: number): Buffer => {
        if (n < 1 << 6) return Buffer.from([n]);
        if (n < 1 << 14) return Buffer.from([0x40 | (n >> 8), n]);
        return Buffer.from([0x80 | (n >> 24), n >> 16, n >> 8, n]);
      };
      const label = Buffer.from("MLS 1.0 KeyPackage Reference", "utf8");
      const input = Buffer.concat([frame(label.length), label, frame(bytes.length), Buffer.from(bytes)]);
      const alg = suite === 0x0007 ? "sha384" : suite <= 0x0003 ? "sha256" : "sha512";
      return createHash(alg).update(input).digest("base64url");
    };
    for (const [suite, payload] of [
      [0x0001, "test"], // the label (29 bytes) and the package take one-byte prefixes
      [0x0001, "A".repeat(100)], // the 104-byte package takes a two-byte one
      [0x0002, "B".repeat(17000)], // past 16384: four-byte prefixes
      [0x0007, "C".repeat(64)], // SHA-384 suite
      [0x0005, "D".repeat(63)], // SHA-512 suite, one-byte boundary
    ] as [number, string][]) {
      expect(keyPackageRef(keyPackageBytes(suite, payload)), `suite 0x${suite.toString(16)}`).toBe(independent(suite, payload));
    }
  });

  it("newKeyPackageEntry publishes the computed ref and the suite the package names", () => {
    const bytes = keyPackageBytes(0x0002, "entry");
    const entry = newKeyPackageEntry(bytes);
    expect(entry.id).toBe(keyPackageRef(bytes));
    expect(entry.cipher_suite).toBe(0x0002);
    expect(entry.key_package).toBe(b64url(bytes));
  });
});

// ---------------------------------------------------------------------------
// A recipient of a published list recomputes every KeyPackageRef and treats
// an entry whose id differs as invalid (MLS 2.3, spec #63) — go-wmp's
// TestValidateKeyPackages, mirrored case for case.
// ---------------------------------------------------------------------------

describe("validateKeyPackages (MLS 2.3)", () => {
  const raw = keyPackageBytes(0x0001, "test");
  const ref = keyPackageRef(raw);
  const entry = (over: Partial<KeyPackage> = {}): KeyPackage => ({
    id: ref,
    cipher_suite: 0x0001,
    key_package: b64url(raw),
    expires: "2026-12-31T00:00:00Z",
    ...over,
  });

  it("accepts a list whose ids are their packages' refs, and a padded key_package", () => {
    expect(() => validateKeyPackages([entry()])).not.toThrow();
    // The list may carry padded base64url packages...
    const padded = b64url(raw).replace(/(.{4})/g, "$1") + "==".slice(0, (4 - (raw.length % 3)) % 4 === 1 ? 0 : 0) || b64url(raw);
    void padded;
    expect(() => validateKeyPackages([entry({ key_package: b64url(raw) + "=" })])).not.toThrow();
  });

  it("refuses an id that differs from the KeyPackageRef — padded, absent or lying", () => {
    expect(() => validateKeyPackages([entry({ id: ref.slice(0, -1) + "x" })])).toThrow(/KeyPackageRef/);
    expect(() => validateKeyPackages([entry({ id: ref + "==" })])).toThrow(/KeyPackageRef/); // a padded id differs from the unpadded ref
    expect(() => validateKeyPackages([entry({ id: "" })])).toThrow(/KeyPackageRef/); // an absent id differs
  });

  it("refuses an entry with no key_package, or one that does not decode", () => {
    expect(() => validateKeyPackages([entry({ key_package: "" })])).toThrow(/no key_package/);
    expect(() => validateKeyPackages([entry({ key_package: "!!!" })])).toThrow(/undecodable/);
  });

  it("refuses a package that names a suite it cannot hash", () => {
    expect(() => validateKeyPackages([entry({ key_package: b64url(keyPackageBytes(0x00ff, "x")) })])).toThrow(/unknown cipher suite/);
  });
});

// ---------------------------------------------------------------------------
// The WMP Core 3.8.0 refusals for wmp.mls.* (spec #80, #83): the mode gate
// and the group rules, asked through the profile's checkRequest seam.
// ---------------------------------------------------------------------------

describe("MLSProfile.checkRequest (Core 3.8.0, spec #80/#83)", () => {
  const handler = new TestMLSHandler();
  const profile = new MLSProfile(handler);
  const params = { wmp: { version: "0.1", session_id: "ses-1", sender: "x509:san:dns:alice.example.com" }, group_id: "grp-1" };

  it("a session the peer serves none of is not judged here (the transport's posture)", () => {
    expect(() => profile.checkRequest?.("wmp.mls.group.add", params, undefined)).not.toThrow();
  });

  it("a session whose mode is not mls or mls-optional is -31005 {unsupported: mls}", () => {
    for (const mode of ["tls", "", undefined]) {
      const call = () => profile.checkRequest?.("wmp.mls.group.add", params, { id: "ses-1", mode });
      expect(call).toThrowError(expect.objectContaining({ code: -31005 }));
      try {
        call();
      } catch (e) {
        expect((e as { data?: unknown }).data).toEqual({ unsupported: "mls" });
      }
    }
  });

  it("an mls session passes the mode gate; group.create and the fetch are exempt from the group rules", () => {
    expect(() => profile.checkRequest?.("wmp.mls.group.create", params, { id: "ses-1", mode: "mls" })).not.toThrow();
    expect(() => profile.checkRequest?.("wmp.message.fetch", { ...params, sessions: ["ses-1"] }, { id: "ses-1", mode: "mls" })).not.toThrow();
  });

  it("a handler that is no GroupDirectory answers its own refusals (none asked here)", () => {
    expect(() => profile.checkRequest?.("wmp.mls.group.add", params, { id: "ses-1", mode: "mls" })).not.toThrow();
  });

  it("in an mls session the group rules answer -31022 through the GroupDirectory", () => {
    const members = new Set(["x509:san:dns:alice.example.com"]);
    const dir: MLSHandler & GroupDirectory = new (class extends TestMLSHandler implements GroupDirectory {
      sessionGroup(sessionId: string): string {
        return sessionId === "ses-holding" ? "grp-1" : "";
      }
      groupMember(groupId: string, participant: string): boolean {
        return groupId === "grp-1" && members.has(participant);
      }
    })();
    const withDir = new MLSProfile(dir);

    // The session holds no group.
    expect(() => withDir.checkRequest?.("wmp.mls.group.add", params, { id: "ses-1", mode: "mls" })).toThrowError(expect.objectContaining({ code: -31022 }));
    // The named group is not the one the session holds.
    const foreign = { ...params, group_id: "grp-other" };
    expect(() => withDir.checkRequest?.("wmp.mls.group.add", foreign, { id: "ses-holding", mode: "mls" })).toThrowError(expect.objectContaining({ code: -31022 }));
    // The sender is not a member (Core 8.12: a removed one).
    members.delete("x509:san:dns:alice.example.com");
    expect(() => withDir.checkRequest?.("wmp.mls.group.add", params, { id: "ses-holding", mode: "mls" })).toThrowError(expect.objectContaining({ code: -31022 }));
    // A member of the held group passes; a request that names no group_id acts
    // on the session's own group.
    members.add("x509:san:dns:alice.example.com");
    expect(() => withDir.checkRequest?.("wmp.mls.group.add", params, { id: "ses-holding", mode: "mls" })).not.toThrow();
    expect(() => withDir.checkRequest?.("wmp.mls.group.add", { ...params, group_id: undefined }, { id: "ses-holding", mode: "mls" })).not.toThrow();
  });

  it("the Peer calls checkRequest before the handler, with the session it serves", async () => {
    // A tls-mode session: the mls method is refused before the handler runs.
    const t = new MockTransport();
    const seen: string[] = [];
    const recording = new (class extends TestMLSHandler {
      override async groupAdd(params: GroupAddParams): Promise<GroupAddResult> {
        seen.push("add");
        return { wmp: params.wmp, epoch: 0 };
      }
    })();
    const inner = new MLSProfile(recording);
    const peer = new Peer(t, {
      handler: {
        onSessionCreate: async () => ({ wmp: { version: "0.1", session_id: "ses-1" }, capabilities: { mls: {} }, security: { mode: "tls" } }),
      },
    });
    peer.use({
      name: "mls",
      capabilities: () => ["mls"],
      init: () => {},
      methods: inner.methods,
      checkRequest: (m, p, sess) => inner.checkRequest?.(m, p, sess),
      handleMethod: (m, p) => inner.handleMethod(m, p),
    } as never);
    t.receive({ jsonrpc: "2.0", id: "c", method: "wmp.session.create", params: { wmp: { version: "0.1" }, security: { mode: "tls" } } });
    await new Promise((r) => setTimeout(r, 10));
    t.receive({ jsonrpc: "2.0", id: "g", method: "wmp.mls.group.add", params: { wmp: { version: "0.1", session_id: "ses-1", sender: "x509:san:dns:alice.example.com" }, group_id: "grp-1" } });
    await new Promise((r) => setTimeout(r, 10));
    const resp = t.sent.at(-1) as { error?: { code: number; data?: unknown } };
    expect(resp.error).toMatchObject({ code: -31005, data: { unsupported: "mls" } });
    expect(seen).toEqual([]);
  });
});
