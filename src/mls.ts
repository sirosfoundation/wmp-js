/**
 * WMP MLS types and handler interface — mirrors go-wmp/pkg/wmp/mls/mls.go.
 *
 * Defines MLS group lifecycle methods, types, and the MLSHandler interface
 * per the wmp-mls spec. Actual MLS cryptographic operations are delegated
 * to an MLSProvider implementation backed by an MLS library.
 */

import type { Metadata, ResolveResult } from "./types.js";
import { VERSION, ResolveType } from "./types.js";

// ---------------------------------------------------------------------------
// Method constants
// ---------------------------------------------------------------------------

export const MLSMethod = {
  GroupCreate: "wmp.mls.group.create",
  GroupJoin: "wmp.mls.group.join",
  GroupAdd: "wmp.mls.group.add",
  GroupRemove: "wmp.mls.group.remove",
  GroupUpdate: "wmp.mls.group.update",
  MessageFetch: "wmp.message.fetch",
} as const;

export type MLSMethodName = (typeof MLSMethod)[keyof typeof MLSMethod];

// ---------------------------------------------------------------------------
// Cipher suite constants
// ---------------------------------------------------------------------------

/** MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519 — MUST support. */
export const CipherSuiteX25519AES128GCM = 0x0001;

/** MLS_128_DHKEMP256_AES128GCM_SHA256_P256 — SHOULD support. */
export const CipherSuiteP256AES128GCM = 0x0002;

// ---------------------------------------------------------------------------
// MLS credential types
// ---------------------------------------------------------------------------

export const CredentialType = {
  Basic: "basic",
  X509: "x509",
} as const;

// ---------------------------------------------------------------------------
// Param/Result types for MLS methods
// ---------------------------------------------------------------------------

export interface GroupCreateParams {
  wmp: Metadata;
  group_id: string;
  cipher_suite: number;
  accepted_credential_types?: string[];
  accepted_identity_schemes?: string[];
  group_info: string;
  welcomes: Record<string, string>;
}

export interface GroupCreateResult {
  wmp: Metadata;
  group_id: string;
  epoch: number;
}

export interface GroupJoinParams {
  wmp: Metadata;
  welcome_processed: boolean;
}

export interface GroupJoinResult {
  wmp: Metadata;
  group_id: string;
  epoch: number;
}

export interface GroupAddParams {
  wmp: Metadata;
  participant: string;
  commit: string;
  welcome: string;
}

export interface GroupAddResult {
  wmp: Metadata;
  epoch: number;
}

export interface GroupRemoveParams {
  wmp: Metadata;
  participant: string;
  commit: string;
}

export interface GroupRemoveResult {
  wmp: Metadata;
  epoch: number;
}

export interface GroupUpdateParams {
  wmp: Metadata;
  commit: string;
}

export interface MessageFetchParams {
  wmp: Metadata;
  since_epoch?: number;
  sessions?: string[];
}

export interface MessageFetchResult {
  wmp: Metadata;
  messages: unknown[];
  has_more: boolean;
}

// ---------------------------------------------------------------------------
// Key packages
// ---------------------------------------------------------------------------

import { sha256, sha384, sha512 } from "@noble/hashes/sha2.js";

export interface KeyPackage {
  /**
   * The KeyPackageRef of the KeyPackage (RFC 9420 §5.2), base64url without
   * padding — the same value a Welcome carries to name the KeyPackage it
   * used, so a KeyPackage has one name (MLS §2.3). A recipient of a list
   * MUST NOT trust `id`: it recomputes the ref from `key_package` and treats
   * an entry whose `id` differs as invalid.
   */
  id: string;
  cipher_suite: number;
  key_package: string; // base64url-encoded
  expires: string;
}

export interface KeyPackagesResponse {
  key_packages: KeyPackage[];
}

/** The RefHash label of a KeyPackageRef (RFC 9420 §5.2): MakeKeyPackageRef(value) = RefHash("MLS 1.0 KeyPackage Reference", value). */
const KEY_PACKAGE_REF_LABEL = "MLS 1.0 KeyPackage Reference";

/**
 * Computes the KeyPackageRef of an encoded MLS KeyPackage per RFC 9420
 * §5.2: the hash, over the varint-framed label and the encoded KeyPackage,
 * of the cipher suite the KeyPackage itself names (its second TLS field).
 * The result is base64url without padding — the `id` member a published
 * KeyPackage list carries (MLS §2.3), the same value a Welcome names the
 * KeyPackage by. Mirrors go-wmp mls.KeyPackageRef member for member.
 */
export function keyPackageRef(keyPackage: Uint8Array): string {
  const suite = keyPackageSuite(keyPackage);
  const framed = new Uint8Array(tlsVectorLen(KEY_PACKAGE_REF_LABEL.length) + KEY_PACKAGE_REF_LABEL.length + tlsVectorLen(keyPackage.length) + keyPackage.length);
  let at = writeTLSVector(framed, 0, KEY_PACKAGE_REF_LABEL);
  writeTLSVector(framed, at, keyPackage);
  const hashed = suite === 0x0007 ? sha384(framed) : suite <= 0x0003 ? sha256(framed) : sha512(framed);
  return base64urlNoPad(hashed);
}

/** The length prefix of an RFC 9420 §2.1.2 TLS vector: 1, 2 or 4 bytes. */
function tlsVectorLen(n: number): number {
  if (n < 1 << 6) return 1;
  if (n < 1 << 14) return 2;
  if (n < 1 << 30) return 4;
  throw new Error("mls: TLS vector longer than 2^30 bytes");
}

/** Writes value's RFC 9420 §2.1.2 encoding at `at` (the length as a varint, then the bytes); returns the end. */
function writeTLSVector(dst: Uint8Array, at: number, value: Uint8Array | string): number {
  const bytes = typeof value === "string" ? new TextEncoder().encode(value) : value;
  const n = bytes.length;
  let out = at;
  if (n < 1 << 6) {
    dst[out++] = n;
  } else if (n < 1 << 14) {
    dst[out++] = 0x40 | (n >> 8);
    dst[out++] = n;
  } else if (n < 1 << 30) {
    dst[out++] = 0x80 | (n >> 24);
    dst[out++] = n >> 16;
    dst[out++] = n >> 8;
    dst[out++] = n;
  } else {
    throw new Error("mls: TLS vector longer than 2^30 bytes");
  }
  dst.set(bytes, out);
  return out + n;
}

/**
 * The cipher suite an encoded KeyPackage names (RFC 9420 §10: version and
 * cipher_suite, two uint16s each): 0x0001-0x0003 hash with SHA-256,
 * 0x0004-0x0006 with SHA-512, 0x0007 with SHA-384. Anything else — or a
 * package shorter than its 4-byte header — fails closed.
 */
function keyPackageSuite(keyPackage: Uint8Array): number {
  const headerLen = 4; // ProtocolVersion (2) + CipherSuite (2)
  if (keyPackage.length < headerLen) {
    throw new Error(`mls: KeyPackage is ${keyPackage.length} bytes, shorter than its ${headerLen}-byte header`);
  }
  const suite = (keyPackage[2] << 8) | keyPackage[3];
  if (suite >= 0x0001 && suite <= 0x0007) return suite;
  throw new Error(`mls: KeyPackage names unknown cipher suite 0x${suite.toString(16).padStart(4, "0")}`);
}

function base64urlNoPad(bytes: Uint8Array): string {
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

/** base64url (padded or not) to bytes; undefined when it is not base64url. */
function fromBase64url(value: string): Uint8Array | undefined {
  try {
    const norm = value.replace(/-/g, "+").replace(/_/g, "/");
    const padded = norm.padEnd(Math.ceil(norm.length / 4) * 4, "=");
    const binary = atob(padded);
    const out = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) out[i] = binary.charCodeAt(i);
    return out;
  } catch {
    return undefined;
  }
}

/**
 * Builds one published KeyPackage entry from an encoded MLS KeyPackage
 * (MLS §2.3): the cipher suite is the one the package itself names, and the
 * `id` is computed from it — the KeyPackageRef (RFC 9420 §5.2), base64url
 * without padding. Mirrors go-wmp mls.NewKeyPackage.
 */
export function newKeyPackageEntry(encoded: Uint8Array): KeyPackage {
  return {
    id: keyPackageRef(encoded),
    cipher_suite: (encoded[2] << 8) | encoded[3],
    key_package: base64urlNoPad(encoded),
    expires: "",
  };
}

/**
 * Checks a list of published KeyPackages the way MLS §2.3 requires of a
 * recipient: recompute each entry's KeyPackageRef from its `key_package` —
 * never trusting the `id` the list carries — and treat an entry whose `id`
 * differs as invalid. An entry whose `key_package` does not decode, or names
 * a cipher suite this package cannot hash, is invalid too. Mirrors go-wmp
 * mls.ValidateKeyPackages member for member.
 */
export function validateKeyPackages(keyPackages: KeyPackage[]): void {
  keyPackages.forEach((kp, i) => {
    if (typeof kp.key_package !== "string" || kp.key_package === "") {
      throw new Error(`mls: KeyPackage entry ${i} has no key_package`);
    }
    const raw = fromBase64url(kp.key_package);
    if (raw === undefined) {
      throw new Error(`mls: KeyPackage entry ${i} has an undecodable key_package`);
    }
    const ref = keyPackageRef(raw);
    if (kp.id !== ref) {
      throw new Error(`mls: KeyPackage entry ${i} has id "${kp.id}", want its KeyPackageRef "${ref}"`);
    }
  });
}

/**
 * Build the wmp.resolve result for the `mls_key_packages` resolution type
 * (MLS §2.3): a participant MAY publish KeyPackages in-band, through the
 * generic metadata resolution mechanism (Core §5.8), with the
 * participant's identifier as the `uri`. The metadata carries the same
 * `key_packages` array as the well-known endpoint. Resolution is
 * session-scoped and single-use: the caller MUST pass a fresh,
 * previously-unpublished package per request — MLS KeyPackages are
 * single-use (RFC 9420 §5.3), and a package consumed by one group
 * creation or add MUST NOT be handed out again.
 *
 * Each entry's `id` is computed from its `key_package` — it is the
 * KeyPackageRef (RFC 9420 §5.2), base64url without padding (MLS §2.3) — so
 * a caller that passes no id gets the right one, and a caller that passes
 * one that differs from the KeyPackageRef is refused: a list whose ids do
 * not name its packages is invalid to every recipient.
 */
export function keyPackagesResolveResult(
  sessionId: string,
  uri: string,
  keyPackages: KeyPackage[],
): ResolveResult {
  if (!keyPackages.length) {
    throw new Error(`no key packages to resolve for "${uri}"`);
  }
  for (let i = 0; i < keyPackages.length; i++) {
    const kp = keyPackages[i];
    if (typeof kp.key_package !== "string" || kp.key_package === "") {
      throw new Error(`mls: KeyPackage ${i} of "${uri}" has no key_package`);
    }
    const raw = fromBase64url(kp.key_package);
    if (raw === undefined) {
      throw new Error(`mls: KeyPackage ${i} of "${uri}" has an undecodable key_package`);
    }
    const ref = keyPackageRef(raw);
    if (kp.id !== "" && kp.id !== ref) {
      throw new Error(`mls: KeyPackage ${i} of "${uri}" has id "${kp.id}", want its KeyPackageRef "${ref}"`);
    }
    kp.id = ref;
  }
  return {
    wmp: { version: VERSION, session_id: sessionId },
    type: ResolveType.MLSKeyPackages,
    uri,
    metadata: { key_packages: keyPackages },
  };
}

// ---------------------------------------------------------------------------
// Encrypted envelope
// ---------------------------------------------------------------------------

export interface EncryptedEnvelope {
  wmp: Metadata;
  ciphertext: string; // base64url-encoded MLSMessage
}

// ---------------------------------------------------------------------------
// MLSHandler interface
// ---------------------------------------------------------------------------

/**
 * MLSHandler processes MLS group lifecycle operations.
 * Implement this to manage MLS groups in your application.
 */
export interface MLSHandler {
  groupCreate(params: GroupCreateParams): Promise<GroupCreateResult>;
  groupJoin(params: GroupJoinParams): Promise<GroupJoinResult>;
  groupAdd(params: GroupAddParams): Promise<GroupAddResult>;
  groupRemove(params: GroupRemoveParams): Promise<GroupRemoveResult>;
  groupUpdate(params: GroupUpdateParams): Promise<void>;
  messageFetch(params: MessageFetchParams): Promise<MessageFetchResult>;
}

// ---------------------------------------------------------------------------
// MLSProvider — abstracts MLS cryptographic engine
// ---------------------------------------------------------------------------

/**
 * MLSProvider abstracts MLS cryptographic operations. Implementations wrap
 * an MLS library to provide key package generation, group management,
 * and message encryption/decryption.
 */
export interface MLSProvider {
  generateKeyPackage(cipherSuite: number): Promise<KeyPackage>;
  createGroup(
    cipherSuite: number,
    participants: string[],
  ): Promise<{ groupInfo: string; welcomes: Record<string, string> }>;
  processWelcome(welcome: string): Promise<{ groupId: string; epoch: number }>;
  addMember(
    groupId: string,
    keyPackage: string,
  ): Promise<{ commit: string; welcome: string }>;
  removeMember(
    groupId: string,
    participant: string,
  ): Promise<{ commit: string }>;
  processCommit(groupId: string, commit: string): Promise<{ epoch: number }>;
  selfUpdate(groupId: string): Promise<{ commit: string }>;
  encrypt(
    groupId: string,
    plaintext: Uint8Array,
  ): Promise<{ ciphertext: string; epoch: number }>;
  decrypt(
    groupId: string,
    ciphertext: string,
  ): Promise<{ plaintext: Uint8Array; epoch: number }>;
}

// ---------------------------------------------------------------------------
// MLS Profile — MethodHandler for WMP registry
// ---------------------------------------------------------------------------

import type { MethodHandler } from "./profile.js";
import { WMPError } from "./jsonrpc.js";
import { unsupportedError } from "./errors.js";
import { ErrorCode } from "./types.js";

/**
 * GroupDirectory answers the group questions of Core §3.8.0 for the
 * sessions an MLSHandler serves: which group the session holds, and who
 * its members are. The engine behind the handler owns the truth, so the
 * profile asks it before a group-acting method runs — and a handler without
 * a directory answers the refusals itself: `-31022` for a group the session
 * does not hold, and `-31004` only for a processing failure of a group that
 * is known (a malformed commit, a wrong epoch), never for a missing one.
 */
export interface GroupDirectory {
  /** The group_id the session holds — the group a wmp.mls.group.create made, or a join joined — or "" when it holds none. */
  sessionGroup(sessionId: string): string;
  /** Whether participant is a member of the group named by group_id. */
  groupMember(groupId: string, participant: string): boolean;
}

/**
 * MLSProfile is a WMP MethodHandler that dispatches wmp.mls.* methods to an
 * MLSHandler. Register it with the peer's registry to enable MLS support:
 *
 *   const mlsProfile = new MLSProfile(handler);
 *   for (const method of mlsMethods()) {
 *     registry.registerMethod(method, mlsProfile);
 *   }
 *
 * The Peer calls {@link checkRequest} before {@link handleMethod} with the
 * session it serves, and the profile answers the Core §3.8.0 refusals for
 * it (the `-31005` of a non-MLS session, the `-31022` of a session with no
 * group, a foreign group_id or a non-member sender).
 */
export class MLSProfile implements MethodHandler {
  constructor(private handler: MLSHandler) {}

  methods(): string[] {
    return mlsMethods();
  }

  /**
   * The WMP Core §3.8.0 refusals for the session the request names (spec
   * #80, #83), mirroring go-wmp mls.checkMLS member for member:
   *
   *   - a wmp.mls.* request in a session whose negotiated security mode does
   *     not establish MLS (neither mls nor mls-optional, Core §4.2.3) is
   *     refused with -31005 and data {"unsupported": "mls"};
   *   - in an MLS session, a method that acts on a group — everything except
   *     wmp.mls.group.create, which introduces a new group_id, and the
   *     sessions-wide message fetch — is refused with -31022 when the
   *     session holds no group, when the request names a group_id the session
   *     does not hold, or when the sender is not a member of the group (for
   *     example after its removal, Core §8.12). A request that names no
   *     group_id acts on the session's own group.
   *
   * The -32602 (bad params) and -31004 (MLS processing errors of a known
   * group) checks still apply where they did; §3.8.0 replaces neither. The
   * group questions need a handler that is also a {@link GroupDirectory} —
   * the engine owns the group state; a session the peer serves none of is
   * the embedding transport's posture to refuse (the peer passes undefined).
   */
  checkRequest(method: string, params: unknown, session: { id?: string; mode?: string } | undefined): void {
    if (session === undefined || session.id === undefined) return;
    if (!(session.mode ?? "").startsWith("mls")) {
      throw unsupportedError("mls");
    }
    if (method === MLSMethod.GroupCreate || method === MLSMethod.MessageFetch) {
      // group.create introduces the group the session will hold; the fetch
      // selects its sessions by params.sessions (MLS §5.4).
      return;
    }
    const dir = this.handler as Partial<GroupDirectory>;
    if (typeof dir.sessionGroup !== "function" || typeof dir.groupMember !== "function") return;
    const p = params as { wmp?: { sender?: unknown }; group_id?: unknown };
    const group = dir.sessionGroup!(session.id);
    const named = typeof p?.group_id === "string" ? p.group_id : "";
    if (named !== "" && named !== group) {
      // The request names a group the session does not hold.
      throw new WMPError(ErrorCode.GroupNotFound, "Group not found");
    }
    const sender = typeof p?.wmp?.sender === "string" ? p.wmp.sender : "";
    if (group === "" || !dir.groupMember!(group, sender)) {
      throw new WMPError(ErrorCode.GroupNotFound, "Group not found");
    }
  }

  async handleMethod(method: string, params: unknown): Promise<unknown> {
    const p = params as Record<string, unknown>;

    switch (method) {
      case MLSMethod.GroupCreate:
        return this.handler.groupCreate(p as unknown as GroupCreateParams);
      case MLSMethod.GroupJoin:
        return this.handler.groupJoin(p as unknown as GroupJoinParams);
      case MLSMethod.GroupAdd:
        return this.handler.groupAdd(p as unknown as GroupAddParams);
      case MLSMethod.GroupRemove:
        return this.handler.groupRemove(p as unknown as GroupRemoveParams);
      case MLSMethod.GroupUpdate:
        await this.handler.groupUpdate(p as unknown as GroupUpdateParams);
        return undefined;
      case MLSMethod.MessageFetch:
        return this.handler.messageFetch(p as unknown as MessageFetchParams);
      default:
        throw new WMPError(ErrorCode.MethodNotFound, `Unknown MLS method: ${method}`);
    }
  }
}

/**
 * Returns the list of MLS method names for registration convenience.
 */
export function mlsMethods(): string[] {
  return Object.values(MLSMethod);
}

// ---------------------------------------------------------------------------
// NoopMLSHandler — TLS-only sessions
// ---------------------------------------------------------------------------

/**
 * NoopMLSHandler implements MLSHandler for TLS-only sessions.
 * It accepts group lifecycle operations but performs no actual MLS
 * cryptographic operations. Suitable for point-to-point sessions
 * where transport-level TLS provides sufficient security.
 */
export class NoopMLSHandler implements MLSHandler {
  private groups = new Map<string, { epoch: number; members: Set<string> }>();

  async groupCreate(params: GroupCreateParams): Promise<GroupCreateResult> {
    const members = new Set<string>(Object.keys(params.welcomes));
    if (params.wmp.sender) members.add(params.wmp.sender);
    this.groups.set(params.group_id, { epoch: 0, members });
    return { wmp: params.wmp, group_id: params.group_id, epoch: 0 };
  }

  async groupJoin(params: GroupJoinParams): Promise<GroupJoinResult> {
    return { wmp: params.wmp, group_id: "noop-group", epoch: 0 };
  }

  async groupAdd(params: GroupAddParams): Promise<GroupAddResult> {
    for (const [, g] of this.groups) {
      g.members.add(params.participant);
      g.epoch++;
      return { wmp: params.wmp, epoch: g.epoch };
    }
    // Core 3.8.0: a group the session does not hold is -31022, never -31004
    // (which stays a processing failure of a group that is known).
    throw new WMPError(ErrorCode.GroupNotFound, "Group not found");
  }

  async groupRemove(params: GroupRemoveParams): Promise<GroupRemoveResult> {
    for (const [, g] of this.groups) {
      g.members.delete(params.participant);
      g.epoch++;
      return { wmp: params.wmp, epoch: g.epoch };
    }
    // Core 3.8.0: a group the session does not hold is -31022, never -31004
    // (which stays a processing failure of a group that is known).
    throw new WMPError(ErrorCode.GroupNotFound, "Group not found");
  }

  async groupUpdate(_params: GroupUpdateParams): Promise<void> {
    // Noop: no key rotation.
  }

  async messageFetch(params: MessageFetchParams): Promise<MessageFetchResult> {
    return { wmp: params.wmp, messages: [], has_more: false };
  }
}

export interface NoopMLSProviderOptions {
  /** Explicit opt-in required to use the plaintext TLS-only provider. */
  explicitlyInsecure: true;
}

/**
 * NoopMLSProvider implements MLSProvider for TLS-only sessions.
 * Messages pass through unencrypted, relying on transport-level TLS.
 *
 * IMPORTANT: This provider does NOT perform encryption. It requires
 * explicitlyInsecure: true to reduce the risk of accidental misuse.
 */
export class NoopMLSProvider implements MLSProvider {
  private groups = new Map<string, { epoch: number }>();

  constructor(opts: NoopMLSProviderOptions) {
    if (!opts?.explicitlyInsecure) {
      throw new Error(
        "NoopMLSProvider performs no encryption; set explicitlyInsecure: true to opt in",
      );
    }
  }

  async generateKeyPackage(cipherSuite: number): Promise<KeyPackage> {
    return {
      id: "noop-kp-1",
      cipher_suite: cipherSuite,
      key_package: "",
      expires: "2099-12-31T23:59:59Z",
    };
  }

  async createGroup(_cs: number, participants: string[]): Promise<{ groupInfo: string; welcomes: Record<string, string> }> {
    const welcomes: Record<string, string> = {};
    for (const p of participants) welcomes[p] = "";
    return { groupInfo: "", welcomes };
  }

  async processWelcome(_welcome: string): Promise<{ groupId: string; epoch: number }> {
    return { groupId: "noop-group", epoch: 0 };
  }

  async addMember(groupId: string, _kp: string): Promise<{ commit: string; welcome: string }> {
    const g = this.groups.get(groupId) ?? { epoch: 0 };
    g.epoch++;
    this.groups.set(groupId, g);
    return { commit: "", welcome: "" };
  }

  async removeMember(groupId: string, _p: string): Promise<{ commit: string }> {
    const g = this.groups.get(groupId) ?? { epoch: 0 };
    g.epoch++;
    this.groups.set(groupId, g);
    return { commit: "" };
  }

  async processCommit(groupId: string, _commit: string): Promise<{ epoch: number }> {
    const g = this.groups.get(groupId) ?? { epoch: 0 };
    g.epoch++;
    this.groups.set(groupId, g);
    return { epoch: g.epoch };
  }

  async selfUpdate(groupId: string): Promise<{ commit: string }> {
    const g = this.groups.get(groupId) ?? { epoch: 0 };
    g.epoch++;
    this.groups.set(groupId, g);
    return { commit: "" };
  }

  async encrypt(_groupId: string, plaintext: Uint8Array): Promise<{ ciphertext: string; epoch: number }> {
    return { ciphertext: new TextDecoder().decode(plaintext), epoch: 0 };
  }

  async decrypt(_groupId: string, ciphertext: string): Promise<{ plaintext: Uint8Array; epoch: number }> {
    return { plaintext: new TextEncoder().encode(ciphertext), epoch: 0 };
  }
}
