/**
 * Conformance tests — validate wmp-js types and message structure against
 * the official WMP test vectors in wmp/vectors/.
 *
 * These tests verify that:
 * - Test vector inputs parse as valid JSON-RPC messages
 * - Method names match our Method constants
 * - Error codes match our ErrorCode constants
 * - Required fields in params/results are present
 * - Expected response structure is well-formed
 */

import { describe, it, expect, vi } from "vitest";
import { existsSync, readFileSync } from "node:fs";
import { resolve } from "node:path";
import { isRequest, isResponse } from "../src/jsonrpc.js";
import type { Request, Response } from "../src/jsonrpc.js";
import { Method, ErrorCode } from "../src/types.js";

import {
  validateCompletionResult,
  validateMatchResult,
  splitReplaySecrets,
  CompletionResultError,
} from "../src/completion.js";
import { Peer } from "../src/peer.js";
import { MockTransport } from "./mock-transport.js";
import { parseSignSubFlowParams, parseMatchStartParams } from "../src/signflow.js";
import { validateSelectCredentialsParams } from "../src/consent.js";
import { ActionParamsError } from "../src/consent.js";
import { WMPError } from "../src/jsonrpc.js";
import { classifyDeliverError } from "../src/errors.js";
import { loadManifest, loadVectors, vectorFilesOnDisk, vectorsDir, specDir, type TestVector } from "./vectors.js";

// Collect all known method names from the Method constant
const knownMethods = new Set(Object.values(Method));

// Collect all known error codes from the ErrorCode constant
const knownErrorCodes = new Set(Object.values(ErrorCode));

// ---------------------------------------------------------------------------
// Structural validation helpers
// ---------------------------------------------------------------------------

function assertValidRequest(input: unknown, vectorId: string): void {
  const msg = input as Record<string, unknown>;
  expect(msg.jsonrpc, `${vectorId}: jsonrpc`).toBe("2.0");
  expect(msg.method, `${vectorId}: method must be string`).toEqual(expect.any(String));
  expect(msg.params, `${vectorId}: params must exist`).toBeDefined();

  // Verify the method is one we know about
  const method = msg.method as string;
  expect(
    knownMethods.has(method as (typeof Method)[keyof typeof Method]),
    `${vectorId}: unknown method '${method}'`,
  ).toBe(true);

  // All WMP methods should have a wmp metadata envelope in params
  const params = msg.params as Record<string, unknown>;
  expect(params.wmp, `${vectorId}: params.wmp metadata must exist`).toBeDefined();

  const wmp = params.wmp as Record<string, unknown>;
  expect(wmp.version, `${vectorId}: wmp.version must be string`).toEqual(expect.any(String));
}

function assertValidResponse(response: unknown, vectorId: string): void {
  const msg = response as Record<string, unknown>;
  expect(msg.jsonrpc, `${vectorId}: response jsonrpc`).toBe("2.0");

  if (msg.result !== undefined) {
    // Success response — result.wmp must exist
    const result = msg.result as Record<string, unknown>;
    expect(result.wmp, `${vectorId}: result.wmp must exist`).toBeDefined();
  }
}

function assertValidError(errorResponse: unknown, vectorId: string): void {
  const msg = errorResponse as Record<string, unknown>;
  expect(msg.jsonrpc, `${vectorId}: error jsonrpc`).toBe("2.0");

  const error = msg.error as Record<string, unknown>;
  expect(error, `${vectorId}: error field must exist`).toBeDefined();
  expect(error.code, `${vectorId}: error.code must be number`).toEqual(expect.any(Number));
  expect(error.message, `${vectorId}: error.message must be string`).toEqual(expect.any(String));

  // Verify the error code is one we define
  expect(
    knownErrorCodes.has(error.code as (typeof ErrorCode)[keyof typeof ErrorCode]),
    `${vectorId}: unknown error code ${error.code}`,
  ).toBe(true);
}

// ---------------------------------------------------------------------------
// Test vector validation
// ---------------------------------------------------------------------------

describe("Conformance: session-create vectors", () => {
  const vectors = loadVectors("session-create.json");

  for (const v of vectors) {
    it(`${v.id}: input is valid WMP request`, () => {
      assertValidRequest(v.input, v.id);
    });

    if (v.expected_response) {
      it(`${v.id}: expected response is well-formed`, () => {
        assertValidResponse(v.expected_response, v.id);
      });
    }
  }
});

describe("Conformance: session-lifecycle vectors", () => {
  const vectors = loadVectors("session-lifecycle.json");

  for (const v of vectors) {
    it(`${v.id}: input is valid WMP request`, () => {
      assertValidRequest(v.input, v.id);
    });

    if (v.expected_response) {
      it(`${v.id}: expected response is well-formed`, () => {
        assertValidResponse(v.expected_response, v.id);
      });
    }
  }
});

describe("Conformance: message-deliver vectors", () => {
  const vectors = loadVectors("message-deliver.json");

  for (const v of vectors) {
    it(`${v.id}: input is valid WMP request`, () => {
      assertValidRequest(v.input, v.id);
    });

    if (v.expected_response) {
      it(`${v.id}: expected response is well-formed`, () => {
        assertValidResponse(v.expected_response, v.id);
      });
    }
  }
});

describe("Conformance: flow-lifecycle vectors", () => {
  const vectors = loadVectors("flow-lifecycle.json");

  for (const v of vectors) {
    // Flow lifecycle vectors may have multi-message sequences
    if (Array.isArray(v.input)) {
      it(`${v.id}: multi-step input messages are valid`, () => {
        for (const step of v.input as unknown[]) {
          const s = step as Record<string, unknown>;
          if (s.message) {
            assertValidRequest(s.message, `${v.id}/${s.step ?? "?"}`);
          }
        }
      });
    } else {
      it(`${v.id}: input is valid WMP request`, () => {
        assertValidRequest(v.input, v.id);
      });
    }
  }
});

describe("Conformance: resolve vectors", () => {
  const vectors = loadVectors("resolve.json");

  for (const v of vectors) {
    it(`${v.id}: input is valid WMP request`, () => {
      assertValidRequest(v.input, v.id);
    });

    if (v.expected_response) {
      it(`${v.id}: expected response is well-formed`, () => {
        assertValidResponse(v.expected_response, v.id);
      });
    }

    if (v.expected_error) {
      it(`${v.id}: expected error is well-formed`, () => {
        assertValidError(v.expected_error, v.id);
      });
    }
  }
});

describe("Conformance: error vectors", () => {
  const vectors = loadVectors("errors.json");

  for (const v of vectors) {
    // Some error vectors deliberately use unknown methods (e.g. error-method-not-found)
    if (v.expected_error) {
      const errorObj = (v.expected_error as Record<string, unknown>).error as Record<string, unknown> | undefined;
      const code = errorObj?.code;
      if (code === ErrorCode.MethodNotFound) {
        it(`${v.id}: expected error has MethodNotFound code`, () => {
          assertValidError(v.expected_error, v.id);
        });
        continue;
      }
    }

    it(`${v.id}: input is valid WMP request`, () => {
      assertValidRequest(v.input, v.id);
    });

    if (v.expected_error) {
      it(`${v.id}: expected error response has known error code`, () => {
        assertValidError(v.expected_error, v.id);
      });
    }
  }
});

describe("Conformance: method coverage", () => {
  it("all test vectors (except error-method-not-found) reference known WMP methods", () => {
    const allVectorMethods = new Set<string>();

    // error vectors may deliberately use unknown methods — skip errors.json
    const files = [
      "session-create.json",
      "session-lifecycle.json",
      "message-deliver.json",
      "flow-lifecycle.json",
      "resolve.json",
    ];

    for (const file of files) {
      const vectors = loadVectors(file);
      for (const v of vectors) {
        const input = v.input as Record<string, unknown>;
        if (input.method) {
          allVectorMethods.add(input.method as string);
        }
        // Check multi-step inputs
        if (Array.isArray(v.input)) {
          for (const step of v.input as unknown[]) {
            const s = step as Record<string, unknown>;
            if (s.message) {
              const inp = s.message as Record<string, unknown>;
              if (inp.method) allVectorMethods.add(inp.method as string);
            }
          }
        }
      }
    }

    // Every method in vectors should be in our Method constants
    for (const m of allVectorMethods) {
      expect(
        knownMethods.has(m as (typeof Method)[keyof typeof Method]),
        `Vector method '${m}' not in Method constants`,
      ).toBe(true);
    }
  });
});

// ---------------------------------------------------------------------------
// Manifest: every vector file is listed, every listed file exists
// ---------------------------------------------------------------------------

describe("Conformance: manifest", () => {
  const manifest = loadManifest();

  it("lists every vector file in the directory and nothing else", () => {
    const listed = manifest.map((e) => e.file).sort();
    expect(listed).toEqual(vectorFilesOnDisk());
  });

  it("uses only kinds this harness executes", () => {
    for (const e of manifest) {
      expect(["rpc", "interop", "transport-http"], `${e.file}: kind ${e.kind}`).toContain(e.kind);
    }
  });

  for (const e of manifest) {
    it(`${e.file} (${e.kind}) parses as a non-empty vector array with unique ids`, () => {
      const vectors = loadVectors(e.file);
      expect(vectors.length, `${e.file} has no vectors`).toBeGreaterThan(0);
      const ids = vectors.map((v) => v.id);
      expect(new Set(ids).size, `${e.file}: duplicate vector ids`).toBe(ids.length);
    });
  }
});

describe("Conformance: vectors directory", () => {
  it("resolves to a directory that holds the manifest (whatever it is called)", () => {
    expect(existsSync(resolve(vectorsDir(), "manifest.json"))).toBe(true);
  });
});

// ---------------------------------------------------------------------------
// Error codes: ErrorCode and Core §3.8 define the same set
// ---------------------------------------------------------------------------

describe("Conformance: error codes match Core §3.8", () => {
  const spec = readFileSync(resolve(specDir(), "wmp-core.md"), "utf8");
  // Table rows of the form "| -31019 | Name | ... |".
  const specCodes = new Set(
    [...spec.matchAll(/^\|\s*(-3\d{4})\s*\|/gm)].map((m) => Number(m[1])),
  );

  it("finds the WMP error codes in the spec", () => {
    expect(specCodes.size).toBeGreaterThan(15);
    expect(specCodes.has(-31019)).toBe(true);
  });

  it("every WMP code in the spec is an ErrorCode member", () => {
    for (const code of specCodes) {
      if (code <= -32000) continue; // JSON-RPC standard codes
      expect(knownErrorCodes.has(code as never), `ErrorCode lacks ${code}`).toBe(true);
    }
  });

  it("every WMP ErrorCode member is in the spec", () => {
    for (const code of knownErrorCodes) {
      if (code <= -32000) continue;
      expect(specCodes.has(code), `spec lacks ${code}`).toBe(true);
    }
  });

  it("defines -31019 as PlaintextHashMismatch", () => {
    expect(ErrorCode.PlaintextHashMismatch).toBe(-31019);
  });
});

// ---------------------------------------------------------------------------
// flow-lifecycle: execute the flow checks, including every must_refuse vector
// ---------------------------------------------------------------------------

interface FlowMsg {
  method?: string;
  params?: {
    flow_id?: string;
    flow_type?: string;
    action?: string;
    params?: { dcql_query?: { credentials?: { id: string }[] } } & Record<string, unknown>;
    result?: unknown;
  };
}

/** Members of sign params that the engine-blind design adds; none may be lost by parsing. */
const ENGINE_BLIND_SIGN_MEMBERS = [
  "credential_response_encryption", "jwe", "deferred", "response_encryption", "state",
  "auxiliary_data_to_issuer", "credential_type", "credential_issuer",
];

/** Runs `check`, reporting whether it refused (a protocol-level refusal) or threw something else. */
function refuses(check: () => void): boolean {
  try {
    check();
    return false;
  } catch (e) {
    if (e instanceof CompletionResultError || e instanceof ActionParamsError || e instanceof WMPError) return true;
    throw e;
  }
}

function messagesOf(input: unknown): FlowMsg[] {
  if (Array.isArray(input)) return input.map((s) => (s as { message: FlowMsg }).message);
  return [input as FlowMsg];
}

/**
 * Applies the flow checks wmp-js implements to one vector. Returns, per message
 * that a check applied to, whether the check reported a violation. The result
 * check is selected by the flow type recorded when the flow started (match vs
 * the rest), never by members of the result (openid4x 3.3.3); a vector that
 * is a lone flow.complete has no start, so by convention its flow_id names the
 * type: "*-match" is a match flow.
 */
function runFlowChecks(v: TestVector): boolean[] {
  const flowTypes = new Map<string, string>();
  const queryIds = new Map<string, string[]>();
  const outcomes: boolean[] = [];
  for (const msg of messagesOf(v.input)) {
    const id = msg.params?.flow_id ?? "";
    if (msg.method === "wmp.flow.start") {
      flowTypes.set(id, msg.params?.flow_type ?? "");
      const q = msg.params?.params?.dcql_query?.credentials;
      if (q) queryIds.set(id, q.map((c) => c.id));
      if (msg.params?.flow_type === "sign") {
        outcomes.push(
          refuses(() => {
            const parsed = parseSignSubFlowParams(msg.params!.params);
            // Every member the engine-blind design adds survives, unchanged.
            for (const k of ENGINE_BLIND_SIGN_MEMBERS) {
              if (msg.params!.params && k in msg.params!.params) expect(parsed[k], `sign params member ${k} dropped`).toEqual(msg.params!.params[k]);
            }
          }),
        );
      } else if (msg.params?.flow_type === "match") {
        outcomes.push(refuses(() => parseMatchStartParams(msg.params!.params)));
      }
      continue;
    }
    if (msg.method === "wmp.flow.action" && msg.params?.action === "select_credentials") {
      outcomes.push(refuses(() => validateSelectCredentialsParams(msg.params!.params)));
      continue;
    }
    if (msg.method !== "wmp.flow.complete" || msg.params?.result === undefined) continue;
    const isMatch = (flowTypes.get(id) ?? (id.endsWith("-match") ? "match" : "")) === "match";
    try {
      if (isMatch) validateMatchResult(msg.params.result, queryIds.get(id));
      else validateCompletionResult(msg.params.result);
      outcomes.push(false);
    } catch (e) {
      if (!(e instanceof CompletionResultError)) throw e;
      outcomes.push(true);
    }
  }
  return outcomes;
}

describe("Conformance: flow-lifecycle vectors are executed", () => {
  const vectors = loadVectors("flow-lifecycle.json");
  // must_refuse vectors whose check is not implemented yet, by method of the
  // refused message. Nothing may be added; an implemented check removes its entry.
  const pendingMustRefuse = new Set<string>();

  for (const v of vectors) {
    it(`${v.id}: ${v.must_refuse ? "is refused" : "passes the flow checks"}`, () => {
      const outcomes = runFlowChecks(v);
      if (v.must_refuse) {
        if (outcomes.length === 0) {
          const method = messagesOf(v.input)[0].method ?? "";
          expect(pendingMustRefuse.has(method), `${v.id}: must_refuse vector (${method}) was not checked`).toBe(true);
          return;
        }
        expect(outcomes.every(Boolean), `${v.id}: must_refuse vector passed the conformance check`).toBe(true);
      } else {
        expect(outcomes.every((violated) => !violated), `${v.id}: conforming vector was refused`).toBe(true);
      }
    });
  }

  it("executes a substantial number of must_refuse vectors", () => {
    const executed = vectors.filter((v) => v.must_refuse && runFlowChecks(v).length > 0);
    expect(executed.length).toBe(vectors.filter((v) => v.must_refuse).length);
  });

  for (const v of vectors.filter((x) => x.expected_replay !== undefined)) {
    it(`${v.id}: replay form matches expected_replay`, () => {
      const out = splitReplaySecrets(JSON.stringify(v.input));
      expect(out.ok).toBe(true);
      expect(JSON.parse(out.replay)).toEqual(v.expected_replay);
      // The retained copy conforms, and the live form is the input unchanged.
      const replayed = JSON.parse(out.replay) as FlowMsg;
      validateCompletionResult(replayed.params?.result);
      if (out.live !== undefined) expect(JSON.parse(out.live)).toEqual(v.input);
      else expect(JSON.parse(out.replay)).toEqual(v.input);
    });
  }
});

// ---------------------------------------------------------------------------
// Behavioural execution of version negotiation and flow-type error vectors
// ---------------------------------------------------------------------------

async function respond(input: unknown, supported?: string[]): Promise<Response> {
  const t = new MockTransport();
  new Peer(t, {
    supportedVersions: supported,
    handler: {
      // A session.create responder with no version of its own: the Peer's negotiation decides.
      onSessionCreate: async () => ({
        wmp: { version: "", session_id: "ses-abcdef0123" },
        capabilities: {},
        security: { mode: "tls" },
      }),
    },
  });
  t.receive(input as never);
  await new Promise((r) => setTimeout(r, 10));
  return t.sent[0] as Response;
}

describe("Conformance: version negotiation vectors run against Peer", () => {
  const create = loadVectors("session-create.json").filter((v) => v.setup?.supported_versions);
  const errors = loadVectors("errors.json").filter((v) => v.setup?.supported_versions && v.expected_error);

  it("finds the vectors", () => {
    expect(create.length).toBeGreaterThanOrEqual(3);
    expect(errors.length).toBeGreaterThanOrEqual(3);
  });

  for (const v of create) {
    it(`${v.id}: selected version`, async () => {
      const resp = await respond(v.input, v.setup!.supported_versions);
      const want = (v.expected_response as { result: { wmp: { version: string } } }).result.wmp.version;
      expect((resp.result as { wmp: { version: string; session_id: string } }).wmp.version).toBe(want);
      expect((resp.result as { wmp: { session_id: string } }).wmp.session_id).toMatch(/^ses-/);
    });
  }

  for (const v of errors) {
    it(`${v.id}: error response equals the vector`, async () => {
      const resp = await respond(v.input, v.setup!.supported_versions);
      expect(resp.error).toEqual((v.expected_error as { error: unknown }).error);
    });
  }

  it("error-unknown-flow-type is -31005 with the unsupported flow type", async () => {
    const v = loadVectors("errors.json").find((x) => x.id === "error-unknown-flow-type")!;
    const resp = await respond(v.input);
    expect(resp.error).toEqual((v.expected_error as { error: unknown }).error);
  });
});

// ---------------------------------------------------------------------------
// The deliver errors of Core Section 5.1 (spec #29): the two error vectors
// are executed against a Peer that serves the session each describes, and
// the client-side classifier tells the two refusals apart.
// ---------------------------------------------------------------------------

describe("Conformance: the deliver errors of Core 5.1 (spec #29)", () => {
  const vectors = loadVectors("errors.json").filter((v) =>
    v.id === "error-deliver-to-orchestrator-no-participant" || v.id === "error-deliver-to-orchestrator-no-recipient",
  );

  it("finds both vectors", () => {
    expect(vectors).toHaveLength(2);
  });

  /**
   * A responder that serves the session the vector describes: the no-participant
   * vector's session negotiated flows and sign but not messaging, the
   * no-recipient one's negotiated messaging and this peer holds no recipient.
   */
  async function respondAsOrchestrator(
    input: unknown,
    sessionId: string,
    capabilities: Record<string, unknown>,
  ): Promise<Response> {
    const t = new MockTransport();
    new Peer(t, {
      handler: {
        onSessionCreate: async () => ({
          wmp: { version: "", session_id: sessionId },
          capabilities,
          security: { mode: "tls" },
        }),
      },
    });
    // Bind the session first: the deliver request names it.
    t.receive({ jsonrpc: "2.0", id: "create-1", method: "wmp.session.create", params: { wmp: { version: "0.1" }, security: { mode: "tls" } } });
    await new Promise((r) => setTimeout(r, 10));
    t.receive(input as never);
    await new Promise((r) => setTimeout(r, 10));
    return t.sent.at(-1) as Response;
  }

  const cases = [
    { id: "error-deliver-to-orchestrator-no-participant", session: "ses-orch001", capabilities: { flows: true, sign: true } },
    { id: "error-deliver-to-orchestrator-no-recipient", session: "ses-orch002", capabilities: { flows: true, messaging: true } },
  ];

  for (const c of cases) {
    it(`${c.id}: the Peer answers the vector's error exactly`, async () => {
      const v = vectors.find((x) => x.id === c.id)!;
      const resp = await respondAsOrchestrator(v.input, c.session, c.capabilities);
      expect(resp.error).toEqual((v.expected_error as { error: unknown }).error);
    });
  }

  it("the client recognizes the two refusals apart (Core 5.1)", () => {
    for (const v of vectors) {
      const error = (v.expected_error as { error: { code: number; message: string; data?: unknown } }).error;
      const refusal = classifyDeliverError(error);
      if (v.id === "error-deliver-to-orchestrator-no-participant") {
        // -31005 with data {"unsupported": "messaging"}: no negotiated messaging.
        expect(refusal).toEqual({ kind: "messaging_not_supported" });
      } else {
        // -31008: messaging was negotiated, there is no recipient.
        expect(refusal).toEqual({ kind: "no_recipient" });
      }
    }
  });
});

// ---------------------------------------------------------------------------
// The error range (Core Section 3.8, spec #91): the WMP codes live in
// -31000..-31099, -31020 and -31022 are defined, and -31021 stays reserved.
// ---------------------------------------------------------------------------

describe("Conformance: the error range (Core 3.8, spec #91)", () => {
  it("every WMP ErrorCode member is inside -31000..-31099", () => {
    for (const code of knownErrorCodes) {
      if (code <= -32000) continue; // JSON-RPC standard codes
      expect(code, `${code} is outside the WMP range`).toBeGreaterThanOrEqual(-31099);
      expect(code, `${code} is outside the WMP range`).toBeLessThanOrEqual(-31000);
    }
  });

  it("-31020 Issuer not entitled and -31022 Group not found are defined members", () => {
    expect(ErrorCode.IssuerNotEntitled).toBe(-31020);
    expect(ErrorCode.GroupNotFound).toBe(-31022);
  });

  it("-31021 is reserved: a member that names it and nothing that uses it", () => {
    // The one ErrorCode member at -31021 is Reserved; the spec table marks it
    // "(reserved) — not assigned; an implementation MUST NOT use it for
    // another meaning" (Core 3.8, spec #91, the PR #65 item of #63).
    expect(ErrorCode.Reserved).toBe(-31021);
    const members = Object.entries(ErrorCode).filter(([, code]) => code === -31021);
    expect(members.map(([name]) => name)).toEqual(["Reserved"]);
  });
});

// ---------------------------------------------------------------------------
// The vectors this suite consumes are the December 2026 triage set: the
// spec PRs #97-#102 (merged 2026-12-09/10, rev cd8b5960197c93a3765c16f26728fde7b4fdb6b8
// at the time of this change) added or reshaped the vectors below, and a
// checkout older than the triage fails here rather than passing silently.
// ---------------------------------------------------------------------------

describe("Conformance: the vectors are the December 2026 triage set", () => {
  it("carries the vectors the triage added (spec PRs #97, #100, #102)", () => {
    const errors = new Set(loadVectors("errors.json").map((v) => v.id));
    expect(errors.has("error-deliver-to-orchestrator-no-participant")).toBe(true); // #97: -31005, not -31008
    expect(errors.has("error-deliver-to-orchestrator-no-recipient")).toBe(true); // #97: the -31008 case
    expect(errors.has("error-flow-start-id-in-use")).toBe(true); // #100: the reused flow_id
    expect(errors.has("error-deliver-sender-not-principal")).toBe(true); // #100: the sender rule
    const flows = new Set(loadVectors("flow-lifecycle.json").map((v) => v.id));
    expect(flows.has("flow-select-credentials-refused-selection-handle")).toBe(true); // #102: the removed member
    expect(flows.has("flow-match-result-unknown-extension-member-refused")).toBe(true); // #30: the closed set
  });

  it("pins the deliver vectors' post-triage shape: -31005 carries {unsupported: messaging}", () => {
    const v = loadVectors("errors.json").find((x) => x.id === "error-deliver-to-orchestrator-no-participant")!;
    const error = (v.expected_error as { error: { code: number; data?: { unsupported?: string } } }).error;
    expect(error.code).toBe(-31005);
    expect(error.data?.unsupported).toBe("messaging");
  });
});

// ---------------------------------------------------------------------------
// The sender/flows vectors of errors.json (WMP Core Sections 5.1 and 6.2,
// spec #74 and #83, wmp PR #100) — executed against a Peer that serves the
// session each vector describes, exactly as go-wmp's
// TestSessionServiceSenderAndFlowIDVectors runs them:
//
//   - a deliver whose wmp.sender is not the participant identifier of the
//     principal the session is bound to is refused -31002 and neither
//     stored nor forwarded;
//   - a wmp.flow.start whose flow_id was already used in the session, live
//     or ended, is refused -31006 {"reason": "flow_id_in_use",
//     "retryable": false} and the flow that holds the id is untouched.
// ---------------------------------------------------------------------------

describe("Conformance: the sender and flow-id vectors of Core 5.1/6.2 (spec #74/#83)", () => {
  const settle = () => new Promise((r) => setTimeout(r, 10));
  const ALICE = "x509:san:dns:alice.example.com";
  const BOB = "x509:san:dns:bob.example.com";

  /**
   * A responder serving the session the vector's notes describe (Core
   * 8.7.1): the principal it is bound to is alice — the create's sender —
   * and bob is its other participant; messaging is negotiated.
   */
  async function serveVectorSession(v: TestVector) {
    const sid = ((v.input as { params?: { wmp?: { session_id?: string } } }).params?.wmp?.session_id) ?? "ses-a1b2c3d4";
    const t = new MockTransport();
    const peer = new Peer(t, {
      handler: {
        onSessionCreate: async () => ({ wmp: { version: "0.1", session_id: sid }, capabilities: { messaging: { max_size: 65536 }, flows: {} }, security: { mode: "tls" } }),
        onMessageDeliver: vi.fn(),
        onFlowStart: vi.fn(async (p: { wmp: unknown; flow_id: string; flow_type: string }) => ({ wmp: p.wmp, flow_id: p.flow_id, flow_type: p.flow_type })),
      },
    });
    return { t, peer, sid };
  }

  const senderVector = () => loadVectors("errors.json").find((x) => x.id === "error-deliver-sender-not-principal")!;
  const flowIdVector = () => loadVectors("errors.json").find((x) => x.id === "error-flow-start-id-in-use")!;

  it("finds both vectors", () => {
    expect(senderVector()).toBeDefined();
    expect(flowIdVector()).toBeDefined();
  });

  it("error-deliver-sender-not-principal: the Peer answers the vector's -31002 exactly", async () => {
    const v = senderVector();
    const { t } = await serveVectorSession(v);
    // The create binds the session to alice (the sender) with bob as its
    // other participant — the record the vector's notes describe.
    t.receive({
      jsonrpc: "2.0",
      id: "c",
      method: "wmp.session.create",
      params: { wmp: { version: "0.1", sender: ALICE }, participants: [BOB], security: { mode: "tls" } },
    });
    await settle();
    t.receive(v.input as never);
    await settle();
    const resp = t.sent.at(-1) as unknown as { error: unknown };
    expect(resp.error).toEqual((v.expected_error as { error: unknown }).error);
  });

  it("error-flow-start-id-in-use: the Peer answers -31006 flow_id_in_use and touches nothing", async () => {
    const v = flowIdVector();
    const { t, peer } = await serveVectorSession(v);
    t.receive({
      jsonrpc: "2.0",
      id: "c",
      method: "wmp.session.create",
      params: { wmp: { version: "0.1", sender: ALICE }, participants: [BOB], security: { mode: "tls" } },
    });
    await settle();
    const starts = vi.fn(async (p: { wmp: unknown; flow_id: string; flow_type: string }) => ({ wmp: p.wmp, flow_id: p.flow_id, flow_type: p.flow_type }));
    (peer as unknown as { handler: Record<string, unknown> }).handler.onFlowStart = starts;
    // flow-1 is live in the session (the vector's notes): a first start
    // under the id succeeds, and the vector's start is its duplicate.
    t.receive({
      jsonrpc: "2.0",
      id: "flow-1-first",
      method: "wmp.flow.start",
      params: { wmp: { version: "0.1", session_id: "ses-a1b2c3d4", sender: ALICE }, flow_type: "oid4vp", flow_id: "flow-1" },
    });
    await settle();
    t.receive(v.input as never);
    await settle();
    const resp = t.sent.at(-1) as unknown as { error: unknown };
    expect(resp.error).toEqual((v.expected_error as { error: unknown }).error);
    expect(starts).toHaveBeenCalledTimes(1); // the refused restart never reached the handler
  });
});
