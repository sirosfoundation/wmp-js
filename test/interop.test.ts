/**
 * Interoperability tests — run the shared WMP test vectors against wmp-js
 * and assert that responses match the expected cross-implementation output.
 *
 * Vectors live in wmp/vectors/interop.json and are also consumed by
 * go-wmp/pkg/wmp/interop_test.go.
 */

import { describe, it, expect } from "vitest";
import { Peer, type Handler } from "../src/peer.js";
import { WMPError, type Request, type Response, type RPCError } from "../src/jsonrpc.js";
import { Method } from "../src/types.js";
import { MockTransport } from "./mock-transport.js";
import { loadVectors } from "./vectors.js";

// ---------------------------------------------------------------------------
// Test vector types
// ---------------------------------------------------------------------------

interface HandlerAction {
  method: string;
  return?: unknown;
  error?: RPCError;
}

interface PeerOptionsConfig {
  authorize?: boolean;
  validate?: boolean;
}

interface InteropVector {
  id: string;
  description: string;
  conformance_level: string;
  input: Request;
  expected_response?: unknown;
  expected_error?: Response;
  handler_action?: HandlerAction;
  peer_options?: PeerOptionsConfig;
  notes?: string;
}

function loadInteropVectors(): InteropVector[] {
  return loadVectors<InteropVector>("interop.json");
}

// ---------------------------------------------------------------------------
// Handler builder driven by vector instructions
// ---------------------------------------------------------------------------

function buildHandler(action?: HandlerAction): Handler {
  return {
    onResolve: async (_params) => {
      if (action?.method !== Method.Resolve) {
        return undefined as unknown as { wmp: unknown; type: string; uri: string; metadata: unknown };
      }
      if (action.error) {
        throw new WMPError(action.error.code, action.error.message, action.error.data);
      }
      return action.return as { wmp: unknown; type: string; uri: string; metadata: unknown };
    },
  };
}

// ---------------------------------------------------------------------------
// Comparison helpers
// ---------------------------------------------------------------------------

function normalize(value: unknown): unknown {
  return JSON.parse(JSON.stringify(value));
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

const vectors = loadInteropVectors();

/**
 * The live interop.json still holds requests that name no session — entries
 * that predate wmp spec PR #100 (Core §3.2: a session-scoped request other
 * than wmp.session.create MUST name its session, and one that names none is
 * -32602 and is not run). The harness names a session for those and logs it
 * on every run until the spec repo updates them; it is a no-op the day they
 * carry ids. (The same note go-wmp's interop harness carries.)
 */
function nameSessionOfPreWmp100(input: unknown): unknown {
  const msg = input as { id?: unknown; method?: unknown; params?: { wmp?: Record<string, unknown> } } | undefined;
  if (
    !msg ||
    msg.id === undefined ||
    typeof msg.method !== "string" ||
    msg.method === "wmp.session.create" ||
    msg.method === "wmp.session.resume" ||
    msg.method === "wmp.message.fetch" ||
    msg.method === "wmp.relay.register" ||
    !msg.params ||
    typeof msg.params.wmp !== "object" ||
    msg.params.wmp === null ||
    typeof msg.params.wmp.session_id === "string"
  ) {
    return input;
  }
  // eslint-disable-next-line no-console -- spec drift, noted on every run
  console.warn(`spec drift (spec repo TODO): the interop vector's ${msg.method} request names no session (pre-wmp#100); the harness names one`);
  return { ...msg, params: { ...msg.params, wmp: { ...msg.params.wmp, session_id: "ses-interop" } } };
}

describe("Interop vectors", () => {
  for (const v of vectors) {
    it(`${v.id}: ${v.description}`, async () => {
      const transport = new MockTransport();
      const handler = buildHandler(v.handler_action);

      const peerOpts: ConstructorParameters<typeof Peer>[1] = { handler };
      if (v.peer_options?.authorize === false) {
        peerOpts.authorize = () => false;
      }
      if (v.peer_options?.validate === false) {
        peerOpts.validator = {
          validateMethod: () => [{ path: "", message: "rejected by test validator" }],
        };
      }

      new Peer(transport, peerOpts);

      transport.receive(nameSessionOfPreWmp100(v.input));

      // Allow async dispatch to settle.
      await new Promise((resolve) => setTimeout(resolve, 10));

      // Notification with no expected response.
      if (v.expected_response === null) {
        expect(transport.sent, `${v.id}: notifications must not produce a response`).toHaveLength(0);
        return;
      }

      if (v.expected_error) {
        expect(transport.sent, `${v.id}: expected an error response`).toHaveLength(1);
        const resp = transport.sent[0] as Response;
        expect(resp.error, `${v.id}: response must contain error`).toBeDefined();
        expect(resp.error!.code, `${v.id}: error code mismatch`).toBe(v.expected_error.error!.code);
        expect(resp.error!.message, `${v.id}: error message must be non-empty`).toEqual(expect.any(String));
        return;
      }

      if (v.expected_response) {
        expect(transport.sent, `${v.id}: expected a success response`).toHaveLength(1);
        const resp = transport.sent[0] as Response;
        expect(resp.error, `${v.id}: response must not contain error`).toBeUndefined();
        expect(normalize(resp), `${v.id}: full response mismatch`).toEqual(normalize(v.expected_response));
        return;
      }

      expect(transport.sent, `${v.id}: expected no response`).toHaveLength(0);
    });
  }
});
