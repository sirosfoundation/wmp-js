import { describe, it, expect, vi } from "vitest";
import { Peer, type Handler } from "../src/peer.js";
import type { Transport, TransportEvents, TransportEventName } from "../src/transport.js";
import type { Message } from "../src/jsonrpc.js";
import { createResponse, createRequest, createNotification } from "../src/jsonrpc.js";
import {
  Method,
  ErrorCode,
  AckStatus,
  type FlowStartParams,
  type FlowProgressParams,
  type SessionCreateParams,
  type SessionCreateResult,
  type SessionResumeParams,
  type SessionAuthenticateParams,
  type MessagePollParams,
  type CapabilityUpdateParams,
  type CapabilityListParams,
} from "../src/types.js";
import { EventReasonCode } from "../src/evidence.js";
import { responderAuthPayload } from "../src/challenge.js";
import { classifyDeliverError, unsupportedError } from "../src/errors.js";

// ---------------------------------------------------------------------------
// Mock transport — in-memory, synchronous
// ---------------------------------------------------------------------------

class MockTransport implements Transport {
  private listeners = new Map<string, Set<(...args: unknown[]) => void>>();
  sent: Message[] = [];
  closed = false;

  async send(msg: Message): Promise<void> {
    this.sent.push(msg);
  }

  close(): void {
    this.closed = true;
  }

  on<K extends TransportEventName>(event: K, listener: TransportEvents[K]): void {
    let set = this.listeners.get(event);
    if (!set) {
      set = new Set();
      this.listeners.set(event, set);
    }
    set.add(listener as (...args: unknown[]) => void);
  }

  off<K extends TransportEventName>(event: K, listener: TransportEvents[K]): void {
    this.listeners.get(event)?.delete(listener as (...args: unknown[]) => void);
  }

  /** Simulate receiving a message from the remote side. */
  receive(msg: Message): void {
    this.listeners.get("message")?.forEach((fn) => fn(msg));
  }

  /** Simulate transport close. */
  simulateClose(): void {
    this.listeners.get("close")?.forEach((fn) => fn());
  }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

describe("Peer", () => {
  it("sends a call and resolves on response", async () => {
    const transport = new MockTransport();
    const peer = new Peer(transport);

    const callPromise = peer.call("wmp.session.create", { wmp: { version: "0.1" } });

    // The transport should have the outgoing request.
    expect(transport.sent).toHaveLength(1);
    const req = transport.sent[0] as { id: string; method: string };
    expect(req.method).toBe("wmp.session.create");

    // Simulate the response.
    transport.receive(
      createResponse(req.id, {
        wmp: { version: "0.1", session_id: "ses-123" },
        security: { mode: "tls" },
      }),
    );

    const result = await callPromise;
    expect((result as { wmp: { session_id: string } }).wmp.session_id).toBe("ses-123");
  });

  it("rejects a call on error response", async () => {
    const transport = new MockTransport();
    const peer = new Peer(transport);

    const callPromise = peer.call("wmp.session.create", {});
    const req = transport.sent[0] as { id: string };

    transport.receive({
      jsonrpc: "2.0",
      id: req.id,
      error: { code: ErrorCode.NotAuthorized, message: "Not authorized" },
    });

    await expect(callPromise).rejects.toThrow("Not authorized");
  });

  it("dispatches incoming request to handler", async () => {
    const transport = new MockTransport();
    const handler: Handler = {
      onFlowStart: vi.fn(async (params: FlowStartParams) => ({
        wmp: params.wmp,
        flow_id: params.flow_id,
        flow_type: params.flow_type,
      })),
    };
    new Peer(transport, { handler });

    // Simulate incoming flow.start request.
    transport.receive(
      createRequest(Method.FlowStart, {
        wmp: { version: "0.1", session_id: "ses-1" },
        flow_type: "approval",
        flow_id: "flow-1",
      }) as Message,
    );

    // Wait for async dispatch.
    await new Promise((r) => setTimeout(r, 10));

    expect(handler.onFlowStart).toHaveBeenCalled();
    // Response should be sent back.
    expect(transport.sent).toHaveLength(1);
    const resp = transport.sent[0] as { result: { flow_id: string } };
    expect(resp.result.flow_id).toBe("flow-1");
  });

  it("dispatches notifications to handler", async () => {
    const transport = new MockTransport();
    const handler: Handler = {
      onFlowProgress: vi.fn(),
    };
    new Peer(transport, { handler });

    transport.receive(
      createNotification(Method.FlowProgress, {
        wmp: { version: "0.1", session_id: "ses-1" },
        flow_id: "flow-1",
        step: "processing",
      }) as Message,
    );

    await new Promise((r) => setTimeout(r, 10));
    expect(handler.onFlowProgress).toHaveBeenCalledWith(
      expect.objectContaining({ flow_id: "flow-1", step: "processing" }),
    );

    // No response for notifications.
    expect(transport.sent).toHaveLength(0);
  });

  it("returns method-not-found for unhandled methods", async () => {
    const transport = new MockTransport();
    new Peer(transport);

    transport.receive(
      createRequest("wmp.unknown.method", {}) as Message,
    );

    await new Promise((r) => setTimeout(r, 10));
    expect(transport.sent).toHaveLength(1);
    const resp = transport.sent[0] as { error: { code: number } };
    expect(resp.error.code).toBe(ErrorCode.MethodNotFound);
  });

  it("rejects pending calls on close", async () => {
    const transport = new MockTransport();
    const peer = new Peer(transport);

    const callPromise = peer.call("wmp.session.create", {});
    peer.close();

    await expect(callPromise).rejects.toThrow("Peer closed");
    expect(transport.closed).toBe(true);
  });

  it("rejects pending calls on transport close", async () => {
    const transport = new MockTransport();
    const peer = new Peer(transport);

    const callPromise = peer.call("wmp.session.create", {});
    transport.simulateClose();

    await expect(callPromise).rejects.toThrow("Transport closed");
  });

  it("createSession sets sessionId", async () => {
    const transport = new MockTransport();
    const peer = new Peer(transport);

    const promise = peer.createSession({ security: { mode: "tls" } });
    const req = transport.sent[0] as { id: string };

    transport.receive(
      createResponse(req.id, {
        wmp: { version: "0.1", session_id: "ses-abc" },
        security: { mode: "tls" },
      }),
    );

    await promise;
    expect(peer.session).toBe("ses-abc");
  });

  it("createSession calls setSessionId on transport when available", async () => {
    const transport = new MockTransport();
    const setSessionId = vi.fn();
    (transport as unknown as { setSessionId: typeof setSessionId }).setSessionId = setSessionId;

    const peer = new Peer(transport);
    const promise = peer.createSession({ security: { mode: "tls" } });
    const req = transport.sent[0] as { id: string };

    transport.receive(
      createResponse(req.id, {
        wmp: { version: "0.1", session_id: "ses-bound" },
        security: { mode: "tls" },
      }),
    );

    await promise;
    expect(setSessionId).toHaveBeenCalledWith("ses-bound");
  });

  it("notify sends a notification", async () => {
    const transport = new MockTransport();
    const peer = new Peer(transport);

    await peer.notify(Method.FlowProgress, {
      wmp: { version: "0.1" },
      flow_id: "f1",
      step: "done",
    });

    expect(transport.sent).toHaveLength(1);
    const msg = transport.sent[0] as { id?: string; method: string };
    expect(msg.id).toBeUndefined();
    expect(msg.method).toBe(Method.FlowProgress);
  });

  // -------------------------------------------------------------------------
  // Tests for newly-added dispatch paths (alignment with go-wmp)
  // -------------------------------------------------------------------------

  it("dispatches session.resume to handler", async () => {
    const transport = new MockTransport();
    const handler: Handler = {
      onSessionResume: vi.fn(async (p: SessionResumeParams) => ({
        wmp: { version: "0.1", session_id: p.session_id },
        resumed: true,
        missed_messages: 0,
        security: { mode: "tls" },
      })),
    };
    new Peer(transport, { handler });

    transport.receive(
      createRequest(Method.SessionResume, {
        wmp: { version: "0.1" },
        session_id: "ses-1",
        resumption_token: "tok-1",
      }) as Message,
    );
    await new Promise((r) => setTimeout(r, 10));

    expect(handler.onSessionResume).toHaveBeenCalled();
    expect(transport.sent).toHaveLength(1);
    expect((transport.sent[0] as { result: { resumed: boolean } }).result.resumed).toBe(true);
  });

  it("dispatches session.authenticate to handler", async () => {
    const transport = new MockTransport();
    const handler: Handler = {
      onSessionAuthenticate: vi.fn(async () => ({
        wmp: { version: "0.1" },
        authenticated: true,
        identity: "did:web:example.com",
      })),
    };
    new Peer(transport, { handler });

    transport.receive(
      createRequest(Method.SessionAuthenticate, {
        wmp: { version: "0.1", session_id: "ses-1" },
        auth: { type: "bearer", token: "tok" },
      }) as Message,
    );
    await new Promise((r) => setTimeout(r, 10));

    expect(handler.onSessionAuthenticate).toHaveBeenCalled();
    const resp = transport.sent[0] as { result: { authenticated: boolean } };
    expect(resp.result.authenticated).toBe(true);
  });

  it("dispatches message.deliver notification to handler", async () => {
    const transport = new MockTransport();
    const handler: Handler = {
      onMessageDeliver: vi.fn(),
    };
    new Peer(transport, { handler });

    transport.receive(
      createNotification(Method.MessageDeliver, {
        wmp: { version: "0.1", session_id: "ses-1" },
        content_type: "text/plain",
        body: "hello",
      }) as Message,
    );
    await new Promise((r) => setTimeout(r, 10));

    expect(handler.onMessageDeliver).toHaveBeenCalled();
    expect(transport.sent).toHaveLength(0); // notification, no response
  });

  it("dispatches message.ack notification to handler", async () => {
    const transport = new MockTransport();
    const handler: Handler = {
      onMessageAck: vi.fn(),
    };
    new Peer(transport, { handler });

    transport.receive(
      createNotification(Method.MessageAck, {
        wmp: { version: "0.1", session_id: "ses-1" },
        message_ids: ["m1"],
        status: "received",
      }) as Message,
    );
    await new Promise((r) => setTimeout(r, 10));

    expect(handler.onMessageAck).toHaveBeenCalled();
  });

  it("dispatches session.create with the 4.4.5 nonce and returns the responder auth", async () => {
    const transport = new MockTransport();
    const handler: Handler = {
      onSessionCreate: vi.fn(async (p: SessionCreateParams) => {
        // The initiator's nonce reached the responder (Core 4.4.5).
        expect(p.nonce).toBe("n-123");
        const result: SessionCreateResult = {
          wmp: { version: "0.1", session_id: "ses-1", timestamp: "2026-04-29T10:15:30Z" },
          capabilities: {},
          security: { mode: "tls" },
        };
        // The responder signs the nonce as the 4.4.3 object: the nonce as
        // challenge, its own identifier as sender, the result's
        // wmp.timestamp as timestamp. The signature here is the payload
        // itself — the initiator's check below is the same either way.
        const payload = responderAuthPayload(p.nonce!, "x509:san:dns:relay.example.com", result);
        result.auth = {
          type: "x5c",
          challenge: p.nonce,
          signature: JSON.stringify(payload),
          x5c: ["MIIB..."],
        };
        return result;
      }),
    };
    new Peer(transport, { handler });

    transport.receive(
      createRequest(Method.SessionCreate, {
        wmp: { version: "0.1" },
        security: { mode: "tls" },
        nonce: "n-123",
      }) as Message,
    );
    await new Promise((r) => setTimeout(r, 10));

    expect(handler.onSessionCreate).toHaveBeenCalled();
    const resp = transport.sent[0] as { result: SessionCreateResult };
    expect(resp.result.auth?.challenge).toBe("n-123");
    // The initiator verifies: rebuild the signed object from the result and
    // compare it with what the responder signed.
    const rebuilt = responderAuthPayload("n-123", "x509:san:dns:relay.example.com", resp.result);
    expect(JSON.parse(resp.result.auth!.signature)).toEqual(rebuilt);
  });

  it("dispatches message.ack with a rejected status and the 5.3 reason", async () => {
    const transport = new MockTransport();
    const handler: Handler = {
      onMessageAck: vi.fn(),
    };
    new Peer(transport, { handler });

    transport.receive(
      createNotification(Method.MessageAck, {
        wmp: { version: "0.1", session_id: "ses-1" },
        message_ids: ["m1"],
        status: AckStatus.Rejected,
        reason: {
          code: EventReasonCode.DecryptionFailed,
          text: "Recipient could not decrypt the message",
        },
      }) as Message,
    );
    await new Promise((r) => setTimeout(r, 10));

    expect(handler.onMessageAck).toHaveBeenCalledWith(
      expect.objectContaining({
        status: "rejected",
        reason: {
          code: "decryption_failed",
          text: "Recipient could not decrypt the message",
        },
      }),
    );
  });

  it("dispatches message.poll request to handler", async () => {
    const transport = new MockTransport();
    const handler: Handler = {
      onMessagePoll: vi.fn(async () => ({
        wmp: { version: "0.1" },
        messages: [{ id: "m1" }],
      })),
    };
    new Peer(transport, { handler });

    transport.receive(
      createRequest(Method.MessagePoll, {
        wmp: { version: "0.1", session_id: "ses-1" },
      }) as Message,
    );
    await new Promise((r) => setTimeout(r, 10));

    expect(handler.onMessagePoll).toHaveBeenCalled();
    const resp = transport.sent[0] as { result: { messages: unknown[] } };
    expect(resp.result.messages).toHaveLength(1);
  });

  it("dispatches message.status notification to handler", async () => {
    const transport = new MockTransport();
    const handler: Handler = {
      onMessageStatus: vi.fn(),
    };
    new Peer(transport, { handler });

    transport.receive(
      createNotification(Method.MessageStatus, {
        wmp: { version: "0.1", session_id: "ses-1" },
        message_id: "m1",
        status: "delivered",
      }) as Message,
    );
    await new Promise((r) => setTimeout(r, 10));

    expect(handler.onMessageStatus).toHaveBeenCalled();
  });

  it("dispatches capability.update request to handler", async () => {
    const transport = new MockTransport();
    const handler: Handler = {
      onCapabilityUpdate: vi.fn(async () => ({
        wmp: { version: "0.1" },
        capabilities: { messaging: {} },
        security: { mode: "tls" },
      })),
    };
    new Peer(transport, { handler });

    transport.receive(
      createRequest(Method.CapabilityUpdate, {
        wmp: { version: "0.1", session_id: "ses-1" },
        add: { relay: {} },
      }) as Message,
    );
    await new Promise((r) => setTimeout(r, 10));

    expect(handler.onCapabilityUpdate).toHaveBeenCalled();
    expect(transport.sent).toHaveLength(1);
  });

  it("dispatches capability.list request to handler", async () => {
    const transport = new MockTransport();
    const handler: Handler = {
      onCapabilityList: vi.fn(async () => ({
        wmp: { version: "0.1" },
        capabilities: {},
        security: { mode: "tls" },
      })),
    };
    new Peer(transport, { handler });

    transport.receive(
      createRequest(Method.CapabilityList, {
        wmp: { version: "0.1", session_id: "ses-1" },
      }) as Message,
    );
    await new Promise((r) => setTimeout(r, 10));

    expect(handler.onCapabilityList).toHaveBeenCalled();
    expect(transport.sent).toHaveLength(1);
  });

  it("returns method-not-found for unhandled session.resume", async () => {
    const transport = new MockTransport();
    new Peer(transport); // no handler methods defined

    transport.receive(
      createRequest(Method.SessionResume, {
        wmp: { version: "0.1" },
        session_id: "ses-1",
        resumption_token: "tok",
      }) as Message,
    );
    await new Promise((r) => setTimeout(r, 10));

    expect(transport.sent).toHaveLength(1);
    const resp = transport.sent[0] as { error: { code: number } };
    expect(resp.error.code).toBe(ErrorCode.MethodNotFound);
  });

  it("returns method-not-found for unhandled message.poll", async () => {
    const transport = new MockTransport();
    new Peer(transport);

    transport.receive(
      createRequest(Method.MessagePoll, {
        wmp: { version: "0.1", session_id: "ses-1" },
      }) as Message,
    );
    await new Promise((r) => setTimeout(r, 10));

    expect(transport.sent).toHaveLength(1);
    const resp = transport.sent[0] as { error: { code: number } };
    expect(resp.error.code).toBe(ErrorCode.MethodNotFound);
  });

  it("returns method-not-found for unhandled capability.update", async () => {
    const transport = new MockTransport();
    new Peer(transport);

    transport.receive(
      createRequest(Method.CapabilityUpdate, {
        wmp: { version: "0.1", session_id: "ses-1" },
        add: {},
      }) as Message,
    );
    await new Promise((r) => setTimeout(r, 10));

    expect(transport.sent).toHaveLength(1);
    const resp = transport.sent[0] as { error: { code: number } };
    expect(resp.error.code).toBe(ErrorCode.MethodNotFound);
  });
});

// ---------------------------------------------------------------------------
// The deliver errors of Core Section 5.1 (spec #29): -31005 for a session
// that did not negotiate messaging, -31008 for one that did and has no
// recipient — and the client-side classifier that tells them apart.
// ---------------------------------------------------------------------------

describe("Peer: wmp.message.deliver refusals (Core 5.1, spec #29)", () => {
  const settle = () => new Promise((r) => setTimeout(r, 10));
  const deliver = (session: string) =>
    createRequest(Method.MessageDeliver, {
      wmp: { version: "0.1", session_id: session, sender: "x509:san:dns:alice.example.com" },
      to: ["x509:san:dns:bob.example.com"],
      content_type: "text/plain",
      body: "Hello",
    }) as Message;

  /** A responder that serves the given session with the given capabilities. */
  async function orchestrator(sessionId: string, capabilities: Record<string, unknown>, handler: Handler = {}) {
    const t = new MockTransport();
    new Peer(t, {
      handler: {
        ...handler,
        onSessionCreate: async () => ({
          wmp: { version: "", session_id: sessionId },
          capabilities,
          security: { mode: "tls" },
        }),
      },
    });
    t.receive(createRequest(Method.SessionCreate, { wmp: { version: "0.1" }, security: { mode: "tls" } }) as Message);
    await settle();
    return t;
  }

  it("a session that did not negotiate messaging is -31005 with data {unsupported: messaging}, not -31008", async () => {
    const t = await orchestrator("ses-orch001", { flows: true, sign: true });
    t.receive(deliver("ses-orch001"));
    await settle();
    const resp = t.sent.at(-1) as unknown as { error: { code: number; message: string; data?: unknown } };
    expect(resp.error).toEqual({
      code: -31005,
      message: "Capability not supported",
      data: { unsupported: "messaging" },
    });
  });

  it("a session that negotiated messaging and has no recipient is -31008", async () => {
    const t = await orchestrator("ses-orch002", { flows: true, messaging: { max_size: 65536 } });
    t.receive(deliver("ses-orch002"));
    await settle();
    const resp = t.sent.at(-1) as unknown as { error: { code: number; message: string } };
    expect(resp.error).toEqual({ code: -31008, message: "Participant not found" });
  });

  it("a session that negotiated messaging delivers to the handler; one that did not never does", async () => {
    const onMessageDeliver = vi.fn();
    const t = await orchestrator("ses-yes", { messaging: true }, { onMessageDeliver });
    t.receive(deliver("ses-yes"));
    await settle();
    expect(onMessageDeliver).toHaveBeenCalledTimes(1);
    expect((t.sent.at(-1) as { error?: unknown }).error).toBeUndefined();

    const refused = vi.fn();
    const t2 = await orchestrator("ses-no", { flows: true }, { onMessageDeliver: refused });
    t2.receive(deliver("ses-no"));
    await settle();
    expect(refused).not.toHaveBeenCalled();
    expect((t2.sent.at(-1) as { error?: unknown }).error).toBeDefined();
  });

  it("a deliver notification is never answered, whatever the session negotiated", async () => {
    for (const capabilities of [{ flows: true }, { messaging: true }]) {
      const onMessageDeliver = vi.fn();
      const t = await orchestrator("ses-n", capabilities, { onMessageDeliver });
      const before = t.sent.length;
      t.receive(createNotification(Method.MessageDeliver, {
        wmp: { version: "0.1", session_id: "ses-n" },
        to: ["x509:san:dns:bob.example.com"],
        content_type: "text/plain",
        body: "Hello",
      }) as Message);
      await settle();
      expect(t.sent).toHaveLength(before); // a notification gets no response
      expect(onMessageDeliver).toHaveBeenCalledTimes(1); // and is still delivered
    }
  });

  it("fails closed: a deliver request naming a session whose grant this peer cannot name is -31005", async () => {
    const t = await orchestrator("ses-a", { messaging: true });
    t.receive(deliver("ses-someone-elses")); // not the session this peer serves
    await settle();
    const resp = t.sent.at(-1) as unknown as { error: { code: number; data?: unknown } };
    expect(resp.error.code).toBe(-31005);
    expect(resp.error.data).toEqual({ unsupported: "messaging" });
  });

  it("a peer that serves no session stays peer-to-peer: the handler gets the message as before", async () => {
    const t = new MockTransport();
    const onMessageDeliver = vi.fn();
    new Peer(t, { handler: { onMessageDeliver } });
    t.receive(deliver("ses-1"));
    await settle();
    expect(onMessageDeliver).toHaveBeenCalledTimes(1);
    expect((t.sent[0] as { error?: unknown }).error).toBeUndefined(); // delivered, no refusal

    // Without a handler the empty answer stands, as it always was (an
    // unhandled deliver was never "method not found").
    const t2 = new MockTransport();
    new Peer(t2, {});
    t2.receive(deliver("ses-1"));
    await settle();
    expect(t2.sent[0]).toEqual({ jsonrpc: "2.0", id: (t2.sent[0] as { id: string }).id, result: undefined });
  });
});

describe("classifyDeliverError: the client recognizes the deliver errors (Core 5.1, spec #29)", () => {
  it("separates -31005 {unsupported: messaging} from -31008, and reports everything else as-is", () => {
    expect(classifyDeliverError({ code: -31005, message: "Capability not supported", data: { unsupported: "messaging" } })).toEqual({
      kind: "messaging_not_supported",
    });
    expect(classifyDeliverError({ code: -31008, message: "Participant not found" })).toEqual({ kind: "no_recipient" });
    // A -31005 that names another capability, and any other code, are "other".
    expect(classifyDeliverError({ code: -31005, message: "Capability not supported", data: { unsupported: "mcp" } })).toEqual({
      kind: "other",
      code: -31005,
      message: "Capability not supported",
    });
    expect(classifyDeliverError({ code: -31002, message: "Not authorized" })).toEqual({
      kind: "other",
      code: -31002,
      message: "Not authorized",
    });
    // No error: the message was accepted.
    expect(classifyDeliverError(undefined)).toBeUndefined();
  });

  it("classifies the error a WMPError carries", () => {
    const err = unsupportedError("messaging");
    expect(classifyDeliverError(err)).toEqual({ kind: "messaging_not_supported" });
  });
});

// ---------------------------------------------------------------------------
// The no-session rule (Core 3.2, transport 4.5, spec #80): a session-scoped
// request other than wmp.session.create names its session on every binding;
// one that names none is -32602 and is not run. Exempt exactly as the spec
// names: the create, the resume (params.session_id), the MLS fetch
// (params.sessions) and the sessionless relay.register. A method nobody
// knows is still -32601.
// ---------------------------------------------------------------------------

describe("Peer: the no-session rule (Core 3.2, spec #80)", () => {
  const settle = () => new Promise((r) => setTimeout(r, 10));

  it("refuses a session-scoped request that names no session, and does not run it", async () => {
    const transport = new MockTransport();
    const onFlowStart = vi.fn(async (p: FlowStartParams) => ({ wmp: p.wmp, flow_id: p.flow_id, flow_type: p.flow_type }));
    const onMessageDeliver = vi.fn();
    new Peer(transport, { handler: { onFlowStart, onMessageDeliver } });

    transport.receive(createRequest(Method.FlowStart, { wmp: { version: "0.1" }, flow_type: "x", flow_id: "f1" }) as Message);
    await settle();
    const resp = transport.sent[0] as unknown as { error: { code: number; data?: unknown } };
    expect(resp.error).toEqual({ code: -32602, message: "Invalid params", data: { reason: "session id required" } });
    expect(onFlowStart).not.toHaveBeenCalled();

    transport.receive(createNotification(Method.MessageDeliver, { wmp: { version: "0.1" }, to: [], body: "x" }) as Message);
    await settle();
    expect(onMessageDeliver).not.toHaveBeenCalled(); // a notification that names none is not run either
  });

  it("runs the same request when it names a session", async () => {
    const transport = new MockTransport();
    const onFlowStart = vi.fn(async (p: FlowStartParams) => ({ wmp: p.wmp, flow_id: p.flow_id, flow_type: p.flow_type }));
    new Peer(transport, { handler: { onFlowStart } });
    transport.receive(createRequest(Method.FlowStart, { wmp: { version: "0.1", session_id: "ses-1" }, flow_type: "x", flow_id: "f1" }) as Message);
    await settle();
    expect(onFlowStart).toHaveBeenCalledTimes(1);
    expect((transport.sent[0] as { error?: unknown }).error).toBeUndefined();
  });

  it("exempts exactly the four the spec names", async () => {
    const transport = new MockTransport();
    const onSessionCreate = vi.fn(async () => ({ wmp: { version: "0.1", session_id: "ses-1" }, capabilities: {}, security: { mode: "tls" } }));
    const onSessionResume = vi.fn(async () => ({ wmp: { version: "0.1", session_id: "ses-1" }, resumed: true, missed_messages: 0, security: { mode: "tls" } }));
    new Peer(transport, { handler: { onSessionCreate, onSessionResume } });
    // The create names no session (the server assigns it); the resume selects
    // its session by params.session_id.
    transport.receive(createRequest(Method.SessionCreate, { wmp: { version: "0.1" }, security: { mode: "tls" } }) as Message);
    await settle();
    expect(onSessionCreate).toHaveBeenCalledTimes(1);
    transport.receive(createRequest(Method.SessionResume, { wmp: { version: "0.1" }, session_id: "ses-1", resumption_token: "t" }) as Message);
    await settle();
    expect(onSessionResume).toHaveBeenCalledTimes(1);
    expect((transport.sent[1] as { error?: unknown }).error).toBeUndefined();
  });

  it("a method nobody knows is still -32601, not the session rule", async () => {
    const transport = new MockTransport();
    new Peer(transport, {});
    transport.receive(createRequest("wmp.unknown.method", { wmp: { version: "0.1" } }) as Message);
    await settle();
    expect((transport.sent[0] as unknown as { error: { code: number } }).error.code).toBe(-32601);
  });

  it("a registered profile method that names no session is -32602", async () => {
    const transport = new MockTransport();
    const peer = new Peer(transport, {});
    peer.use({
      name: "test-profile",
      capabilities: () => [],
      init: () => {},
      methods: () => ["wmp.test.method"],
      handleMethod: async () => ({}),
    } as never);
    transport.receive(createRequest("wmp.test.method", { wmp: { version: "0.1" } }) as Message);
    await settle();
    expect((transport.sent[0] as unknown as { error: { code: number } }).error.code).toBe(-32602);
  });
});

// ---------------------------------------------------------------------------
// The sender and recipients rules of Core 5.1 (spec #74), for a session this
// peer serves: wmp.sender must equal the session principal's participant
// identifier (-31002), and each member of `to` must name a participant of
// the session (-31008, the whole message refused). A peer that knows neither
// the principal nor the participant set checks neither.
// ---------------------------------------------------------------------------

describe("Peer: the deliver sender and recipients (Core 5.1, spec #74)", () => {
  const settle = () => new Promise((r) => setTimeout(r, 10));
  const ALICE = "x509:san:dns:alice.example.com";
  const BOB = "x509:san:dns:bob.example.com";

  /** A responder that serves a session created by `sender` naming `participants`. */
  async function serve(sender?: string, participants?: string[], onMessageDeliver = vi.fn()) {
    const t = new MockTransport();
    new Peer(t, {
      handler: {
        onSessionCreate: async () => ({ wmp: { version: "0.1", session_id: "ses-1" }, capabilities: { messaging: true }, security: { mode: "tls" } }),
        onMessageDeliver,
      },
    });
    t.receive(createRequest(Method.SessionCreate, {
      wmp: { version: "0.1", ...(sender ? { sender } : {}) },
      ...(participants ? { participants } : {}),
      security: { mode: "tls" },
    }) as Message);
    await settle();
    t.sent.length = 0;
    return { t, onMessageDeliver };
  }

  const deliver = (sender?: string, to?: string[]) =>
    createRequest(Method.MessageDeliver, {
      wmp: { version: "0.1", session_id: "ses-1", ...(sender ? { sender } : {}) },
      to: to ?? [BOB],
      content_type: "text/plain",
      body: "hello",
    }) as Message;

  it("a deliver whose sender is not the session principal is -31002 and is not delivered", async () => {
    const { t, onMessageDeliver } = await serve(ALICE, [BOB]);
    t.receive(deliver("x509:san:dns:mallory.example.com"));
    await settle();
    expect((t.sent[0] as unknown as { error: { code: number } }).error.code).toBe(-31002);
    expect(onMessageDeliver).not.toHaveBeenCalled();
  });

  it("the session principal's own sender is delivered", async () => {
    const { t, onMessageDeliver } = await serve(ALICE, [BOB]);
    t.receive(deliver(ALICE));
    await settle();
    expect(onMessageDeliver).toHaveBeenCalledTimes(1);
    expect((t.sent[0] as { error?: unknown }).error).toBeUndefined();
  });

  it("a deliver to a non-participant is -31008 and no recipient receives it", async () => {
    const { t, onMessageDeliver } = await serve(ALICE, [BOB]);
    // A session identifier in `to` is not a participant; nor is an unknown id.
    for (const to of [["ses-2"], ["did:key:z6MkNobody"], [BOB, "ses-other"]]) {
      t.sent.length = 0;
      t.receive(deliver(ALICE, to));
      await settle();
      expect((t.sent[0] as unknown as { error: { code: number } }).error.code).toBe(-31008);
    }
    expect(onMessageDeliver).not.toHaveBeenCalled();
  });

  it("a refused notification is dropped, not answered", async () => {
    const { t, onMessageDeliver } = await serve(ALICE, [BOB]);
    t.receive(createNotification(Method.MessageDeliver, {
      wmp: { version: "0.1", session_id: "ses-1", sender: "x509:san:dns:mallory.example.com" },
      to: [BOB],
      body: "hello",
    }) as Message);
    await settle();
    expect(onMessageDeliver).not.toHaveBeenCalled();
    expect(t.sent).toHaveLength(0);
  });

  it("a peer that recorded no principal and no participant set checks neither", async () => {
    const { t, onMessageDeliver } = await serve(undefined, undefined);
    t.receive(deliver("x509:san:dns:mallory.example.com", ["did:key:z6MkNobody"]));
    await settle();
    expect(onMessageDeliver).toHaveBeenCalledTimes(1); // neither fact is known: the transport's posture
  });
});
