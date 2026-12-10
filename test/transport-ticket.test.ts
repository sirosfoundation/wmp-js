/**
 * The event-stream ticket of wmp-transport Section 4.3.1 (spec #71/#81,
 * wmp-js #63): a browser's EventSource cannot set an Authorization header,
 * so the stream is authenticated by a single-use ticket — minted by an
 * authenticated POST that carries the cursor in its body (validated there:
 * a gap is that POST's 410) and redeemed by the GET that opens the stream.
 * An EventSource that reconnected by itself would reuse a spent ticket, so
 * the transport closes it on any error and opens a new one with a new
 * ticket; a cursor is never invented (none goes out without one).
 */

import { describe, it, expect, afterEach, vi } from "vitest";
import { HttpSseTransport } from "../src/transport.js";
import { Peer } from "../src/peer.js";
import { Method } from "../src/types.js";
import type { Message } from "../src/jsonrpc.js";
import { SseStub } from "./support/sse-stub.js";
import { FetchEventSource } from "./support/eventsource.js";

const AUTH = "Bearer alice";
const settle = (ms = 80) => new Promise((r) => setTimeout(r, ms));

const progress = (sid: string, flow: string, step: string) => ({
  jsonrpc: "2.0",
  method: "wmp.flow.progress",
  params: { wmp: { version: "0.1", session_id: sid }, flow_id: flow, step },
});

let stub: SseStub;
let transport: HttpSseTransport | undefined;

async function setup(eventBuffer = 200): Promise<{ t: HttpSseTransport; peer: Peer; got: Message[]; sid: string; lost: Error[] }> {
  stub = new SseStub({ eventBuffer, principals: { alice: AUTH } });
  await stub.start();
  FetchEventSource.instances = [];
  const t = new HttpSseTransport(`${stub.url}/wmp`, `${stub.url}/wmp/events`, {
    authorization: AUTH,
    streamTicket: true,
    EventSource: FetchEventSource as unknown as typeof EventSource,
  });
  transport = t;
  const got: Message[] = [];
  const lost: Error[] = [];
  const peer = new Peer(t, { onSessionLost: (e) => lost.push(e) });
  t.on("message", (m) => got.push(m));
  const res = await peer.createSession({ participants: [], capabilities: {} });
  const sid = res.wmp.session_id!;
  t.connectSSE();
  await settle();
  return { t, peer, got, sid, lost };
}

afterEach(async () => {
  transport?.close();
  transport = undefined;
  await stub?.stop();
});

describe("the stream ticket (transport 4.3.1)", () => {
  it("mints one per connection: an authenticated POST, then a GET that carries the ticket and no header", async () => {
    const { t, sid } = await setup();
    // The mint: authenticated, the session in Wmp-Session-Id, no cursor yet.
    expect(stub.ticketPosts).toHaveLength(1);
    expect(stub.ticketPosts[0]).toMatchObject({ session: sid, principal: "alice", lastEventId: undefined });
    expect(stub.ticketPosts[0].body).toBe(""); // no last_event_id is invented
    // The GET: session, ticket, no cursor — and no Authorization header on it
    // (the ticket is the stream's credential; a browser EventSource sends none).
    const get = stub.gets.at(-1)!;
    expect(get.query.session_id).toBe(sid);
    expect(get.query.ticket).toBeTruthy();
    expect(get.query.last_event_id).toBeUndefined();
    expect(get.header).toBeUndefined();
    expect(FetchEventSource.instances.at(-1)!.init).toBeUndefined();
    expect(t.lastEventId).toBeUndefined();
    // The stream is open and live.
    stub.emit(sid, progress(sid, "f", "s1"));
    await settle();
    const last = t.lastEventId;
    expect(last).toBeTruthy();
  });

  it("opens only when a session is bound: the ticket is bound to one session", async () => {
    stub = new SseStub({ eventBuffer: 200, principals: { alice: AUTH } });
    await stub.start();
    FetchEventSource.instances = [];
    const t = new HttpSseTransport(`${stub.url}/wmp`, `${stub.url}/wmp/events`, {
      authorization: AUTH,
      streamTicket: true,
      EventSource: FetchEventSource as unknown as typeof EventSource,
    });
    transport = t;
    t.connectSSE(); // before any session: nothing to mint a ticket for
    await settle();
    expect(stub.ticketPosts).toHaveLength(0);
    expect(FetchEventSource.instances).toHaveLength(0);
    const peer = new Peer(t, {});
    const res = await peer.createSession({ participants: [], capabilities: {} });
    await settle();
    // The binding opened the stream, with its ticket.
    expect(stub.ticketPosts).toHaveLength(1);
    expect(stub.ticketPosts[0].session).toBe(res.wmp.session_id);
    expect(stub.gets.at(-1)!.query.session_id).toBe(res.wmp.session_id);
  });

  it("reconnects with the recorded cursor in the ticket request and the query, and never reuses a spent ticket", async () => {
    const { t, got, sid } = await setup();
    stub.emit(sid, progress(sid, "f1", "s1"));
    stub.emit(sid, progress(sid, "f1", "s2"));
    await settle();
    const cursor = t.lastEventId!;
    expect(got.filter((m) => "method" in m && m.method === Method.FlowProgress)).toHaveLength(2);

    stub.dropConnections(sid);
    stub.emit(sid, progress(sid, "f1", "s3"));
    await settle(250);
    // A new ticket was minted for the reconnect, carrying the cursor.
    expect(stub.ticketPosts).toHaveLength(2);
    expect(stub.ticketPosts[1]).toMatchObject({ session: sid, lastEventId: cursor });
    const get = stub.gets.at(-1)!;
    expect(get.query.last_event_id).toBe(cursor);
    expect(get.query.ticket).toBeTruthy();
    expect(get.query.ticket).not.toBe(stub.gets[0].query.ticket); // never the spent one
    // The earlier ticket is spent: a GET that presents it again is 401.
    const spent = await fetch(`${stub.url}/wmp/events?session_id=${sid}&ticket=${stub.gets[0].query.ticket}`);
    expect(spent.status).toBe(401);
    // Exactly the one missed event, delivered once.
    expect(got.filter((m) => "method" in m && m.method === Method.FlowProgress)).toHaveLength(3);
  });

  it("a 410 from the ticket request is the gap: the cursor is discarded, a cursorless stream opens, the Peer resumes", async () => {
    const { t, peer, got, sid, lost } = await setup(3);
    const atGap: { cursor?: string; open: boolean }[] = [];
    const gaps = vi.fn(() => {
      atGap.push({ cursor: t.lastEventId, open: FetchEventSource.instances.at(-1)!.readyState === 1 });
    });
    t.on("gap", gaps);
    stub.emit(sid, progress(sid, "flow-1", "step-1"));
    await settle();
    const oldCursor = t.lastEventId!;
    const tokenBefore = peer.token;

    stub.dropConnections(sid);
    for (const s of ["step-2", "step-3", "step-4", "step-5", "step-6"]) stub.emit(sid, progress(sid, "flow-1", s));
    t.reconnectSSE(); // cursor = oldCursor, which the 3-event buffer has evicted past
    await settle(300);

    // The gap was observed on the ticket POST (the page can see it), not on a probe.
    expect(gaps).toHaveBeenCalledTimes(1);
    expect(atGap[0]).toEqual({ cursor: undefined, open: true });
    expect(t.lastEventId).not.toBe(oldCursor);
    // The refused mint (the 410), then the cursorless one.
    expect(stub.ticketPosts.at(-1)!.lastEventId).toBeUndefined();
    expect(stub.ticketPosts.at(-1)!.body).toBe("");
    const get = stub.gets.at(-1)!;
    expect(get.query.last_event_id).toBeUndefined();
    expect(get.query.ticket).toBeTruthy();
    expect(peer.token).not.toBe(tokenBefore); // the resume ran
    const steps = got
      .filter((m) => "params" in m && (m.params as { step?: string }).step)
      .map((m) => (m as { params: { step: string } }).params.step);
    expect(steps.at(-1)).toBe("step-6"); // the re-sent progress arrived on the new stream
    expect(lost).toHaveLength(0);
  });

  it("never sends the discarded cursor again after the gap", async () => {
    const { t, sid } = await setup(3);
    stub.emit(sid, progress(sid, "f", "1"));
    await settle();
    const old = t.lastEventId!;
    stub.dropConnections(sid);
    for (let i = 0; i < 5; i++) stub.emit(sid, progress(sid, "f", String(i)));
    t.reconnectSSE();
    await settle(300);
    // Exactly one mint named the old cursor — the one the 410 refused — and
    // nothing after the gap carries it: neither a ticket request nor a stream
    // GET (the gap was observed on the POST, before any GET was made).
    const refusedAt = stub.ticketPosts.findIndex((p) => p.lastEventId === old);
    expect(refusedAt).toBe(1); // the initial mint (no cursor), then the refused one
    expect(stub.ticketPosts.slice(refusedAt + 1).some((p) => p.lastEventId === old)).toBe(false);
    expect(stub.gets.some((g) => g.query.last_event_id === old || g.header === old)).toBe(false);
  });

  it("a ticket request that fails for another reason is an error, not a gap", async () => {
    const { t, sid } = await setup();
    stub.emit(sid, progress(sid, "f", "1"));
    await settle();
    const gaps = vi.fn();
    const errors = vi.fn();
    t.on("gap", gaps);
    t.on("error", errors);
    // A session the stub does not know: the mint is a 404, not a 410.
    t.setSessionId("ses-does-not-exist");
    t.reconnectSSE();
    await settle(200);
    expect(gaps).not.toHaveBeenCalled();
    expect(errors).toHaveBeenCalled();
    expect(stub.ticketPosts.at(-1)!.session).toBe("ses-does-not-exist");
  });

  it("an expired ticket is refused on the GET and the transport recovers with a new one", async () => {
    const { t, sid, got } = await setup();
    stub.emit(sid, progress(sid, "f", "s1"));
    await settle();
    const cursor = t.lastEventId!;
    stub.expireTickets();
    stub.dropConnections(sid);
    stub.emit(sid, progress(sid, "f", "s2"));
    await settle(300);
    // The reconnect's first ticket had expired (401 on the GET): the transport
    // did not let the EventSource retry it — it minted a fresh one and the
    // missed event arrived exactly once.
    const tickets = stub.gets.map((g) => g.query.ticket);
    expect(new Set(tickets).size).toBe(tickets.length); // every GET its own ticket
    expect(got.filter((m) => "method" in m && m.method === Method.FlowProgress)).toHaveLength(2);
    expect(t.lastEventId).toBeTruthy();
    expect(t.lastEventId).not.toBe(cursor);
  });

  it("gives up after three consecutive streams that never opened, with an error (reconnectSSE retries)", async () => {
    stub = new SseStub({ eventBuffer: 200, principals: { alice: AUTH } });
    await stub.start();
    // An EventSource whose every connection fails at once, like a browser's
    // whose GET is refused: it reports errors and would reconnect by itself.
    const made: FailingEventSource[] = [];
    class FailingEventSource {
      static readonly CONNECTING = 0;
      static readonly OPEN = 1;
      static readonly CLOSED = 2;
      readyState = 0;
      onopen: (() => void) | null = null;
      onerror: (() => void) | null = null;
      onmessage: ((ev: unknown) => void) | null = null;
      constructor(readonly url: string, readonly init?: unknown) {
        made.push(this);
        setTimeout(() => this.onerror?.(), 0);
      }
      addEventListener(): void {}
      close(): void {
        this.readyState = 2;
      }
    }
    const t = new HttpSseTransport(`${stub.url}/wmp`, `${stub.url}/wmp/events`, {
      authorization: AUTH,
      streamTicket: true,
      EventSource: FailingEventSource as unknown as typeof EventSource,
    });
    transport = t;
    const peer = new Peer(t, {});
    await peer.createSession({ participants: [], capabilities: {} });
    const errors = vi.fn();
    t.on("error", errors);
    t.connectSSE();
    await settle(300);
    // Three attempts, each with its own freshly minted ticket, then an error.
    expect(made).toHaveLength(3);
    expect(stub.ticketPosts).toHaveLength(3);
    expect(errors).toHaveBeenCalledTimes(1);
  });
});
