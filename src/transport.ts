/**
 * Transport interface and implementations — mirrors go-wmp/pkg/wmp/transport.go.
 *
 * Two transport implementations:
 *   - WebSocketTransport: bidirectional, persistent connection
 *   - HttpSseTransport: POST for sending + SSE EventSource for receiving
 */

import { type Message, decodeMessage } from "./jsonrpc.js";

// ---------------------------------------------------------------------------
// Transport interface
// ---------------------------------------------------------------------------

export interface TransportEvents {
  message: (msg: Message) => void;
  error: (err: Error) => void;
  close: () => void;
  open: () => void;
  /**
   * The server answered a reconnect with 410 (Transport Section 4.3.4): events
   * were lost. The transport has already discarded its cursor and opened a new
   * stream with none; the application (Peer) now resumes the session.
   */
  gap: () => void;
}

export type TransportEventName = keyof TransportEvents;

/**
 * Transport abstracts the underlying connection.
 * Mirrors go-wmp Transport but adapted for async JS.
 */
export interface Transport {
  /** Send a JSON-RPC message over the transport. */
  send(msg: Message): Promise<void>;

  /** Close the transport. */
  close(): void;

  /** Register an event listener. */
  on<K extends TransportEventName>(event: K, listener: TransportEvents[K]): void;

  /** Remove an event listener. */
  off<K extends TransportEventName>(
    event: K,
    listener: TransportEvents[K],
  ): void;
}

// ---------------------------------------------------------------------------
// Simple EventEmitter for transports
// ---------------------------------------------------------------------------

type Listener = (...args: unknown[]) => void;

class Emitter {
  private listeners = new Map<string, Set<Listener>>();

  on(event: string, fn: Listener): void {
    let set = this.listeners.get(event);
    if (!set) {
      set = new Set();
      this.listeners.set(event, set);
    }
    set.add(fn);
  }

  off(event: string, fn: Listener): void {
    this.listeners.get(event)?.delete(fn);
  }

  protected emit(event: string, ...args: unknown[]): void {
    this.listeners.get(event)?.forEach((fn) => fn(...args));
  }
}

// ---------------------------------------------------------------------------
// WebSocket transport
// ---------------------------------------------------------------------------

export interface WebSocketTransportOptions {
  /** WebSocket subprotocol. Default: "wmp.v1" */
  protocols?: string | string[];
  /** Allow unencrypted ws:// URLs. Default: false. */
  allowInsecure?: boolean;
}

/**
 * WebSocket transport — bidirectional, persistent connection.
 * Works in browsers (native WebSocket) and Node.js (e.g., ws package).
 */
export class WebSocketTransport extends Emitter implements Transport {
  private ws: WebSocket;

  constructor(url: string, opts?: WebSocketTransportOptions) {
    super();
    const protocols = opts?.protocols ?? "wmp.v1";

    let parsed: URL;
    try {
      parsed = new URL(url);
    } catch {
      throw new Error("Invalid WebSocket URL");
    }
    if (parsed.protocol !== "wss:" && parsed.protocol !== "ws:") {
      throw new Error(
        `Invalid WebSocket URL scheme: ${parsed.protocol}. Use ws:// or wss://`,
      );
    }
    if (parsed.protocol === "ws:" && !opts?.allowInsecure) {
      throw new Error(
        "Unencrypted ws:// WebSocket URLs are not allowed unless allowInsecure is true",
      );
    }

    this.ws = new WebSocket(url, protocols);

    this.ws.onopen = () => this.emit("open");
    this.ws.onclose = () => this.emit("close");
    this.ws.onerror = (ev) => {
      const err =
        ev instanceof ErrorEvent ? new Error(ev.message) : new Error("WebSocket error");
      this.emit("error", err);
    };
    this.ws.onmessage = (ev) => {
      try {
        const msg = decodeMessage(String(ev.data), { maxSize: 4 * 1024 * 1024 });
        this.emit("message", msg);
      } catch (err) {
        this.emit("error", err instanceof Error ? err : new Error(String(err)));
      }
    };
  }

  async send(msg: Message): Promise<void> {
    if (this.ws.readyState !== WebSocket.OPEN) {
      throw new Error("WebSocket is not open");
    }
    this.ws.send(JSON.stringify(msg));
  }

  close(): void {
    this.ws.close();
  }

  on<K extends TransportEventName>(
    event: K,
    listener: TransportEvents[K],
  ): void {
    super.on(event, listener as Listener);
  }

  off<K extends TransportEventName>(
    event: K,
    listener: TransportEvents[K],
  ): void {
    super.off(event, listener as Listener);
  }
}

// ---------------------------------------------------------------------------
// HTTP+SSE transport
// ---------------------------------------------------------------------------

/** The request a per-request proof is made for. */
export interface ProofRequest {
  method: string;
  /** The absolute request URL. */
  url: string;
  /** The session the request names. Undefined for a wmp.session.create, whose proof carries no `sid`. */
  sessionId?: string;
}

/** Returns the compact JWS proof for a request. */
export type RequestProofProvider = (req: ProofRequest) => string | Promise<string>;

export interface HttpSseTransportOptions {
  /** Authorization header value (e.g., "Bearer <token>"). */
  authorization?: string;
  /**
   * Makes the per-request proof (WMP Core section 4.4.8) of a request; see
   * createRequestProof. The proof is sent as "Authorization: DPoP <proof>" on
   * the session create (a proof without `sid`), on each POST that names a
   * session and on each connection of the event stream, in place of
   * `authorization`.
   *
   * The event stream carries it only through an EventSource that accepts a
   * `fetch` function in its init object (the `eventsource` package does); a
   * browser's native EventSource sends no Authorization header.
   */
  requestProof?: RequestProofProvider;
  /**
   * Initial SSE cursor (the ID of the last event already processed). It is
   * sent on the first connectSSE() and replaces itself as events arrive.
   */
  lastEventId?: string;
  /** How many processed event IDs to remember for replay dedupe. Default: 4096. */
  dedupeWindow?: number;
  /**
   * Authenticate the event stream with a **stream ticket** (wmp-transport
   * §4.3.1) instead of a header. Each connection first does an authenticated
   * `POST {eventsUrl}/ticket` — this transport's `authorization` or
   * `requestProof` on it, the session in `Wmp-Session-Id`, the cursor in the
   * body's `last_event_id` when there is one (validated there: a gap is that
   * POST's `410`, which the page can observe) — and then opens the
   * EventSource with the single-use ticket in the query. Nothing but the
   * session, the ticket and the cursor goes in the GET's query: no
   * Authorization header and no per-connection proof fetch, because a
   * browser's EventSource can send neither.
   *
   * An EventSource that reconnected by itself would reuse a spent ticket and
   * fail without telling the page why (a browser exposes neither the status
   * nor the body), so on any error this transport closes it and opens a new
   * one with a new ticket and the current cursor. A `410` from the ticket
   * request discards the cursor and opens a cursorless stream, and the
   * `gap` event fires once it is open (the Peer then resumes the session).
   *
   * For browsers, whose native EventSource cannot set an Authorization
   * header; a ticket is bound to one session, so the stream opens when one
   * is bound. Default: false — the stream is authenticated by the header
   * (through an EventSource that accepts one) or the per-connection proof.
   */
  streamTicket?: boolean;
  /** Custom fetch implementation (default: global fetch). */
  fetch?: typeof globalThis.fetch;
  /** Custom EventSource constructor (for polyfills that support headers). */
  EventSource?: typeof EventSource;
}

/**
 * HTTP+SSE transport — POST for outgoing, EventSource for incoming.
 *
 * POST endpoint receives JSON-RPC requests.
 * SSE endpoint streams server-initiated JSON-RPC notifications/responses.
 */
export class HttpSseTransport extends Emitter implements Transport {
  private rpcUrl: string;
  private eventsUrl: string;
  private authorization?: string;
  private requestProof?: RequestProofProvider;
  private sessionId?: string;
  private eventSource: EventSource | null = null;
  private fetchFn: typeof globalThis.fetch;
  private EventSourceCtor: typeof EventSource;
  private closed = false;
  private cursor?: string;
  private seenIds = new Set<string>();
  private dedupeWindow: number;
  private pendingGap = false;
  /** The event stream was open when the session ended: reopen it for the next session once bound. */
  private reopenOnBind = false;
  /** Stream tickets instead of header authentication (wmp-transport §4.3.1). */
  private streamTicket = false;
  /** Identifies the ticketed-open sequence in flight: a newer one (or a close) abandons it. */
  private streamGen = 0;
  /** Consecutive ticketed streams that errored without ever opening (a hot reconnect loop guard). */
  private ticketFailures = 0;

  constructor(
    rpcUrl: string,
    eventsUrl: string,
    opts?: HttpSseTransportOptions,
  ) {
    super();
    this.rpcUrl = rpcUrl;
    this.eventsUrl = eventsUrl;
    this.authorization = opts?.authorization;
    this.requestProof = opts?.requestProof;
    this.fetchFn = opts?.fetch ?? globalThis.fetch.bind(globalThis);
    this.EventSourceCtor = opts?.EventSource ?? globalThis.EventSource;
    this.cursor = opts?.lastEventId || undefined;
    this.dedupeWindow = opts?.dedupeWindow ?? 4096;
    this.streamTicket = opts?.streamTicket ?? false;
  }

  /**
   * The ID of the last event this transport delivered (the SSE cursor), or
   * undefined when none was received or the cursor was discarded after a gap.
   * Event IDs are opaque: store and send them back, never parse or compare.
   */
  get lastEventId(): string | undefined {
    return this.cursor;
  }

  /**
   * Update the authorization header (e.g., after token refresh).
   * Takes effect on the next POST request.
   */
  setAuthorization(authorization: string): void {
    this.authorization = authorization;
  }

  /**
   * Bind a session ID to this transport. The session ID is sent as:
   * - `Wmp-Session-Id` header on POST requests (per WMP spec §4.5)
   * - `session_id` query parameter on SSE connections
   */
  setSessionId(sessionId: string): void {
    let reopen = this.reopenOnBind;
    if (this.sessionId !== sessionId) {
      const hadSession = this.sessionId !== undefined;
      // A stream is tied to the session it was opened for (its events are ignored
      // once that is no longer the bound one), so a stream that is open (also one
      // opened before the first binding) is closed and reopened for the new session.
      if (this.eventSource !== null) {
        reopen = true;
        this.streamGen++; // a ticketed open still minting for the old session is dead
        this.eventSource.close();
        this.eventSource = null;
      }
      if (hadSession) {
        // Event IDs are unique only within a session: another session's cursor
        // would draw a 410 and its seen IDs could swallow this session's events.
        // (The first binding keeps a cursor the transport was seeded with.)
        this.cursor = undefined;
        this.seenIds.clear();
        this.pendingGap = false;
      }
    }
    this.sessionId = sessionId;
    if (reopen && !this.closed && this.eventSource === null) {
      this.reopenOnBind = false;
      this.openStream(this.cursor);
    }
  }

  /**
   * Forget the bound session and its replay state and close the event stream: the
   * session ended. A later session starts clean (no stale Wmp-Session-Id, cursor
   * or seen ids).
   */
  clearSession(): void {
    // If a stream was open it is reopened when the next session is bound.
    this.reopenOnBind = this.reopenOnBind || this.eventSource !== null;
    this.sessionId = undefined;
    this.cursor = undefined;
    this.seenIds.clear();
    this.pendingGap = false;
    this.streamGen++; // a ticketed open still minting for the old session is dead
    this.eventSource?.close();
    this.eventSource = null;
  }

  /**
   * Connect the SSE stream. Call this after constructing the transport.
   * Separated from the constructor so callers can register listeners first.
   * Resumes from the transport's own cursor unless `lastEventId` is given.
   * With `streamTicket` the connection is asynchronous (the ticket is minted
   * first); the "open" event fires once the stream itself is open, and a
   * session that is not yet bound opens the stream once it is.
   */
  connectSSE(lastEventId?: string): void {
    if (lastEventId !== undefined) this.cursor = lastEventId || undefined;
    this.openStream(this.cursor);
  }

  /**
   * Reconnect the SSE stream with the current authorization/session state
   * and the recorded cursor. Useful after calling setAuthorization.
   */
  reconnectSSE(lastEventId?: string): void {
    this.connectSSE(lastEventId);
  }

  private streamHeaders(cursor?: string): Record<string, string> {
    const h: Record<string, string> = {};
    if (this.authorization) h["Authorization"] = this.authorization;
    if (cursor) h["Last-Event-ID"] = cursor;
    return h;
  }

  /** The Authorization value of a request on `sessionId`: a fresh proof, when proofs are configured. */
  private async proofAuthorization(method: string, url: string, sessionId: string | undefined): Promise<string> {
    const base = (globalThis as { location?: { href?: string } }).location?.href;
    const absolute = new URL(url, base).toString();
    const req: ProofRequest = { method, url: absolute };
    if (sessionId !== undefined) req.sessionId = sessionId;
    return `DPoP ${await this.requestProof!(req)}`;
  }

  private streamUrl(cursor?: string, ticket?: string): string {
    // session_id (required for tenant routing), the stream ticket when one was
    // minted (Transport Section 4.3.1), and the cursor. The cursor goes as
    // last_event_id (Transport Section 4.3.3) and, for servers that predate
    // that name, as lastEventId — a server that issues stream tickets MUST take
    // the last_event_id form (Section 4.3.3), so the legacy name is not sent
    // beside a ticket. Only the query string is touched: a relative URL
    // ("events", "/x", "//host/x") must resolve exactly as it was supplied.
    const hashAt = this.eventsUrl.indexOf("#");
    const hash = hashAt < 0 ? "" : this.eventsUrl.slice(hashAt);
    const noHash = hashAt < 0 ? this.eventsUrl : this.eventsUrl.slice(0, hashAt);
    const qAt = noHash.indexOf("?");
    const base = qAt < 0 ? noHash : noHash.slice(0, qAt);
    const params = new URLSearchParams(qAt < 0 ? "" : noHash.slice(qAt + 1));
    if (this.sessionId) params.set("session_id", this.sessionId);
    if (ticket) params.set("ticket", ticket);
    // The cursor names are reserved: whatever the supplied URL carried, only the
    // current cursor (none after a 410) goes out, or the recovery request would
    // draw the same 410 again.
    params.delete("last_event_id");
    params.delete("lastEventId");
    if (cursor) {
      params.set("last_event_id", cursor);
      if (!ticket) params.set("lastEventId", cursor);
    }
    const query = params.toString();
    return base + (query ? `?${query}` : "") + hash;
  }

  /** The ticket mint endpoint of Transport Section 4.3.1: {eventsUrl}/ticket. */
  private ticketUrl(): string {
    const hashAt = this.eventsUrl.indexOf("#");
    const noHash = hashAt < 0 ? this.eventsUrl : this.eventsUrl.slice(0, hashAt);
    const qAt = noHash.indexOf("?");
    return `${qAt < 0 ? noHash : noHash.slice(0, qAt)}/ticket`;
  }

  /**
   * Mints one stream ticket (Transport Section 4.3.1): an authenticated POST
   * that names the session in `Wmp-Session-Id` and carries the cursor, when
   * there is one, as the optional body {"last_event_id": "<cursor>"}. The
   * cursor is validated on this request (the page can observe its status),
   * so a gap is this POST's 410 — returned as "gap". Returns the ticket, or
   * undefined when the mint failed (the stream stays closed; a caller retries
   * with reconnectSSE()).
   *
   * A client has a cursor only because the server sent it an event ID
   * (Transport Section 4.3.3): none is invented here, and no `last_event_id`
   * goes out without one.
   */
  private async mintTicket(cursor: string | undefined, session: string): Promise<string | "gap" | undefined> {
    const headers: Record<string, string> = {
      "Content-Type": "application/json",
      "Wmp-Session-Id": session,
    };
    if (this.authorization) headers["Authorization"] = this.authorization;
    if (this.requestProof) {
      // Core Section 4.4.8: the mint names a session, so its request carries a proof.
      headers["Authorization"] = await this.proofAuthorization("POST", this.ticketUrl(), session);
    }
    const body = cursor === undefined ? undefined : JSON.stringify({ last_event_id: cursor });
    try {
      const resp = await this.fetchFn(this.ticketUrl(), { method: "POST", headers, body });
      if (resp.status === 410) return "gap";
      if (!resp.ok) return undefined;
      const grant = JSON.parse(await resp.text()) as { ticket?: unknown };
      return typeof grant.ticket === "string" && grant.ticket !== "" ? grant.ticket : undefined;
    } catch {
      return undefined;
    }
  }

  private openStream(cursor: string | undefined): void {
    if (this.streamTicket) {
      void this.openTicketedStream(cursor);
      return;
    }
    this.openHeaderStream(cursor);
  }

  /**
   * The stream-ticket connection sequence of Transport Section 4.3.1: mint a
   * ticket with the authenticated POST (the cursor travels in the body and is
   * validated there), then open the EventSource with the ticket in the query.
   * A gap (the mint's 410) discards the cursor and opens a cursorless stream
   * instead (Transport Section 4.3.4); "gap" fires when that stream is open,
   * and the Peer then resumes the session. A stream is wanted but no session
   * is bound: the ticket is minted once one is (setSessionId).
   */
  private async openTicketedStream(cursor: string | undefined): Promise<void> {
    this.eventSource?.close();
    this.eventSource = null;
    this.streamGen++;
    const gen = this.streamGen;
    const session = this.sessionId;
    if (session === undefined) {
      // A ticket is bound to one session (Transport Section 4.3.1): without
      // one there is nothing to mint it for, and the events are per-session.
      this.reopenOnBind = true;
      return;
    }
    let effectiveCursor = cursor;
    let ticket = await this.mintTicket(effectiveCursor, session);
    if (this.closed || gen !== this.streamGen) return;
    if (ticket === "gap") {
      // Transport Section 4.3.4: never reconnect with that cursor again —
      // discard it, open a stream with no cursor so the resume's re-sent
      // notifications have a connection to arrive on, and let the Peer know.
      this.cursor = undefined;
      this.pendingGap = true;
      effectiveCursor = undefined;
      ticket = await this.mintTicket(undefined, session);
      if (this.closed || gen !== this.streamGen) return;
      if (ticket === "gap" || ticket === undefined) {
        this.emit("error", new Error("stream ticket request failed"));
        return;
      }
    } else if (ticket === undefined) {
      this.emit("error", new Error("stream ticket request failed"));
      return;
    }
    this.openTicketedEventSource(ticket, effectiveCursor, session, gen);
  }

  /**
   * Opens the EventSource a minted ticket redeems (Transport Section 4.3.1).
   * No Authorization header and no per-connection proof fetch go on it: the
   * ticket is the stream's credential, and a browser's EventSource can send
   * neither — which is why the ticket exists. An EventSource that reconnected
   * by itself would reuse the spent (single-use) ticket and fail without
   * telling the page why, so any error closes it and a new ticket and a new
   * EventSource are opened with the current cursor; three consecutive streams
   * that never opened give up with an "error" (reconnectSSE() tries again).
   */
  private openTicketedEventSource(ticket: string, cursor: string | undefined, session: string, gen: number): void {
    if (typeof this.EventSourceCtor !== "function") {
      throw new Error(
        "HttpSseTransport: no EventSource is available; pass one as opts.EventSource (Node has no global EventSource)",
      );
    }
    const es = new this.EventSourceCtor(this.streamUrl(cursor, ticket), undefined);
    this.eventSource = es;

    es.onopen = () => {
      if (this.eventSource !== es) return;
      this.ticketFailures = 0;
      this.emit("open");
      if (this.pendingGap) {
        this.pendingGap = false;
        this.emit("gap");
      }
    };
    es.onerror = () => {
      if (this.closed || this.eventSource !== es || gen !== this.streamGen) return;
      // Never let it reconnect by itself (a spent ticket would fail every
      // retry): this transport owns the reconnection.
      es.close();
      this.eventSource = null;
      if (++this.ticketFailures >= 3) {
        this.emit("error", new Error("SSE connection error"));
        return;
      }
      void this.openTicketedStream(this.cursor);
    };

    // WMP events use the "wmp" event type per the spec.
    es.addEventListener("wmp", (ev) => this.onSseEvent(ev as MessageEvent, es, session));
    // Also handle default "message" events for compatibility.
    es.onmessage = (ev) => this.onSseEvent(ev, es, session);
  }

  private openHeaderStream(cursor: string | undefined): void {
    this.eventSource?.close();
    this.eventSource = null;

    const headers = this.streamHeaders(cursor);
    // Polyfills that can set request headers read `headers` from the init
    // object; a native EventSource ignores it.
    let init = Object.keys(headers).length > 0 ? ({ headers } as EventSourceInit) : undefined;
    // The session this stream belongs to: once it is no longer the bound one (or
    // the stream was replaced or closed) nothing it delivers may touch the
    // cursor, the seen ids or the application.
    const session = this.sessionId;
    if (this.requestProof && session) {
      // A proof is single-use and short-lived: each connection the EventSource
      // makes (the first and every reconnect) fetches with a fresh one.
      const proofFetch = async (url: string | URL, fetchInit?: RequestInit): Promise<Response> => {
        const h = new Headers(fetchInit?.headers);
        h.set("Authorization", await this.proofAuthorization("GET", String(url), session));
        return this.fetchFn(url, { ...fetchInit, headers: h });
      };
      init = { ...init, fetch: proofFetch } as EventSourceInit;
    }
    if (typeof this.EventSourceCtor !== "function") {
      throw new Error(
        "HttpSseTransport: no EventSource is available; pass one as opts.EventSource (Node has no global EventSource)",
      );
    }
    const es = new this.EventSourceCtor(this.streamUrl(cursor), init);
    this.eventSource = es;

    es.onopen = () => {
      if (this.eventSource !== es) return;
      this.emit("open");
      if (this.pendingGap) {
        this.pendingGap = false;
        this.emit("gap");
      }
    };
    es.onerror = () => {
      if (this.closed || this.eventSource !== es) return;
      // A closed stream with a cursor may be the 410 of a gap; the EventSource
      // API does not expose the status, so ask.
      if (es.readyState === 2 /* CLOSED */ && this.cursor) {
        void this.checkGap(es, this.cursor);
        return;
      }
      this.emit("error", new Error("SSE connection error"));
    };

    // WMP events use the "wmp" event type per the spec.
    es.addEventListener("wmp", (ev) => this.onSseEvent(ev as MessageEvent, es, session));
    // Also handle default "message" events for compatibility.
    es.onmessage = (ev) => this.onSseEvent(ev, es, session);
  }

  /**
   * Handles one SSE event: an event whose ID was already processed (a replay
   * after a reconnect) is dropped; otherwise it is delivered and then its ID
   * becomes the cursor (Transport Section 4.3.2).
   */
  private onSseEvent(ev: MessageEvent, source: EventSource, session: string | undefined): void {
    const current = () => this.eventSource === source && this.sessionId === session;
    if (!current()) return; // a stale stream or session
    const id = typeof ev.lastEventId === "string" && ev.lastEventId !== "" ? ev.lastEventId : undefined;
    if (id !== undefined && this.seenIds.has(id)) return;
    try {
      this.emit("message", decodeMessage(ev.data, { maxSize: 4 * 1024 * 1024 }));
    } catch (err) {
      this.emit("error", err instanceof Error ? err : new Error(String(err)));
    } finally {
      // Handling the message may have ended the session (a session.close event):
      // its id must not become the next session's cursor.
      if (id !== undefined && current()) this.recordEventId(id);
    }
  }

  private recordEventId(id: string): void {
    this.cursor = id;
    this.seenIds.add(id);
    if (this.seenIds.size > this.dedupeWindow) {
      // Sets iterate in insertion order: drop the oldest.
      this.seenIds.delete(this.seenIds.values().next().value as string);
    }
  }

  /** Probes the stream URL for a 410 after the EventSource gave up with `cursor`. */
  private async checkGap(failed: EventSource, cursor: string): Promise<void> {
    // The session the stream (and so the probe) belongs to: a 410 for a session
    // that is no longer the bound one says nothing about the current session.
    const session = this.sessionId;
    let status: number | undefined;
    try {
      const abort = new AbortController();
      const probeHeaders: Record<string, string> = { ...this.streamHeaders(cursor), Accept: "text/event-stream" };
      if (this.requestProof && session) {
        probeHeaders["Authorization"] = await this.proofAuthorization("GET", this.streamUrl(cursor), session);
      }
      const resp = await this.fetchFn(this.streamUrl(cursor), {
        headers: probeHeaders,
        signal: abort.signal,
      });
      status = resp.status;
      abort.abort(); // only the status matters; do not hold the stream open
    } catch {
      status = undefined;
    }
    if (this.closed || this.eventSource !== failed || this.sessionId !== session) return;
    if (status === 410) {
      // Discard the cursor (never reconnect with it again) and open a stream
      // with none; "gap" is emitted once it is open, so the resume's re-sent
      // notifications have a connection to arrive on.
      this.cursor = undefined;
      this.pendingGap = true;
      this.openStream(undefined);
      return;
    }
    this.emit("error", new Error("SSE connection error"));
  }

  /** The session a POST of `msg` names, if any. */
  private routeOf(msg: Message): string | undefined {
    // A session.create must not carry a session id (Transport 4.3.1: the server
    // assigns it and refuses a request that names one). The binding itself stays,
    // in case the create fails and the old session is still the one in use.
    const method = (msg as { method?: unknown }).method;
    if (method === "wmp.session.create") return undefined;
    if (method === "wmp.session.resume") {
      // A resume is addressed to the session it asks for, which may not be the one
      // currently bound (the binding changes only if the resume succeeds): header
      // and body must name the same session.
      const asked = (msg as { params?: { session_id?: unknown } }).params?.session_id;
      if (typeof asked === "string" && asked !== "") return asked;
    }
    return this.sessionId;
  }

  async send(msg: Message): Promise<void> {
    if (this.closed) {
      throw new Error("Transport is closed");
    }

    const headers: Record<string, string> = {
      "Content-Type": "application/json",
    };
    if (this.authorization) {
      headers["Authorization"] = this.authorization;
    }
    const routeId = this.routeOf(msg);
    if (routeId) {
      headers["Wmp-Session-Id"] = routeId;
    }
    // A proof covers every POST that names a session, and the session create,
    // whose proof names none.
    const isCreate = (msg as { method?: unknown }).method === "wmp.session.create";
    if (this.requestProof && (routeId || isCreate)) {
      headers["Authorization"] = await this.proofAuthorization("POST", this.rpcUrl, routeId || undefined);
    }

    const resp = await this.fetchFn(this.rpcUrl, {
      method: "POST",
      headers,
      body: JSON.stringify(msg),
    });

    if (!resp.ok) {
      throw new Error(`HTTP ${resp.status}: ${resp.statusText}`);
    }

    // If the server returns a JSON-RPC response in the POST body,
    // emit it as an incoming message.
    const ct = resp.headers.get("Content-Type") ?? "";
    if (ct.includes("application/json")) {
      const text = await resp.text();
      if (text.trim()) {
        try {
          const respMsg = decodeMessage(text);
          this.emit("message", respMsg);
        } catch {
          // Non-JSON-RPC body — ignore.
        }
      }
    }
  }

  close(): void {
    this.closed = true;
    this.streamGen++; // a ticketed open still minting is dead
    this.eventSource?.close();
    this.eventSource = null;
    this.emit("close");
  }

  on<K extends TransportEventName>(
    event: K,
    listener: TransportEvents[K],
  ): void {
    super.on(event, listener as Listener);
  }

  off<K extends TransportEventName>(
    event: K,
    listener: TransportEvents[K],
  ): void {
    super.off(event, listener as Listener);
  }
}
