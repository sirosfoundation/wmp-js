# @sirosfoundation/wmp-js

[![CI](https://github.com/sirosfoundation/wmp-js/actions/workflows/ci.yml/badge.svg)](https://github.com/sirosfoundation/wmp-js/actions/workflows/ci.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/sirosfoundation/wmp-js/badge)](https://scorecard.dev/viewer/?uri=github.com/sirosfoundation/wmp-js)
[![License](https://img.shields.io/badge/license-BSD--2--Clause-blue)](LICENSE)

TypeScript implementation of the Wallet Messaging Protocol (WMP) — a JSON-RPC 2.0 protocol for bidirectional communication between wallet frontends and backend services.

## Features

- **JSON-RPC 2.0** request/response and notification handling
- **Bidirectional peer** with concurrent request tracking and timeout support
- **Pluggable transports** — WebSocket and HTTP+SSE included
- **Profiles** for structured flows (OpenID4VCI, OpenID4VP, signing), MLS and evidence
- **Per-request proof** for HTTPS sessions (WMP Core §4.4.8)
- ESM-only

## Install

```bash
npm install @sirosfoundation/wmp-js
```

## Quick Start

```typescript
import { Peer, HttpSseTransport } from "@sirosfoundation/wmp-js";

// POST endpoint and event-stream endpoint, then options.
const transport = new HttpSseTransport(
  "https://wallet-backend.example.com/wmp",
  "https://wallet-backend.example.com/wmp/events",
  { authorization: "Bearer <token>" },
);

const peer = new Peer(transport, {
  handler: {
    onFlowProgress: (params) => console.log("progress:", params),
    onMessageDeliver: (params) => console.log("message:", params),
  },
});

// Create a session. The peer binds the session id to the transport.
const session = await peer.createSession({
  sender: "did:web:me.example.com",
  security: { mode: "tls" },
  ttl: 3600,
});

// Open the event stream for the session: server-initiated messages arrive on it.
transport.connectSSE();

// Start a flow.
const flow = await peer.startFlow("oid4vci", "flow-1", { credential_offer_uri: "..." });

// Any other method.
const caps = await peer.call("wmp.capability.list", {
  wmp: { version: "0.1", session_id: session.wmp.session_id },
});
```

The order matters: `createSession()` first, `connectSSE()` after it. Binding a session to a transport whose stream was never opened opens nothing, and such a session sends but receives no events. Once the stream is open, a later session (a new create or a resume) reopens it automatically.

### Node.js

Node has no global `EventSource` (it is behind `--experimental-eventsource`), so pass one to the transport. The [`eventsource`](https://www.npmjs.com/package/eventsource) package accepts the `fetch` function the transport uses to send the Authorization header and the per-request proof on the stream:

```typescript
import { EventSource } from "eventsource";

const transport = new HttpSseTransport(rpcUrl, eventsUrl, { EventSource });
```

A browser's native `EventSource` sends no Authorization header; a deployment that authenticates the stream by header needs the same polyfill there. A deployment that issues **stream tickets** needs no polyfill: see [Browser event streams](#browser-event-streams-the-stream-ticket).

### Browser event streams (the stream ticket)

A browser's `EventSource` cannot set an `Authorization` header, so WMP's HTTPS binding authenticates the event stream with a **stream ticket** (WMP Transport §4.3.1): a single-use ticket of at most 60 s, minted by an authenticated `POST {eventsUrl}/ticket` that names the session in `Wmp-Session-Id` and carries the stream cursor in its body, redeemed by the `GET /wmp/events?session_id=…&ticket=…` that opens the stream. The ticket is the stream's credential — no header, no long-lived query token — and it is bound to one session, one principal and the cursor it was issued for.

`HttpSseTransport` speaks that flow when `streamTicket` is set:

```typescript
// A browser page: the POST is a fetch (it carries the Authorization header),
// the stream is the page's native EventSource (the ticket is its credential).
const transport = new HttpSseTransport(rpcUrl, eventsUrl, {
  authorization: "Bearer <token>",
  streamTicket: true,
});

await peer.createSession({ sender: "did:web:me.example.com", security: { mode: "tls" }, ttl: 3600 });
transport.connectSSE();
```

The transport never invents a cursor (a client has one only because the server sent it an event ID): the first ticket request carries none, later ones carry the recorded cursor, which the server validates on the POST. An `EventSource` that reconnected by itself would reuse a spent ticket and fail without telling the page why, so the transport closes it on any error and opens a new one with a new ticket and the current cursor. A `410` from the ticket request means events were lost: the transport discards the cursor, opens a cursorless stream and emits `gap`, and the `Peer` resumes the session (or reports it lost when the resume fails). A ticket is bound to one session, so `connectSSE()` before the session exists opens the stream once one is bound.

## API

### Transport

```typescript
interface Transport {
  send(msg: Message): Promise<void>;
  close(): void;
  on(event: "message" | "error" | "close" | "open" | "gap", listener): void;
  off(event, listener): void;
}
```

Built-in transports:
- `WebSocketTransport(url, opts?)` — full-duplex WebSocket
- `HttpSseTransport(rpcUrl, eventsUrl, opts?)` — HTTP POST for requests, SSE for server-initiated messages. `connectSSE()` opens the stream; `setAuthorization()` replaces the Authorization value; `streamTicket: true` authenticates the stream with a WMP stream ticket instead of a header (browsers).
- `StdioTransport`, `UnixSocketTransport` — from `@sirosfoundation/wmp-js/node`

#### Per-request proof

For a deployment that terminates TLS without forwarding the client certificate, `HttpSseTransport` sends the per-request proof of WMP Core §4.4.8 on the session create and on every request that names a session:

```typescript
const signer = webCryptoProofSigner(privateKey);
const transport = new HttpSseTransport(rpcUrl, eventsUrl, {
  requestProof: (req) => createRequestProof({ signer, x5c: chain, ...req }),
});
```

`verifyRequestProof` checks a proof on the receiving side.

#### Registry key forms (Core §5.4a)

A proof's `alg` is drawn from the algorithm registry of WMP Core §5.4a. Keys are not tied to WebCrypto's `CryptoKey`: Ed448 is backed by `@noble/curves` and the ML-DSA parameter sets by `@noble/post-quantum`, so proofs and content signatures work in environments where WebCrypto has no Ed448 or ML-DSA:

```typescript
import { ed448ProofSigner, mlDsaProofSigner, verificationKeyFromJwk, jwkThumbprint } from "@sirosfoundation/wmp-js";

const ed448 = ed448ProofSigner(ed448SecretKey);          // "Ed448" (RFC 9864's fully-specified name)
const mldsa = mlDsaProofSigner("ML-DSA-87", seed);       // the RFC 9964 §4 seed; an ML-DSA-87 signature is 4,627 bytes

// A kid resolver over a DID Document's publicKeyJwk — OKP for Ed448 (RFC 8037 §2),
// AKP for ML-DSA (RFC 9964 §3) — and the RFC 7638 thumbprint that names the key:
const key = await verificationKeyFromJwk(publicKeyJwk);
const kid = await jwkThumbprint(publicKeyJwk);
```

### QERDS sender profile

`sendQerds()` runs a registered electronic delivery (WMP Evidence, eDelivery and MLS profiles) as one call: the session create, the recipient and KeyPackage resolves, the MLS group, the encrypted and signed deliver, and the evidence poll.

```typescript
import { sendQerds, webCryptoProofSigner } from "@sirosfoundation/wmp-js";

const result = await sendQerds({
  endpoint: "https://erds.example.com/wmp",       // the WMP endpoint (see discoverEndpoint)
  sender: "ebcore:iso6523:0007:5595421925",
  recipients: ["ebcore:iso6523:0106:99900817"],
  credential: {
    chain: [leafDer, issuerDer],                  // leaf first, DER or base64 DER
    signer: webCryptoProofSigner(privateKey),     // the leaf's key
  },
  auth: "dpop",                                   // or "mtls"
  message: { body: { text: "the consignment" } },
  evidence: { timeoutMs: 90_000 },
});

result.confirmed;   // delivery_confirmed was reached
result.evidence;    // the evidence records of this message
result.message;     // { id, content, signature, plaintext }: keep these with the evidence
```

The one certificate chain serves every role: the per-request proof, the §5.4 content signature, the MLS leaf credential and the §5.6 `x509_chain` identity assertion.

- `auth: "mtls"` (the default) sends no proof: pass a `fetch` that presents the client certificate (for example undici's `fetch` with an `Agent` that has `connect: { cert, key }`).
- `auth: "dpop"` sends a per-request proof (WMP Core §4.4.8) on every request, the evidence reads included.
- A step that fails throws a `QerdsError` whose `step` is `session`, `resolve`, `group`, `deliver` or `evidence`, and whose `cause` is the `WMPError` of a refused request. When the deliver request itself fails, `sent` carries the message that was sent: the ERDS may have accepted it, and its id is what the evidence refers to.
- A poll that ends before one of `evidence.until` returns `confirmed: false` with the records read so far; `evidence.timeoutMs` also bounds each read of the repository. `evidence: { poll: false }` returns right after the deliver.
- `plaintextHash: true` adds the salted `plaintext_hash` commitment of WMP Core §5.2.1.
- `mls` replaces the default ts-mls engine.

The rules the profile encodes: the ciphertext is the only content field of the deliver (`to`, `content_type` and `body` travel inside it); the signature is a detached JWS with a raw R||S ECDSA signature; every request and every message has its own id; a KeyPackage is resolved fresh for each group; the cipher suite is the one the resolved KeyPackage names.

### Content signatures

`signContent` and `verifyContentSignature` make and check the `wmp.signature` value of WMP Core §5.4: a detached JWS (`b64: false`) over the RFC 8785 form of the content object. `contentObject(params)` is the object that is signed, and `canonicalize` its canonical form.

```typescript
const signature = await signContent(contentObject(params), { signer, x5c: chain });
await verifyContentSignature(signature, contentObject(params), { verifyChain });
```

### Peer

Bidirectional JSON-RPC 2.0 peer over any `Transport`.

```typescript
const peer = new Peer(transport, { handler, callTimeout: 30_000 });

// Session lifecycle
await peer.createSession({ sender, participants, capabilities, security, auth, ttl });
await peer.resumeSession();
await peer.closeSession();

// Send a request and wait for the response
const result = await peer.call("method.name", params);

// Send a notification (no response expected)
await peer.notify("method.name", params);

// Flows and resolution
await peer.startFlow(flowType, flowId, params);
await peer.flowAction(flowId, action, params);
await peer.resolve("vctm", "https://credentials.example.com/identity");
```

Incoming calls go to the `handler` option (`onSessionCreate`, `onMessageDeliver`, `onFlowStart`, `onFlowProgress`, `onFlowAction`, `onFlowComplete`, `onFlowError`, `onResolve`, ...); a method without a handler is answered "method not found".

### Profiles

A profile adds flow types, methods or resolve types to a peer:

```typescript
import { OpenID4xProfile } from "@sirosfoundation/wmp-js";

peer.use(new OpenID4xProfile(config));
```

## Development

```bash
npm install
npm test          # run tests
npm run test:watch # watch mode
npm run build     # compile TypeScript
npm run lint      # type-check
```

## License

[BSD-2-Clause](LICENSE) — Copyright (c) 2026, SIROS Foundation
