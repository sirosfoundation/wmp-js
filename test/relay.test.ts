import { describe, it, expect, vi, beforeEach } from "vitest";
import { Relay } from "../src/relay.js";
import { Method, ErrorCode } from "../src/types.js";

describe("Relay registration", () => {
  let relay: Relay;

  beforeEach(() => {
    relay = new Relay({ registrationTTL: 60_000 });
  });

  it("registers a participant", async () => {
    const result = (await relay.handleMethod(Method.RelayRegister, {
      wmp: { version: "0.1", sender: "x509:san:dns:alice.example.com" },
    })) as { registered: boolean; ttl: number };

    expect(result.registered).toBe(true);
    expect(result.ttl).toBe(60);
    expect(relay.isRegistered("x509:san:dns:alice.example.com")).toBe(true);
  });

  it("rejects missing sender", async () => {
    await expect(
      relay.handleMethod(Method.RelayRegister, {
        wmp: { version: "0.1" },
      }),
    ).rejects.toMatchObject({ code: ErrorCode.InvalidParams });
  });

  it("rejects unknown method", async () => {
    await expect(
      relay.handleMethod("wmp.relay.unknown", {}),
    ).rejects.toMatchObject({ code: ErrorCode.MethodNotFound });
  });

  it("returns correct methods list", () => {
    expect(relay.methods()).toEqual(["wmp.relay.register"]);
  });

  it("unregisters a participant", async () => {
    await relay.handleMethod(Method.RelayRegister, {
      wmp: { version: "0.1", sender: "x509:san:dns:alice.example.com" },
    });
    relay.unregister("x509:san:dns:alice.example.com");
    expect(relay.isRegistered("x509:san:dns:alice.example.com")).toBe(false);
  });
});

describe("Relay message queue (Core 5.3.1, spec #74)", () => {
  const ALICE = "x509:san:dns:alice.example.com";
  let relay: Relay;

  beforeEach(() => {
    relay = new Relay({
      maxQueueSize: 3,
      messageTTL: 60_000,
    });
  });

  it("enqueues under the message id; drain is a delivery attempt, not a free", () => {
    relay.enqueue(ALICE, "m1", { body: "hello" });
    relay.enqueue(ALICE, "m2", { body: "world" });

    expect(relay.queueLength(ALICE)).toBe(2);

    // Drain hands the entries out; the entries stay queued until the
    // recipient acknowledges them or they expire.
    const messages = relay.drain(ALICE);
    expect(messages).toHaveLength(2);
    expect(messages[0].data).toEqual({ body: "hello" });
    expect(messages[0].id).toBe("m1");
    expect(relay.queueLength(ALICE)).toBe(2);
    expect(relay.drain(ALICE)).toHaveLength(2);
  });

  it("a repeated deliver with the same id has the effect of one delivery", () => {
    relay.enqueue(ALICE, "m1", { body: "hello" });
    relay.enqueue(ALICE, "m1", { body: "again" });

    expect(relay.queueLength(ALICE)).toBe(1);
    expect(relay.drain(ALICE)).toHaveLength(1);
    expect(relay.drain(ALICE)[0].data).toEqual({ body: "hello" });
  });

  it("received/read/processed never redeliver: the payload frees at the ack, the id and status stay as a marker", () => {
    relay.enqueue(ALICE, "m1", { body: "hello" });
    relay.ack(ALICE, "m1", "received");

    // The freed entry is never handed out again, but the marker stays until
    // expiry — so the repeated deliver below is still one delivery.
    expect(relay.drain(ALICE)).toHaveLength(0);
    expect(relay.queueLength(ALICE)).toBe(1);
    relay.enqueue(ALICE, "m1", { body: "again" });
    expect(relay.queueLength(ALICE)).toBe(1);
    expect(relay.drain(ALICE)).toHaveLength(0);

    // read and processed settle the same way; an unknown id no longer exists.
    relay.enqueue(ALICE, "m2", { body: "two" });
    relay.ack(ALICE, "m2", "processed");
    expect(relay.drain(ALICE)).toHaveLength(0);
  });

  it("failed and rejected stay queued, their status recorded, for their retry", () => {
    relay.enqueue(ALICE, "m1", { body: "hello" });
    relay.ack(ALICE, "m1", "failed");

    const retry = relay.drain(ALICE);
    expect(retry).toHaveLength(1);
    expect(retry[0].status).toBe("failed");
    expect(retry[0].data).toEqual({ body: "hello" }); // the payload stayed

    relay.ack(ALICE, "m1", "rejected");
    expect(relay.drain(ALICE)[0].status).toBe("rejected");
  });

  it("ack refuses an unknown id, an unqueued participant and an unknown status", () => {
    relay.enqueue(ALICE, "m1", { body: "hello" });
    expect(() => relay.ack(ALICE, "no-such-id", "received")).toThrow(/no such queued message/);
    expect(() => relay.ack("x509:san:dns:nobody.example.com", "m1", "received")).toThrow(/no such queued message/);
    expect(() => relay.ack(ALICE, "m1", "maybe")).toThrow(/unknown acknowledgment status/);
  });

  it("rejects when queue is full", () => {
    relay.enqueue("x509:san:dns:bob.example.com", "m1", { n: 1 });
    relay.enqueue("x509:san:dns:bob.example.com", "m2", { n: 2 });
    relay.enqueue("x509:san:dns:bob.example.com", "m3", { n: 3 });

    expect(() => relay.enqueue("x509:san:dns:bob.example.com", "m4", { n: 4 })).toThrow();
    // A repeat of an id the queue already holds is not a new entry.
    expect(() => relay.enqueue("x509:san:dns:bob.example.com", "m3", { n: 5 })).not.toThrow();
  });

  it("returns empty array for unknown participant", () => {
    const messages = relay.drain("x509:san:dns:nobody.example.com");
    expect(messages).toEqual([]);
  });

  it("reports zero queue length for unknown participant", () => {
    expect(relay.queueLength("x509:san:dns:nobody.example.com")).toBe(0);
  });
});

describe("Relay expiry", () => {
  it("expires registrations", async () => {
    const relay = new Relay({ registrationTTL: 1 }); // 1ms TTL

    await relay.handleMethod(Method.RelayRegister, {
      wmp: { version: "0.1", sender: "x509:san:dns:alice.example.com" },
    });

    // Wait for expiry
    await new Promise((r) => setTimeout(r, 10));

    expect(relay.isRegistered("x509:san:dns:alice.example.com")).toBe(false);
  });

  it("purges expired messages", () => {
    const relay = new Relay({ messageTTL: 1 }); // 1ms TTL

    relay.enqueue("x509:san:dns:alice.example.com", "m1", { body: "test" });

    // Wait for expiry then purge
    const start = Date.now();
    while (Date.now() - start < 5) {
      /* spin */
    }

    relay.purgeExpired();
    expect(relay.queueLength("x509:san:dns:alice.example.com")).toBe(0);
  });

  it("purges expired registrations", async () => {
    const relay = new Relay({ registrationTTL: 1 }); // 1ms TTL

    await relay.handleMethod(Method.RelayRegister, {
      wmp: { version: "0.1", sender: "x509:san:dns:alice.example.com" },
    });

    await new Promise((r) => setTimeout(r, 10));
    relay.purgeExpired();

    expect(relay.isRegistered("x509:san:dns:alice.example.com")).toBe(false);
  });
});
