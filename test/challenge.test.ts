import { describe, it, expect } from "vitest";
import {
  challengeSignaturePayload,
  responderAuthPayload,
} from "../src/challenge.js";
import type { SessionCreateResult } from "../src/types.js";

describe("challengeSignaturePayload", () => {
  it("builds the 4.4.3 object: challenge, session_id, sender, timestamp", () => {
    const payload = challengeSignaturePayload(
      "ch-9f8e7d6c",
      "ses-a1b2c3d4",
      "x509:san:dns:alice.example.com",
      "2026-04-29T10:15:31Z",
    );

    expect(payload).toEqual({
      challenge: "ch-9f8e7d6c",
      session_id: "ses-a1b2c3d4",
      sender: "x509:san:dns:alice.example.com",
      timestamp: "2026-04-29T10:15:31Z",
    });
  });

  it("refuses an empty challenge, session, sender or timestamp", () => {
    expect(() => challengeSignaturePayload("", "ses-1", "did:key:z6Mk", "2026-04-29T10:15:31Z")).toThrow();
    expect(() => challengeSignaturePayload("ch-1", "", "did:key:z6Mk", "2026-04-29T10:15:31Z")).toThrow();
    expect(() => challengeSignaturePayload("ch-1", "ses-1", "", "2026-04-29T10:15:31Z")).toThrow();
    expect(() => challengeSignaturePayload("ch-1", "ses-1", "did:key:z6Mk", "")).toThrow();
  });
});

describe("responderAuthPayload", () => {
  const result: SessionCreateResult = {
    wmp: { version: "0.1", session_id: "ses-a1b2c3d4", timestamp: "2026-04-29T10:15:30Z" },
    capabilities: {},
    security: { mode: "tls" },
  };

  it("signs the nonce as the challenge, the responder id as sender, the result's wmp.timestamp as timestamp", () => {
    const payload = responderAuthPayload("n-123", "x509:san:dns:relay.example.com", result);

    expect(payload).toEqual({
      challenge: "n-123",
      session_id: "ses-a1b2c3d4",
      sender: "x509:san:dns:relay.example.com",
      timestamp: "2026-04-29T10:15:30Z",
    });
  });

  it("the initiator rebuilds the same object to verify the responder's signature", () => {
    const signed = responderAuthPayload("n-123", "x509:san:dns:relay.example.com", result);
    const verified = responderAuthPayload("n-123", "x509:san:dns:relay.example.com", result);
    expect(verified).toEqual(signed);
  });

  it("refuses a result without a wmp.timestamp to sign", () => {
    const bare: SessionCreateResult = {
      wmp: { version: "0.1", session_id: "ses-a1b2c3d4" },
      capabilities: {},
      security: { mode: "tls" },
    };
    expect(() => responderAuthPayload("n-123", "x509:san:dns:relay.example.com", bare)).toThrow(
      /timestamp/,
    );
  });
});
