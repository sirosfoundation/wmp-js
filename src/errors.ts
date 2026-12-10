import { WMPError } from "./jsonrpc.js";
import { ErrorCode } from "./types.js";

/**
 * The -31005 (Capability not supported) error whose data is
 * {"unsupported": item} plus the additive members in `extra` (Core 3.8.1);
 * mirrors go-wmp NewUnsupportedError. A key "unsupported" in extra is ignored.
 */
export function unsupportedError(unsupported: string, extra?: Record<string, unknown>): WMPError {
  return new WMPError(ErrorCode.CapabilityNotSupported, "Capability not supported", { ...extra, unsupported });
}

/**
 * Why the responder refused a `wmp.message.deliver` request (WMP Core
 * Section 5.1, after spec #29) — the two facts a caller shows differently,
 * and everything else. In every case the message was NOT delivered: the
 * responder neither handed it to its flow engine nor acknowledged it.
 */
export type DeliverRefusal =
  | {
      /** `-31005` with data `{"unsupported": "messaging"}` (Core 5.1, 3.8.1): the session did not negotiate `messaging`. */
      readonly kind: "messaging_not_supported";
    }
  | {
      /** `-31008` (Participant not found): the session negotiated `messaging` but holds no participant the message can be delivered to. */
      readonly kind: "no_recipient";
    }
  | {
      /** Any other refusal (Core Section 3.8's table). */
      readonly kind: "other";
      readonly code: number;
      readonly message: string;
    };

/**
 * Recognizes the deliver errors of WMP Core Section 5.1 (spec #29) in the
 * error of a `wmp.message.deliver` request's response: `-31005` with data
 * `{"unsupported": "messaging"}` — the session did not negotiate `messaging`,
 * an orchestrator-only responder runs flows and routes no messages at all —
 * apart from `-31008`, a session that negotiated it and has no recipient for
 * the message. Anything else is {kind: "other"} as answered; undefined when
 * the response carries no error (the message was accepted).
 */
export function classifyDeliverError(
  error: { code: number; message: string; data?: unknown } | undefined | null,
): DeliverRefusal | undefined {
  if (!error) return undefined;
  if (error.code === ErrorCode.CapabilityNotSupported) {
    const data = error.data as Record<string, unknown> | undefined;
    if (typeof data === "object" && data !== null && !Array.isArray(data) && data.unsupported === "messaging") {
      return { kind: "messaging_not_supported" };
    }
  }
  if (error.code === ErrorCode.ParticipantNotFound) return { kind: "no_recipient" };
  return { kind: "other", code: error.code, message: error.message };
}
