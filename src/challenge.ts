/**
 * Challenge-response signature payloads (Core §4.4.3, §4.4.5).
 *
 * The caller should JCS-canonicalize and sign these objects — the same
 * role {@link invitationSigningPayload} plays for invitations.
 */

import type { SessionCreateResult } from "./types.js";

/**
 * The §4.4.3 signature object a challenge-response signature signs: the
 * challenge, the session it is bound to (preventing replay to a different
 * session), the sender's identifier and the signing timestamp.
 *
 * The `timestamp` must be an RFC 3339 UTC string ("2026-04-29T10:15:31Z").
 */
export interface ChallengeSignatureObject {
  challenge: string;
  session_id: string;
  sender: string;
  timestamp: string;
}

/**
 * Get the signing payload for a challenge-response signature
 * (Core §4.4.3): {challenge, session_id, sender, timestamp}. The caller
 * should JCS-canonicalize and sign this JSON.
 */
export function challengeSignaturePayload(
  challenge: string,
  sessionId: string,
  sender: string,
  timestamp: string,
): ChallengeSignatureObject {
  if (!challenge || !sessionId || !sender) {
    throw new Error(
      "challenge signature payload needs a challenge, session_id and sender",
    );
  }
  if (!timestamp) {
    throw new Error("challenge signature payload needs a timestamp");
  }
  return { challenge, session_id: sessionId, sender, timestamp };
}

/**
 * Get the signing payload for the responder's own `auth` in a session
 * create result (Core §4.4.5): the initiator MAY include a `nonce` in
 * wmp.session.create params, and the responder signs it in its auth
 * response as the §4.4.3 object — the nonce as `challenge`, the
 * responder's identifier as `sender`, and the result's `wmp.timestamp`
 * as `timestamp`. The result MUST carry a `wmp.timestamp` for the
 * responder to sign.
 */
export function responderAuthPayload(
  nonce: string,
  responderId: string,
  result: SessionCreateResult,
): ChallengeSignatureObject {
  if (!result) {
    throw new Error("no session create result");
  }
  const sessionId = result.wmp?.session_id;
  if (!sessionId) {
    throw new Error("session create result carries no session_id");
  }
  const timestamp = result.wmp?.timestamp;
  if (!timestamp) {
    throw new Error("session create result carries no wmp.timestamp to sign");
  }
  return challengeSignaturePayload(nonce, sessionId, responderId, timestamp);
}
