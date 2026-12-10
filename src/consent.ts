/**
 * The `select_credentials` consent action (WMP OpenID4x profile 3.2.3.1,
 * schema/methods/select-credentials-params.json).
 *
 * The params are a closed set: `consent` and `selections` of `{query_id}`.
 * Nothing that identifies a credential, a claim or the user can ride along,
 * so the orchestrator learns only that the user consented and for which of
 * the verifier's own query ids. Unknown members are REFUSED here, unlike
 * elsewhere in WMP (Core 9.5): ignoring a member would still have received
 * it. Errors never echo a value.
 *
 * The wallet keys its record of the user's selection on the `flow_id` of the
 * `oid4vp` flow, so the selection carries no handle of its own: the
 * `selection_handle` of earlier drafts is an unknown member of the closed
 * set, refused whatever form it arrives in (spec #102).
 */

import type { ConsentAction, CredentialSelection } from "./openid4x.js";

export class ActionParamsError extends Error {
  constructor(message: string) {
    super(`non-conforming action params: ${message}`);
    this.name = "ActionParamsError";
  }
}

// No ASCII or Unicode whitespace, no C0/C1 controls, no zero-width or byte-order-mark characters.
const FORBIDDEN_IN_QUERY_ID: readonly (readonly [number, number])[] = [
  [0x0000, 0x0020], // C0 controls and the space
  [0x007f, 0x00a0], // DEL, C1 controls and the no-break space
  [0x1680, 0x1680],
  [0x2000, 0x200b], // spaces and zero-width characters
  [0x2028, 0x202f],
  [0x205f, 0x2060],
  [0x3000, 0x3000],
  [0xfeff, 0xfeff], // byte-order mark
];

/** True for a well-formed query_id (1 to 256 code points, the form of the schema pattern). */
export function isQueryId(q: unknown): q is string {
  if (typeof q !== "string") return false;
  let n = 0;
  for (const ch of q) {
    const cp = ch.codePointAt(0)!;
    if (FORBIDDEN_IN_QUERY_ID.some(([lo, hi]) => cp >= lo && cp <= hi)) return false;
    n++;
  }
  return n >= 1 && n <= 256;
}

export interface SelectCredentialsContext {
  /** The ids of the verifier's credential queries (or input descriptors). Each query_id must be one. */
  queryIds?: readonly string[];
}

function isObj(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

function refuse(msg: string): never {
  throw new ActionParamsError(msg);
}

/**
 * Checks the `params` of a select_credentials action. Throws
 * {@link ActionParamsError} on the first violation: a member outside the closed
 * set (a selection is `{query_id}` and nothing else — the `selection_handle`
 * of earlier drafts included), a wrong type, a malformed query_id, a query_id
 * that is repeated (or not in `queryIds`), selections present when consent is
 * false, or absent/empty when it is true.
 */
export function validateSelectCredentialsParams(params: unknown, ctx: SelectCredentialsContext = {}): ConsentAction {
  if (!isObj(params)) refuse("params is not an object");
  for (const k of Object.keys(params)) {
    if (k !== "consent" && k !== "selections") refuse("params carries a member outside the closed set");
  }
  if (typeof params.consent !== "boolean") refuse("consent is not a boolean");
  const consent = params.consent;
  const sel = params.selections;
  if (sel !== undefined && !Array.isArray(sel)) refuse("selections is not an array");
  if (!consent) {
    if (sel !== undefined && sel.length > 0) refuse("selections present although consent is false");
    return { consent: false, ...(sel !== undefined ? { selections: [] } : {}) };
  }
  if (sel === undefined || sel.length === 0) refuse("selections absent or empty although consent is true");
  const seen = new Set<string>();
  const out: CredentialSelection[] = [];
  // Every index, holes of a sparse array included (forEach would skip them): a hole is not a selection.
  for (let i = 0; i < sel.length; i++) {
    const s: unknown = sel[i];
    if (!isObj(s)) refuse(`selections[${i}] is not an object`);
    for (const k of Object.keys(s)) {
      if (k !== "query_id") refuse(`selections[${i}] carries a member outside the closed set`);
    }
    if (!isQueryId(s.query_id)) refuse(`selections[${i}].query_id is missing or malformed`);
    if (seen.has(s.query_id)) refuse("query_id repeated");
    seen.add(s.query_id);
    if (ctx.queryIds && !ctx.queryIds.includes(s.query_id)) refuse(`selections[${i}].query_id is not an id of the request`);
    out.push({ query_id: s.query_id });
  }
  return { consent: true, selections: out };
}

/**
 * Builds select_credentials params after validating them: the user declined
 * (`consent: false`) or consents to the given query ids — one `{query_id}`
 * per consented query and nothing else. The wallet keys its record of this
 * decision on the oid4vp flow id; the sign_presentation that follows names
 * that flow in `parent_flow_id` and carries no selection of its own
 * (profile 3.2.5).
 */
export function buildSelectCredentials(
  decision: { consent: false } | { consent: true; queryIds: readonly string[] },
  ctx: SelectCredentialsContext = {},
): ConsentAction {
  const params = decision.consent
    ? { consent: true, selections: Array.from(decision.queryIds, (q) => ({ query_id: q })) } // visits holes too
    : { consent: false };
  return validateSelectCredentialsParams(params, ctx);
}
