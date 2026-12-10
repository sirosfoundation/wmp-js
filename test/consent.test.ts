import { describe, it, expect } from "vitest";
import { ActionParamsError, buildSelectCredentials, isQueryId, validateSelectCredentialsParams } from "../src/consent.js";

// The selection_handle of earlier drafts, the member spec #102 removed from
// the protocol: it is an unknown member of the closed set now, whatever form
// it was ever sent in (the flow-select-credentials-refused-selection-handle
// vector).
const REMOVED_HANDLE = "Zm9yLXRoZS13YWxsZXQtb25seQ";
const sel = (extra: Record<string, unknown> = {}) => ({ query_id: "pid", ...extra });
const ok = (p: unknown, ctx?: Parameters<typeof validateSelectCredentialsParams>[1]) => expect(() => validateSelectCredentialsParams(p, ctx)).not.toThrow();
const bad = (p: unknown, ctx?: Parameters<typeof validateSelectCredentialsParams>[1], name = JSON.stringify(p)) =>
  expect(() => validateSelectCredentialsParams(p, ctx), name).toThrow(ActionParamsError);

describe("validateSelectCredentialsParams", () => {
  it("accepts consent with selections, and a decline", () => {
    ok({ consent: true, selections: [sel()] });
    ok({ consent: true, selections: [sel(), sel({ query_id: "mdl" })] });
    ok({ consent: false });
    ok({ consent: false, selections: [] });
  });

  it("is a closed set: no credential id, claims, vct, format, free text", () => {
    for (const extra of [{ credential_id: "c" }, { disclosed_claims: ["a"] }, { vct: "x" }, { format: "dc+sd-jwt" }, { claims: { a: "b" } }, { label: "free" }, { x: 1 }]) {
      bad({ consent: true, selections: [sel(extra)] });
    }
    bad({ consent: true, selections: [sel()], credentials: [] });
    bad({ consent: true, selections: [{ credential_id: "c", disclosed_claims: ["a"] }] }); // the old shape
    bad({ consent: false, note: "x" });
  });

  it("refuses the selection_handle spec #102 removed, in every form it was ever sent in", () => {
    // A well-formed one, a malformed one, one alone, one not a string, one
    // null: all are members outside the {query_id} closed set (profile 3.2.3.1).
    bad({ consent: true, selections: [sel({ selection_handle: REMOVED_HANDLE })] });
    bad({ consent: true, selections: [sel({ selection_handle: "short" })] });
    bad({ consent: true, selections: [sel({ selection_handle: 7 })] });
    bad({ consent: true, selections: [sel({ selection_handle: null })] });
    bad({ consent: true, selections: [{ selection_handle: REMOVED_HANDLE }] });
  });

  it("applies the shape rules", () => {
    bad({ selections: [sel()] });
    bad({ consent: "true", selections: [sel()] });
    bad({ consent: true });
    bad({ consent: true, selections: [] });
    bad({ consent: true, selections: "x" });
    bad({ consent: false, selections: [sel()] });
    bad({ consent: true, selections: [{}] });
    bad({ consent: true, selections: [null] });
    bad(null);
    bad([]);
    bad("x");
  });

  it("checks the query_id form", () => {
    for (const q of ["my pid!", "a".repeat(257), "", "pid\n", " pid", "ab", "a b", "a b", "a b", "a　b", "a​b", "a﻿b", "ab", "a\tb", 5, null]) {
      bad({ consent: true, selections: [sel({ query_id: q })] }, undefined, `query_id ${JSON.stringify(q)}`);
    }
    ok({ consent: true, selections: [sel({ query_id: "id_card.1:å" })] });
    ok({ consent: true, selections: [sel({ query_id: "a".repeat(256) })] });
    ok({ consent: true, selections: [sel({ query_id: "\u{1F600}".repeat(256) })] }); // 256 code points, 512 UTF-16 units
    bad({ consent: true, selections: [sel({ query_id: "\u{1F600}".repeat(257) })] });
  });

  it("requires distinct query ids", () => {
    bad({ consent: true, selections: [sel(), sel()] });
  });

  it("checks the request's query ids when given", () => {
    ok({ consent: true, selections: [sel()] }, { queryIds: ["pid", "mdl"] });
    bad({ consent: true, selections: [sel({ query_id: "other" })] }, { queryIds: ["pid"] });
  });

  it("never echoes a value in the error", () => {
    try {
      validateSelectCredentialsParams({ consent: true, selections: [sel({ credential_id: "SECRET-CRED", vct: "SECRET-VCT" })] });
    } catch (e) {
      expect((e as Error).message).not.toContain("SECRET");
    }
  });
});

describe("helpers", () => {
  it("buildSelectCredentials builds the closed shape: one {query_id} per consented query", () => {
    expect(buildSelectCredentials({ consent: true, queryIds: ["pid", "mdl"] })).toEqual({
      consent: true,
      selections: [{ query_id: "pid" }, { query_id: "mdl" }],
    });
    expect(buildSelectCredentials({ consent: false })).toEqual({ consent: false });
    expect(() => buildSelectCredentials({ consent: true, queryIds: [] })).toThrow(ActionParamsError);
    expect(() => buildSelectCredentials({ consent: true, queryIds: ["nope"] }, { queryIds: ["pid"] })).toThrow(ActionParamsError);
  });

  it("isQueryId", () => {
    expect(isQueryId("pid")).toBe(true);
    expect(isQueryId("p id")).toBe(false);
  });
});
