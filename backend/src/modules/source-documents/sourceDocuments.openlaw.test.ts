import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { Db } from "../../lib/supabase";

const mocks = vi.hoisted(() => ({
  executeMcpToolOnServer: vi.fn(),
  teamOrgIdOf: vi.fn(),
}));
vi.mock("../../lib/mcpConnectors", async (original) => ({
  ...(await original<typeof import("../../lib/mcpConnectors")>()),
  executeMcpToolOnServer: mocks.executeMcpToolOnServer,
}));
vi.mock("../../lib/personalOrgs", () => ({ teamOrgIdOf: mocks.teamOrgIdOf }));

import {
  extractOpenLawSource,
  OPENLAW_CONNECT_DETAIL,
  OPENLAW_RESULT_CHARS,
  openlawDocumentId,
  openlawSourceProvider,
  parseOpenLawDocumentId,
  UNOFFICIAL_SOURCE_NOTE,
} from "./sourceDocuments.openlaw";
import { mcpResultCharsFor, sourceProviderFor } from "./sourceDocuments.providers";

const SERVER_URL = "http://openlaw-mcp:8001/mcp";

const context = {
  connectorId: "connector-1",
  serverUrl: SERVER_URL,
  toolName: "get_document",
  arguments: { source: "openlaw_sc", source_id: "2017_INSC_123" },
};
const payload = {
  ...context.arguments,
  data_type: "case_law",
  title: "DASHRATH RUPSINGH RATHOD versus STATE OF MAHARASHTRA",
  text: "The question of territorial jurisdiction under Section 138...",
  text_truncated: false,
  url: "https://indiankanoon.example.gov.in/doc/123/",
  metadata: {
    case_id: "2017_INSC_123",
    court_code: null,
    decision_date: "2017-08-24",
    judges: ["T.S. THAKUR"],
    chunk_count: 14,
  },
};

const extract = (data: unknown = payload, ctx = context) =>
  extractOpenLawSource({ structuredContent: data }, ctx);

beforeEach(() => {
  process.env.OPENLAW_MCP_URL = SERVER_URL;
  mocks.executeMcpToolOnServer.mockReset();
  mocks.teamOrgIdOf.mockReset().mockResolvedValue("org-1");
});
afterEach(() => {
  delete process.env.OPENLAW_MCP_URL;
});

describe("OpenLaw document ids", () => {
  it("round-trips identifiers that contain colons", () => {
    // Indian statute ids look like `acts:central:1881:138`, which is exactly
    // why each part is length-prefixed rather than colon-delimited.
    const id = openlawDocumentId("c-1", "openlaw_statute", "acts:central:1881:138");

    expect(parseOpenLawDocumentId(id)).toEqual({
      connectorId: "c-1",
      source: "openlaw_statute",
      sourceId: "acts:central:1881:138",
    });
  });

  it("rejects an id whose length prefix does not match its payload", () => {
    expect(parseOpenLawDocumentId("openlaw:c-1:99:openlaw_sc:5:12345")).toBeNull();
  });

  it("rejects ids belonging to other providers", () => {
    for (const id of ["mcp:c:1:a:1:b", "case:123", "upload-1"]) {
      expect(parseOpenLawDocumentId(id)).toBeNull();
    }
  });
});

describe("provider ownership", () => {
  it("claims openlaw: and leaves the other namespaces alone", () => {
    expect(openlawSourceProvider.ownsDocumentId("openlaw:c:1:a:1:b")).toBe(true);
    expect(openlawSourceProvider.ownsDocumentId("mcp:c:1:a:1:b")).toBe(false);
    expect(openlawSourceProvider.ownsDocumentId("case:123")).toBe(false);
  });

  it("is the provider the registry picks for an openlaw id", () => {
    // The namespaces must stay disjoint: Legal Data Hunter owns `mcp:`.
    expect(sourceProviderFor("openlaw:c:1:a:1:b")?.id).toBe("openlaw");
    expect(sourceProviderFor("mcp:c:1:a:1:b")?.id).toBe("legal_data_hunter");
  });

  it("raises the result cap only for the configured endpoint", () => {
    expect(mcpResultCharsFor({ serverUrl: SERVER_URL } as never)).toBe(
      OPENLAW_RESULT_CHARS,
    );
    expect(
      mcpResultCharsFor({ serverUrl: "https://elsewhere.example/mcp" } as never),
    ).toBeUndefined();
  });
});

describe("extracting a source", () => {
  it.each(["openlaw_sc", "openlaw_hc", "openlaw_tribunal"])("accepts a %s judgment as a case", (source) => {
    const result = extract(
      { ...payload, source, metadata: { ...payload.metadata, case_id: "X" } },
      { ...context, arguments: { source, source_id: payload.source_id } },
    );

    expect(result?.document.type).toBe("case");
    expect(result?.text).toBe(payload.text);
  });

  it("accepts a statute as legislation", () => {
    const args = { source: "openlaw_statute", source_id: "acts:central:1881:138" };
    const result = extract(
      { ...payload, ...args, data_type: "legislation" },
      { ...context, arguments: args },
    );

    expect(result?.document.type).toBe("legislation");
  });

  it("accepts an http official URL, which many Indian publishers still serve", () => {
    const result = extract({ ...payload, url: "http://judgments.example.gov.in/x.pdf" });

    expect(result?.document.actions).toEqual([
      { type: "link", url: "http://judgments.example.gov.in/x.pdf" },
    ]);
  });

  it.each(["javascript:alert(1)", "data:text/html,x", "https://u:p@example.gov.in/x"])(
    "rejects an unusable official URL (%s)",
    (url) => {
      expect(extract({ ...payload, url })).toBeNull();
    },
  );

  describe("an unofficial copy", () => {
    const hosted = {
      ...payload,
      source: "openlaw_statute",
      source_id: "REG_MCA_x_s005",
      data_type: "legislation",
      url: "https://acts-india.vaquill.ai/REG_MCA_x/act.pdf",
      official_source: false,
    };
    const args = { source: "openlaw_statute", source_id: "REG_MCA_x_s005" };

    it("keeps the link, the only copy there is, and says it is unofficial", () => {
      const result = extract(hosted, { ...context, arguments: args });

      expect(result?.document.actions).toEqual([{ type: "link", url: hosted.url }]);
      expect(result?.document.metadata).toContainEqual({
        label: "Source",
        value: UNOFFICIAL_SOURCE_NOTE,
      });
    });

    it("says nothing for the government's own source", () => {
      const result = extract({ ...payload, official_source: true });

      expect(result?.document.metadata.map((m) => m.label)).not.toContain("Source");
    });

    it("says nothing when an older OpenLaw sends no flag at all", () => {
      expect(extract()?.document.metadata.map((m) => m.label)).not.toContain("Source");
    });
  });

  it("names the tribunal for a tribunal decision", () => {
    const args = { source: "openlaw_tribunal", source_id: "drat:abab" };
    const result = extract(
      {
        ...payload,
        ...args,
        metadata: { ...payload.metadata, case_id: "drat:abab", tribunal: "DEBT RECOVERY APPELLATE TRIBUNAL - DELHI" },
      },
      { ...context, arguments: args },
    );

    expect(result?.document.metadata).toContainEqual({
      label: "Tribunal",
      value: "DEBT RECOVERY APPELLATE TRIBUNAL - DELHI",
    });
  });

  it("surfaces the decision date as dated metadata", () => {
    expect(extract()?.document.metadata).toContainEqual({
      label: "Date",
      value: "2017-08-24",
      format: "date",
    });
  });

  it("rejects a payload whose data_type disagrees with its source", () => {
    // A judgment arriving labelled legislation means something upstream is
    // confused; a citation is the wrong place to discover that.
    expect(extract({ ...payload, data_type: "legislation" })).toBeNull();
  });

  it("rejects a source OpenLaw does not serve", () => {
    const args = { source: "openlaw_district", source_id: "x" };
    expect(extract({ ...payload, ...args }, { ...context, arguments: args })).toBeNull();
  });

  it("rejects a truncated document", () => {
    expect(extract({ ...payload, text_truncated: true })).toBeNull();
  });

  it("rejects a result from a different server", () => {
    expect(
      extractOpenLawSource(
        { structuredContent: payload },
        { ...context, serverUrl: "https://elsewhere.example/mcp" },
      ),
    ).toBeNull();
  });

  it("rejects a result from a different tool", () => {
    expect(
      extractOpenLawSource(
        { structuredContent: payload },
        { ...context, toolName: "search_indian_law" },
      ),
    ).toBeNull();
  });

  it("rejects an error result", () => {
    expect(
      extractOpenLawSource({ structuredContent: payload, isError: true }, context),
    ).toBeNull();
  });

  it("rejects a payload whose ids do not match what was asked for", () => {
    expect(extract({ ...payload, source_id: "9999_INSC_999" })).toBeNull();
  });

  it("rejects conflicting structuredContent and text representations", () => {
    // The two must be deeply equal; a disagreement means the citation and
    // the panel could show different documents.
    expect(
      extractOpenLawSource(
        {
          structuredContent: payload,
          content: [{ type: "text", text: JSON.stringify({ ...payload, title: "other" }) }],
        },
        context,
      ),
    ).toBeNull();
  });

  it("accepts matching representations regardless of key order", () => {
    const reordered = Object.fromEntries(Object.entries(payload).reverse());
    expect(
      extractOpenLawSource(
        {
          structuredContent: payload,
          content: [{ type: "text", text: JSON.stringify(reordered) }],
        },
        context,
      )?.text,
    ).toBe(payload.text);
  });

  it("extracts nothing when no endpoint is configured", () => {
    delete process.env.OPENLAW_MCP_URL;

    expect(extract()).toBeNull();
  });
});

describe("re-hydrating a cited document", () => {
  const args = {
    documentId: openlawDocumentId("connector-1", "openlaw_sc", "2017_INSC_123"),
    userId: "user-1",
    orgId: "org-1",
    db: {} as Db,
  };

  it("reads the document again and keeps the id it was cited under", async () => {
    mocks.executeMcpToolOnServer.mockResolvedValue({
      event: { status: "ok" },
      call: { ...context, result: { structuredContent: payload } },
    });

    const result = await openlawSourceProvider.fetch(args);

    expect(result.ok).toBe(true);
    if (!result.ok) return;
    expect(result.document.document_id).toBe(args.documentId);
    expect(result.document.subdocuments?.[0].text).toBe(payload.text);
    expect(mocks.executeMcpToolOnServer).toHaveBeenCalledWith(
      expect.anything(),
      expect.objectContaining({
        serverUrl: SERVER_URL,
        toolName: "get_document",
        arguments: { source: "openlaw_sc", source_id: "2017_INSC_123" },
        preferConnectorId: "connector-1",
      }),
      args.db,
    );
  });

  it("asks the user to connect when no connector can serve it", async () => {
    mocks.executeMcpToolOnServer.mockResolvedValue(null);

    const result = await openlawSourceProvider.fetch(args);

    expect(result).toEqual({
      ok: false,
      kind: "credentials",
      detail: OPENLAW_CONNECT_DETAIL,
    });
  });

  it("reports not found when no endpoint is configured", async () => {
    // A deployment without OpenLaw is a valid deployment; an old citation
    // in a thread is not a fault to raise.
    delete process.env.OPENLAW_MCP_URL;

    const result = await openlawSourceProvider.fetch(args);

    expect(result).toMatchObject({ ok: false, kind: "not_found" });
    expect(mocks.executeMcpToolOnServer).not.toHaveBeenCalled();
  });

  it("reports not found for a malformed id", async () => {
    const result = await openlawSourceProvider.fetch({ ...args, documentId: "openlaw:bad" });

    expect(result).toMatchObject({ ok: false, kind: "not_found" });
  });
});
