// OpenLaw.in as a source provider: Indian primary law.
//
// OpenLaw.in is a self-hosted MCP server over a corpus of Indian statutes,
// Supreme Court judgments and the judgments of 25 High Courts. Its
// `get_document` tool returns a whole provision or a whole judgment -- every
// chunk of an opinion reassembled in order -- so a citation can be verified
// verbatim against the text the court actually wrote, rather than against a
// search snippet.
//
// Modelled on sourceDocuments.legalDataHunter.ts, which owns the `mcp:`
// document-id namespace. This provider owns `openlaw:` and nothing else.

import { isDeepStrictEqual } from "node:util";
import {
  executeMcpToolOnServer,
  sameMcpServerUrl,
  type McpCallRecord,
} from "../../lib/mcpConnectors";
import { teamOrgIdOf } from "../../lib/personalOrgs";
import type {
  ExternalSource,
  SourceDocumentMetadata,
} from "../../lib/sourceDocuments";
import type {
  SourceDocumentResult,
  SourceProvider,
  SourceProviderFetchArgs,
} from "./sourceDocuments.types";

/**
 * The operator's OpenLaw MCP endpoint, or null when none is configured.
 *
 * Read from the environment rather than hard-coded, unlike Legal Data
 * Hunter's public URL: every OpenLaw deployment is somebody's own, usually
 * on a private network, so there is no canonical address to compare against.
 */
export function openlawMcpUrl(): string | null {
  return process.env.OPENLAW_MCP_URL?.trim() || null;
}

export const OPENLAW_CONNECT_DETAIL =
  "Connect OpenLaw India in Settings → Connectors to view this source.";

/**
 * Characters of an OpenLaw result the model receives, in place of the general
 * MAX_MCP_RESULT_CHARS. A whole Indian judgment is routinely over 100,000
 * characters, and the point of this connector is that the model reads the
 * reasoning rather than a snippet of it. No other connector is affected.
 */
export const OPENLAW_RESULT_CHARS = 200_000;

const DOCUMENT_TOOL = "get_document";
const MAX_SOURCE_TEXT_CHARS = 1_000_000;

/** The sources OpenLaw's `get_document` accepts, and what each one is. */
const SOURCE_TYPES = {
  openlaw_statute: "legislation",
  openlaw_sc: "case_law",
  openlaw_hc: "case_law",
  // A tribunal decision (e.g. a Debts Recovery Appellate Tribunal final
  // order). Case law, but persuasive only: a tribunal binds no court.
  openlaw_tribunal: "case_law",
} as const;

type RecordValue = Record<string, unknown>;
type SourceContext = {
  connectorId: string;
  serverUrl: string;
  toolName: string;
  arguments: Record<string, unknown>;
};

function record(value: unknown): RecordValue | null {
  return value && typeof value === "object" && !Array.isArray(value)
    ? (value as RecordValue)
    : null;
}

function text(value: unknown, max = 2_048): string | null {
  const result = typeof value === "string" ? value.trim() : "";
  return result && result.length <= max ? result : null;
}

function identifier(value: unknown): string | null {
  return typeof value === "string" &&
    value === value.trim() &&
    value.length > 0 &&
    value.length <= 2_048
    ? value
    : null;
}

/**
 * A citation's stable id for an OpenLaw document: the connector it was read
 * through plus the source and its id, each length-prefixed so neither can be
 * confused with a separator. Indian identifiers contain colons
 * (`acts:central:...`), which is exactly what the length prefix is for.
 */
export function openlawDocumentId(
  connectorId: string,
  source: string,
  sourceId: string,
): string {
  return `openlaw:${connectorId}:${source.length}:${source}:${sourceId.length}:${sourceId}`;
}

/** The identifiers in an id from `openlawDocumentId`, or null. */
export function parseOpenLawDocumentId(
  documentId: string,
): { connectorId: string; source: string; sourceId: string } | null {
  const match = /^openlaw:([^:]+):(\d+):/.exec(documentId);
  if (!match) return null;
  const connectorId = match[1];
  let rest = documentId.slice(match[0].length);
  const sourceLength = Number(match[2]);
  const source = rest.slice(0, sourceLength);
  rest = rest.slice(sourceLength);
  const second = /^:(\d+):/.exec(rest);
  if (!second) return null;
  const sourceId = rest.slice(second[0].length);
  if (
    source.length !== sourceLength ||
    sourceId.length !== Number(second[1]) ||
    !identifier(source) ||
    !identifier(sourceId)
  )
    return null;
  return { connectorId, source, sourceId };
}

/** Whether `value` is the configured OpenLaw endpoint. */
export function isOpenLawMcpUrl(value: string): boolean {
  const configured = openlawMcpUrl();
  return !!configured && sameMcpServerUrl(value, configured);
}

function resultPayload(result: unknown): RecordValue | null {
  const root = record(result);
  const structured = record(root?.structuredContent);
  if (!root || ("structuredContent" in root && !structured)) return null;
  let payload = structured;
  for (const block of Array.isArray(root?.content) ? root.content : []) {
    const value = record(block);
    if (value?.type !== "text") continue;
    if (typeof value.text !== "string") return null;
    try {
      const parsed = record(JSON.parse(value.text));
      if (!parsed || (payload && !isDeepStrictEqual(payload, parsed))) return null;
      payload = parsed;
    } catch {
      return null;
    }
  }
  return payload;
}

/**
 * The official link on the document, accepting `http:` as well as `https:`.
 *
 * This is the one place this provider is laxer than Legal Data Hunter's, and
 * deliberately: a good many Indian government publishers still serve judgment
 * PDFs over plain HTTP, and refusing those would strip the citation of the
 * source document a reader needs to check it against. Everything else --
 * `javascript:`, `data:`, embedded credentials -- is still refused.
 */
function officialUrlOf(value: string | null): string | null {
  if (!value) return null;
  try {
    const url = new URL(value);
    const allowed = url.protocol === "https:" || url.protocol === "http:";
    return allowed && !url.username && !url.password ? value : null;
  } catch {
    return null;
  }
}

/**
 * Shown on a document whose link is not the government's own page.
 *
 * OpenLaw cites some regulator instruments (every MCA notification, TRAI
 * tariff orders, CBIC and others) by the PDF Vaquill hosts, because no
 * government URL exists for them, and marks those `official_source: false`.
 * The link is kept -- it is the only copy there is -- but a reader must not
 * be left to assume it is the official text. Only an explicit `false`
 * counts: an older OpenLaw sends no flag, and every source it served was
 * official.
 */
export const UNOFFICIAL_SOURCE_NOTE =
  "Unofficial copy hosted by Vaquill, not the government's own text. Check the official gazette before relying on it.";

function metadataFor(payload: RecordValue | null): SourceDocumentMetadata[] {
  const metadata: SourceDocumentMetadata[] = [];
  if (payload?.official_source === false) {
    metadata.push({ label: "Source", value: UNOFFICIAL_SOURCE_NOTE });
  }
  const source = record(payload?.metadata);
  const decisionDate = text(source?.decision_date, 32);
  if (decisionDate) {
    metadata.push({ label: "Date", value: decisionDate, format: "date" });
  }
  const caseId = text(source?.case_id, 128);
  if (caseId) metadata.push({ label: "Case", value: caseId });
  const courtCode = text(source?.court_code, 64);
  if (courtCode) metadata.push({ label: "Court", value: courtCode });
  // A tribunal decision (openlaw_tribunal) names its tribunal; it binds no
  // court, which the source type already tells the model.
  const tribunal = text(source?.tribunal, 200);
  if (tribunal) metadata.push({ label: "Tribunal", value: tribunal });
  return metadata;
}

/**
 * Accept only complete, identity-bound documents from the configured
 * endpoint. The body travels in `text`, not in the panel document, so a
 * citation never carries it; the panel reads it again when the source opens.
 */
export function extractOpenLawSource(
  result: unknown,
  context: SourceContext,
): ExternalSource | null {
  if (
    !isOpenLawMcpUrl(context.serverUrl) ||
    context.toolName !== DOCUMENT_TOOL ||
    record(result)?.isError === true
  )
    return null;

  const payload = resultPayload(result);
  const source = identifier(payload?.source);
  const sourceId = identifier(payload?.source_id);
  const title = text(payload?.title, 500);
  const body =
    typeof payload?.text === "string" &&
    payload.text.trim() &&
    payload.text.length <= MAX_SOURCE_TEXT_CHARS
      ? payload.text
      : null;
  const officialUrl = officialUrlOf(text(payload?.url));

  // The source must be one OpenLaw actually serves, and the payload's own
  // data_type must agree with it: a judgment arriving labelled legislation
  // means something upstream is confused, and a citation is the wrong place
  // to find that out.
  const expectedType = source && source in SOURCE_TYPES
    ? SOURCE_TYPES[source as keyof typeof SOURCE_TYPES]
    : null;
  const type =
    expectedType && payload?.data_type === expectedType
      ? expectedType === "case_law"
        ? "case"
        : "legislation"
      : null;

  if (
    !source ||
    !sourceId ||
    !title ||
    !body ||
    !type ||
    !officialUrl ||
    ("text_truncated" in (payload ?? {}) && payload?.text_truncated !== false) ||
    identifier(context.arguments.source) !== source ||
    identifier(context.arguments.source_id) !== sourceId
  )
    return null;

  const documentId = openlawDocumentId(context.connectorId, source, sourceId);
  return {
    text: body,
    document: {
      document_id: documentId,
      title,
      type,
      metadata: metadataFor(payload),
      actions: [{ type: "link", url: officialUrl }],
      // `text`, not `html`: the shared panel renders this as plain text once
      // the body is read again from the provider.
      subdocuments: [{ document_id: `${documentId}:text`, title, type: "html" }],
    },
  };
}

async function fetchDocument(
  args: SourceProviderFetchArgs,
): Promise<SourceDocumentResult> {
  const reference = parseOpenLawDocumentId(args.documentId);
  if (!reference) {
    return { ok: false, kind: "not_found", detail: "Document not found" };
  }
  const configuredUrl = openlawMcpUrl();
  if (!configuredUrl) {
    // Nothing is configured, so nothing can be read. Reported as not found
    // rather than as an error: a deployment without OpenLaw is a valid
    // deployment, and a stale citation in an old thread is not a fault.
    return { ok: false, kind: "not_found", detail: "Document not found" };
  }

  const owner = { userId: args.userId, orgId: await teamOrgIdOf(args.db, args.orgId) };
  const result = await executeMcpToolOnServer(
    owner,
    {
      serverUrl: configuredUrl,
      toolName: DOCUMENT_TOOL,
      arguments: { source: reference.source, source_id: reference.sourceId },
      preferConnectorId: reference.connectorId,
    },
    args.db,
  );
  if (!result) {
    return { ok: false, kind: "credentials", detail: OPENLAW_CONNECT_DETAIL };
  }

  const source =
    result.event.status === "ok" && result.call
      ? extractOpenLawSource(result.call.result, result.call)
      : null;
  if (!source) {
    return { ok: false, kind: "error", error: new Error("OpenLaw source unavailable") };
  }
  // The document keeps the id it was cited under, so the citation's quote
  // targets still match whichever connector served it this time.
  return {
    ok: true,
    document: {
      ...source.document,
      document_id: args.documentId,
      subdocuments: source.document.subdocuments?.map((subdocument) => ({
        ...subdocument,
        document_id: `${args.documentId}:text`,
        text: source.text,
      })),
    },
  };
}

export const openlawSourceProvider: SourceProvider = {
  id: "openlaw",
  // The whole `openlaw:` namespace is this provider's, kept disjoint from
  // Legal Data Hunter's `mcp:`. A malformed id fails closed as not found
  // rather than falling through to the uploaded-document paths.
  ownsDocumentId: (documentId) => documentId.startsWith("openlaw:"),
  quoteVerification: "exact",
  fetch: fetchDocument,
  fromMcpCall: (call: McpCallRecord) => extractOpenLawSource(call.result, call),
  mcpResultChars: (call) =>
    isOpenLawMcpUrl(call.serverUrl) ? OPENLAW_RESULT_CHARS : undefined,
};
