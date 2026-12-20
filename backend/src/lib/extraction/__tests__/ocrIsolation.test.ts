import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { chmodSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { spawn } from "node:child_process";
import { chown } from "node:fs/promises";
import { ocrCommand, runIsolatedExtraction, runIsolatedOcr, stopExtractionProcess } from "../isolated";

// OCR on a PDF's textless pages runs outside the parser, but as the parser
// user exactly as the parser does: through the image's setuid helper
// (`ocr MiB`), or not at all. It never runs as the backend's own user.

vi.mock("node:child_process", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:child_process")>();
  return { ...actual, spawn: vi.fn(actual.spawn) };
});
vi.mock("node:fs/promises", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:fs/promises")>();
  return { ...actual, chown: vi.fn(actual.chown) };
});

beforeEach(() => {
  vi.mocked(spawn).mockClear();
  vi.stubEnv("EXTRACTION_ISOLATION", "on");
});
afterEach(async () => { await stopExtractionProcess(); vi.unstubAllEnvs(); });

/** Page 1 has text; page 2 has none, as a scanned page would. */
function pdfWithAScannedPage(): ArrayBuffer {
  const content = "BT /F1 12 Tf 72 720 Td (Case No. 24CV-1234) Tj ET";
  const objects = [
    "<< /Type /Catalog /Pages 2 0 R >>",
    "<< /Type /Pages /Kids [3 0 R 6 0 R] /Count 2 >>",
    "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 5 0 R >> >> /Contents 4 0 R >>",
    `<< /Length ${content.length} >>\nstream\n${content}\nendstream`,
    "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
    "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>",
  ];
  let pdf = "%PDF-1.7\n";
  const offsets: number[] = [];
  for (const [index, object] of objects.entries()) {
    offsets.push(Buffer.byteLength(pdf));
    pdf += `${index + 1} 0 obj\n${object}\nendobj\n`;
  }
  const xrefOffset = Buffer.byteLength(pdf);
  pdf += `xref\n0 ${objects.length + 1}\n0000000000 65535 f \n`;
  for (const offset of offsets) pdf += `${String(offset).padStart(10, "0")} 00000 n \n`;
  pdf += `trailer\n<< /Size ${objects.length + 1} /Root 1 0 R >>\nstartxref\n${xrefOffset}\n%%EOF\n`;
  return Uint8Array.from(Buffer.from(pdf, "binary")).buffer;
}

describe("ocrCommand", () => {
  it("starts OCR through the image's helper with only the request and its budget", () => {
    const { command, args } = ocrCommand("/app/dist/lib/extraction/ocrProcess.js", "/usr/local/libexec/mike-as-parser");
    expect([command, ...args].slice(-3)).toEqual(["/usr/local/libexec/mike-as-parser", "ocr", "512"]);
    expect([command, ...args]).not.toContain("/app/dist/lib/extraction/ocrProcess.js");
  });

  it("starts the OCR entry itself when there is no helper", () => {
    const { command, args } = ocrCommand("/app/dist/lib/extraction/ocrProcess.js");
    expect([command, ...args].at(-1)).toBe("/app/dist/lib/extraction/ocrProcess.js");
  });
});

// Never as the backend's own user: with a parser user but neither root nor
// the helper, OCR is skipped, nothing is started and no page is returned.
it.skipIf(process.platform === "win32" || process.getuid?.() === 0)("skips OCR rather than run it as the backend's own user", async () => {
  vi.stubEnv("EXTRACTION_USER_ID", "10001");
  vi.stubEnv("MIKE_PARSER_HELPER", "");
  const errors = vi.spyOn(console, "error").mockImplementation(() => {});
  vi.mocked(chown).mockClear();
  try {
    await expect(runIsolatedOcr(pdfWithAScannedPage(), [2], 2, "text")).resolves.toEqual(new Map());
    expect(spawn).not.toHaveBeenCalled();
    expect(chown).not.toHaveBeenCalled();
  } finally {
    errors.mockRestore();
  }
});

describe.skipIf(process.platform === "win32" || process.getuid?.() === 0)("OCR through the backend image's helper", () => {
  let directory: string;
  let log: string;
  beforeEach(() => {
    directory = mkdtempSync(path.join(tmpdir(), "mike-ocr-helper-"));
    log = path.join(directory, "log");
    vi.stubEnv("EXTRACTION_USER_ID", "10001");
    vi.stubEnv("PDF_OCR_ENABLED", "true");
    vi.stubEnv("LITEPARSE_MODEL_DIR", "/opt/liteparse/models");
  });
  afterEach(async () => {
    await stopExtractionProcess();
    rmSync(directory, { recursive: true, force: true });
  });

  it("reads a scanned page with OCR started as `helper ocr MiB`, not as the backend", async () => {
    // A stand-in for OCRia-nano: answers the page it is asked for.
    const ocrStub = path.join(directory, "ocr-stub.cjs");
    writeFileSync(ocrStub, [
      'process.on("message", (m) => {',
      '  process.send({ ok: true, entries: m.pageNumbers.map((n) => [n, "SCANNED PAGE TEXT"]) });',
      "});",
    ].join("\n"));
    const parserEntry = path.join(__dirname, "..", "process.ts");
    const helper = path.join(directory, "mike-as-parser");
    writeFileSync(helper, [
      "#!/bin/sh",
      `echo "$* model=$LITEPARSE_MODEL_DIR" >> "${log}"`,
      'case "$1" in',
      `  parser) exec "${process.execPath}" --disable-wasm-trap-handler --max-old-space-size="$2" --require "${require.resolve("tsx/cjs")}" "${parserEntry}" ;;`,
      `  ocr) exec "${process.execPath}" "${ocrStub}" ;;`,
      '  kill) kill -9 -"$2" ;;',
      '  remove) find "$2" -mindepth 1 -delete ;;',
      "esac",
    ].join("\n"));
    chmodSync(helper, 0o755);
    vi.stubEnv("MIKE_PARSER_HELPER", helper);
    vi.mocked(chown).mockResolvedValue();

    const text = await runIsolatedExtraction("pdfForModel", async () => pdfWithAScannedPage());

    expect(text).toContain("24CV-1234");
    expect(text).toContain("SCANNED PAGE TEXT");
    const ocrCall = vi.mocked(spawn).mock.calls.find(([, args]) => args?.includes("ocr"));
    expect(ocrCall).toBeDefined();
    const [command, args, options] = ocrCall!;
    expect([command, ...args].slice(-3)).toEqual([helper, "ocr", "512"]);
    expect(options).not.toHaveProperty("uid");
    expect(options?.env).not.toHaveProperty("EXTRACTION_USER_ID");
    expect(options?.env?.LITEPARSE_MODEL_DIR).toBe("/opt/liteparse/models");
    expect(chown).toHaveBeenCalledWith(options?.env?.TMPDIR, -1, 10001);
    expect(readFileSync(log, "utf8")).toMatch(/^ocr 512 model=\/opt\/liteparse\/models$/m);
  }, 30_000);
});
