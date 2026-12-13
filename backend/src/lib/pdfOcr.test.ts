import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const mocks = vi.hoisted(() => ({
  modelsList: vi.fn(),
  modelsPull: vi.fn(),
  parse: vi.fn(),
  parseBatches: vi.fn(),
  liteParseCtor: vi.fn(),
}));

vi.mock("@llamaindex/liteparse", () => {
  class LiteParse {
    constructor(config: unknown) {
      mocks.liteParseCtor(config);
    }
    parse(input: unknown) {
      return mocks.parse(input);
    }
    parseBatches(input: unknown, opts: unknown) {
      return mocks.parseBatches(input, opts);
    }
  }
  return {
    LiteParse,
    models: {
      list: mocks.modelsList,
      pull: mocks.modelsPull,
    },
  };
});

import {
  isPdfOcrEnabled,
  ocrPdfPages,
  pdfOcrDpi,
  pdfOcrMaxPages,
} from "./pdfOcr";

describe("pdfOcr configuration", () => {
  it("is enabled by default and respects opt-out flags", () => {
    expect(isPdfOcrEnabled({})).toBe(true);
    expect(isPdfOcrEnabled({ PDF_OCR_ENABLED: "true" })).toBe(true);
    expect(isPdfOcrEnabled({ PDF_OCR_ENABLED: "false" })).toBe(false);
    expect(isPdfOcrEnabled({ PDF_OCR_ENABLED: "OFF" })).toBe(false);
    expect(isPdfOcrEnabled({ PDF_OCR_ENABLED: "0" })).toBe(false);
  });

  it("clamps DPI and max pages to safe bounds", () => {
    expect(pdfOcrDpi({})).toBe(200);
    expect(pdfOcrDpi({ PDF_OCR_DPI: "30" })).toBe(72);
    expect(pdfOcrDpi({ PDF_OCR_DPI: "300" })).toBe(300);
    expect(pdfOcrDpi({ PDF_OCR_DPI: "999" })).toBe(400);

    expect(pdfOcrMaxPages({})).toBe(200);
    expect(pdfOcrMaxPages({ PDF_OCR_MAX_PAGES: "50" })).toBe(50);
    expect(pdfOcrMaxPages({ PDF_OCR_MAX_PAGES: "99999" })).toBe(2000);
  });
});

describe("ocrPdfPages", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    mocks.modelsList.mockReturnValue([
      { name: "ocria-nano", complete: true, path: "/cache/ocria-nano", sizeBytes: 100 },
    ]);
    mocks.modelsPull.mockResolvedValue("/cache/ocria-nano");
    mocks.parse.mockResolvedValue({
      totalPages: 2,
      pages: [
        { pageNum: 2, text: "Scanned clause two", markdown: "## Scanned clause two" },
        { pageNum: 4, text: "   ", markdown: "" },
      ],
      pageErrors: [],
    });
  });

  afterEach(() => {
    vi.unstubAllEnvs();
    vi.restoreAllMocks();
  });

  it("runs LiteParse with ocria-nano on the requested target pages", async () => {
    const buf = new TextEncoder().encode("%PDF-1.4").buffer;
    const result = await ocrPdfPages(buf, [4, 2, 2, 0], {
      outputFormat: "markdown",
    });

    expect(mocks.modelsPull).not.toHaveBeenCalled();
    expect(mocks.liteParseCtor).toHaveBeenCalledWith({
      ocrEnabled: true,
      ocrBackend: "ocria-nano",
      outputFormat: "markdown",
      imageMode: "off",
      dpi: 200,
      targetPages: "2,4",
      continueOnPageError: true,
      ocrFailureFatal: false,
      quiet: true,
      numWorkers: 1,
    });
    expect(result).toEqual(new Map([[2, "## Scanned clause two"]]));
  });

  it("pulls ocria-nano automatically when not yet installed", async () => {
    mocks.modelsList.mockReturnValueOnce([]);
    const buf = new TextEncoder().encode("%PDF-1.4").buffer;

    await ocrPdfPages(buf, [1]);

    expect(mocks.modelsPull).toHaveBeenCalledWith("ocria-nano", { quiet: true });
  });

  it("skips OCR when PDF_OCR_ENABLED=false", async () => {
    vi.stubEnv("PDF_OCR_ENABLED", "false");
    const buf = new TextEncoder().encode("%PDF-1.4").buffer;

    const result = await ocrPdfPages(buf, [1, 2]);

    expect(result.size).toBe(0);
    expect(mocks.liteParseCtor).not.toHaveBeenCalled();
  });

  it("returns an empty map and logs a redacted warning if OCR throws", async () => {
    mocks.parse.mockRejectedValueOnce(new Error("secret-file-details"));
    const warn = vi.spyOn(console, "warn").mockImplementation(() => undefined);
    const buf = new TextEncoder().encode("%PDF-1.4").buffer;

    const result = await ocrPdfPages(buf, [1]);

    expect(result.size).toBe(0);
    expect(warn).toHaveBeenCalledWith("[pdf-ocr] ocria-nano OCR failed", {
      category: "operation_failed",
    });
  });

  it("streams full scanned documents over 8 pages using parseBatches", async () => {
    mocks.parseBatches.mockImplementationOnce(async function* () {
      yield { result: { pages: [{ pageNum: 1, text: "P1", markdown: "" }] } };
      yield { result: { pages: [{ pageNum: 10, text: "P10", markdown: "" }] } };
    });
    const buf = new TextEncoder().encode("%PDF-1.4").buffer;
    const pages = Array.from({ length: 10 }, (_, i) => i + 1);

    const result = await ocrPdfPages(buf, pages, { totalPages: 10 });

    expect(mocks.parseBatches).toHaveBeenCalledWith(expect.any(Buffer), {
      batchSize: 4,
    });
    expect(result).toEqual(
      new Map([
        [1, "P1"],
        [10, "P10"],
      ]),
    );
  });
});
