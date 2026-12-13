import { safeError } from "./safeError";

const DEFAULT_OCR_DPI = 200;
const MIN_OCR_DPI = 72;
const MAX_OCR_DPI = 400;
const DEFAULT_OCR_MAX_PAGES = 200;
const MAX_OCR_PAGE_LIMIT = 2000;
const OCR_MODEL_NAME = "ocria-nano";

let modelPullPromise: Promise<void> | null = null;

/**
 * Whether local OCR with llamaindex/OCRia-nano is enabled for textless PDF
 * pages. Enabled by default; set PDF_OCR_ENABLED=false/off/0 to disable.
 */
export function isPdfOcrEnabled(
  env: NodeJS.ProcessEnv = process.env,
): boolean {
  const raw = env.PDF_OCR_ENABLED?.trim().toLowerCase();
  if (!raw) return true;
  return raw !== "false" && raw !== "0" && raw !== "off";
}

function boundedInt(
  raw: string | undefined,
  fallback: number,
  min: number,
  max: number,
): number {
  const parsed = Number(raw);
  if (!Number.isFinite(parsed) || parsed <= 0) return fallback;
  return Math.min(max, Math.max(min, Math.floor(parsed)));
}

export function pdfOcrDpi(env: NodeJS.ProcessEnv = process.env): number {
  return boundedInt(env.PDF_OCR_DPI, DEFAULT_OCR_DPI, MIN_OCR_DPI, MAX_OCR_DPI);
}

export function pdfOcrMaxPages(env: NodeJS.ProcessEnv = process.env): number {
  return boundedInt(
    env.PDF_OCR_MAX_PAGES,
    DEFAULT_OCR_MAX_PAGES,
    1,
    MAX_OCR_PAGE_LIMIT,
  );
}

/**
 * Ensure the llamaindex/OCRia-nano ONNX model package is present locally,
 * pulling it once on demand if it was not baked into the image.
 */
export async function ensureOcriaNanoModel(): Promise<void> {
  const { models } = await import("@llamaindex/liteparse");
  const installed = models
    .list()
    .some((model) => model.name === OCR_MODEL_NAME && model.complete);
  if (installed) return;

  if (!modelPullPromise) {
    modelPullPromise = models
      .pull(OCR_MODEL_NAME, { quiet: true })
      .then(() => undefined)
      .finally(() => {
        modelPullPromise = null;
      });
  }
  return modelPullPromise;
}

const OCR_BATCH_SIZE = 4;
const OCR_CHUNK_SIZE = 8;

type OcrFormat = "text" | "markdown";

function extractPageText(
  page: { pageNum: number; text: string; markdown: string },
  outputFormat: OcrFormat,
): string {
  const content =
    outputFormat === "markdown"
      ? page.markdown || page.text
      : page.text || page.markdown;
  return content.trim();
}

/**
 * Run local CPU OCR on the specified 1-based PDF pages using LiteParse's
 * llamaindex/OCRia-nano backend. Returns a map of page number to extracted
 * text (or markdown), omitting pages that still yield no text or fail.
 */
export async function ocrPdfPages(
  buf: ArrayBuffer,
  pageNumbers: number[],
  options: { outputFormat?: OcrFormat; totalPages?: number } = {},
): Promise<Map<number, string>> {
  const results = new Map<number, string>();
  if (!isPdfOcrEnabled() || buf.byteLength === 0) return results;

  const targetPages = [...new Set(pageNumbers)]
    .filter((page) => Number.isInteger(page) && page >= 1)
    .sort((a, b) => a - b)
    .slice(0, pdfOcrMaxPages());

  if (targetPages.length === 0) return results;

  const outputFormat = options.outputFormat ?? "text";

  try {
    await ensureOcriaNanoModel();
    const { LiteParse } = await import("@llamaindex/liteparse");
    const baseConfig = {
      ocrEnabled: true,
      ocrBackend: OCR_MODEL_NAME,
      outputFormat,
      imageMode: "off",
      dpi: pdfOcrDpi(),
      continueOnPageError: true,
      ocrFailureFatal: false,
      quiet: true,
      numWorkers: 1,
    } as const;

    const pdfBytes = Buffer.from(buf);
    const fullDocument =
      options.totalPages !== undefined &&
      targetPages.length === options.totalPages;

    if (targetPages.length > OCR_CHUNK_SIZE && fullDocument) {
      // Streaming batches keeps peak ONNX/PDFium memory flat on long scans.
      const parser = new LiteParse(baseConfig);
      for await (const batch of parser.parseBatches(pdfBytes, {
        batchSize: OCR_BATCH_SIZE,
      })) {
        for (const page of batch.result.pages) {
          const text = extractPageText(page, outputFormat);
          if (text) results.set(page.pageNum, text);
        }
      }
      return results;
    }

    for (let i = 0; i < targetPages.length; i += OCR_CHUNK_SIZE) {
      const chunk = targetPages.slice(i, i + OCR_CHUNK_SIZE);
      const parser = new LiteParse({
        ...baseConfig,
        targetPages: chunk.join(","),
      });
      const parsed = await parser.parse(pdfBytes);
      for (const page of parsed.pages) {
        const text = extractPageText(page, outputFormat);
        if (text) results.set(page.pageNum, text);
      }
    }
  } catch (error: unknown) {
    // Keep extraction resilient: born-digital pages and the existing
    // "needs OCR" notice remain intact if OCR cannot run.
    console.warn("[pdf-ocr] ocria-nano OCR failed", safeError(error));
  }

  return results;
}
