// Sequential requests reuse parser imports. No database or application boot.
import { AppError } from "../appError";
import { isPdfOcrEnabled } from "../pdfOcr";
import {
  formatPdfIndexResult,
  formatPdfModelText,
  readPdfPages,
  reportUnreadablePdf,
  type PdfPageText,
} from "../pdfText";
import {
  formatPdfMarkdownPages,
  readPdfMarkdownPages,
  type PdfMarkdownPage,
} from "./documentMarkdown";
import { EXTRACTION_OPS, type ExtractionOp } from "./ops";
import { EXTRACTION_MAX_TEXT_BYTES, ExtractionLimitError, isAllocationFailure } from "./limits";
import { extractionFailureToWire } from "./failure";

export type OcrTask =
  | {
      op: "documentText" | "pdfForModel";
      outputFormat: "text";
      pages: PdfPageText[];
      emptyPages: number[];
    }
  | {
      op: "documentMarkdown";
      outputFormat: "markdown";
      mdPages: PdfMarkdownPage[];
      emptyPages: number[];
    };

async function runOpWithDeferredOcr(
  op: ExtractionOp,
  bytes: ArrayBuffer,
  fileType: string,
  maxExpandedBytes?: number,
): Promise<{ result: unknown; ocrTask?: OcrTask }> {
  const normalizedType = fileType.toLowerCase();
  if (
    // Only inside the parser (launchParser sets it), so OCR runs in its own
    // process as the parser user rather than inside this one.
    process.env.MIKE_EXTRACTION_PARSER === "1" &&
    isPdfOcrEnabled() &&
    (op === "pdfForModel" ||
      ((op === "documentText" || op === "documentMarkdown") &&
        normalizedType === "pdf"))
  ) {
    if (op === "documentMarkdown") {
      const mdPages = await readPdfMarkdownPages(bytes);
      const emptyPages = mdPages.filter((p) => !p.text).map((p) => p.pageNum);
      const result = formatPdfMarkdownPages(mdPages);
      return emptyPages.length > 0
        ? { result, ocrTask: { op, outputFormat: "markdown", mdPages, emptyPages } }
        : { result };
    }

    const read = await readPdfPages(bytes);
    if (!read.pages) {
      if (op === "documentText") {
        throw new AppError("extraction.pdf_parse_failed", "document_text_pdf_unreadable", {
          cause: read.cause,
        });
      }
      reportUnreadablePdf(read.cause);
      return { result: "" };
    }
    const emptyPages = read.pages.flatMap((page, i) => (page.empty ? [i + 1] : []));
    const result =
      op === "documentText"
        ? formatPdfIndexResult(read.pages)
        : formatPdfModelText(read.pages);
    return emptyPages.length > 0
      ? { result, ocrTask: { op, outputFormat: "text", pages: read.pages, emptyPages } }
      : { result };
  }

  return { result: await EXTRACTION_OPS[op](bytes, fileType, maxExpandedBytes) };
}

process.on("message", (request: { op: ExtractionOp; bytes: ArrayBuffer; fileType: string; maxExpandedBytes?: number }) => {
  void (async () => {
    try {
      const { result, ocrTask } = await runOpWithDeferredOcr(
        request.op,
        request.bytes,
        request.fileType,
        request.maxExpandedBytes,
      );
      const text = typeof result === "string" ? result : (result as { text: string }).text;
      // Bound IPC output before it can allocate a large string in the parent.
      if (Buffer.byteLength(text) > EXTRACTION_MAX_TEXT_BYTES) {
        throw new ExtractionLimitError("extracted text exceeds 16 MB");
      }
      process.send?.({ ok: true, result, ...(ocrTask ? { ocrTask } : {}) });
    } catch (error) {
      const limited = error instanceof ExtractionLimitError || isAllocationFailure(error);
      // A thrown Error does not survive IPC as itself; send its labels, and
      // whether the parser rejected the bytes, so the parent can rebuild the
      // same kind and code and a job knows whether to retry.
      process.send?.(limited
        ? { ok: false, limited, message: "parser resource budget exceeded" }
        : { ok: false, limited, ...extractionFailureToWire(error) });
    }
  })();
});

process.on("disconnect", () => {
  if (process.platform !== "win32") {
    try { process.kill(-process.pid, "SIGKILL"); } catch { process.exit(1); }
  } else process.exit(1);
});
