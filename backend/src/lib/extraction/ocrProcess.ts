// Dedicated short-lived child for LiteParse OCRia-nano so ONNX Runtime
// never shares V8/prlimit virtual address space with pdfjs-dist.
import { ocrPdfPages } from "../pdfOcr";

process.on(
  "message",
  (request: {
    bytes: ArrayBuffer;
    pageNumbers: number[];
    totalPages?: number;
    outputFormat: "text" | "markdown";
  }) => {
    void (async () => {
      try {
        const map = await ocrPdfPages(request.bytes, request.pageNumbers, {
          outputFormat: request.outputFormat,
          totalPages: request.totalPages,
        });
        process.send?.({ ok: true, entries: [...map.entries()] });
      } catch {
        process.send?.({ ok: true, entries: [] });
      }
    })();
  },
);

process.on("disconnect", () => {
  if (process.platform !== "win32") {
    try {
      process.kill(-process.pid, "SIGKILL");
    } catch {
      process.exit(1);
    }
  } else {
    process.exit(1);
  }
});
