import { expect, it, vi } from "vitest";

const html = vi.hoisted(() => ({ value: "" }));
const pdfMocks = vi.hoisted(() => ({
  pages: [] as Array<Array<{ str: string }>>,
  ocrPdfPages: vi.fn(async () => new Map<number, string>()),
}));
vi.mock("mammoth", () => ({ convertToHtml: async () => ({ value: html.value }) }));
vi.mock("../../convert", () => ({
  docxToPdf: vi.fn(),
  normalizeDocxZipPaths: async (buf: Buffer) => buf,
}));
vi.mock("../../pdfjs", () => ({
  loadPdfjs: async () => ({
    getDocument: () => ({
      promise: Promise.resolve({
        numPages: pdfMocks.pages.length,
        getPage: async (n: number) => ({
          getTextContent: async () => ({ items: pdfMocks.pages[n - 1] ?? [] }),
        }),
      }),
    }),
  }),
}));
vi.mock("../../pdfOcr", () => ({
  ocrPdfPages: pdfMocks.ocrPdfPages,
}));
import { extractDocxMarkdown, extractPdfMarkdown } from "../documentMarkdown";

const docx = (value: string) => {
  html.value = value;
  return extractDocxMarkdown(new ArrayBuffer(0));
};

it("strips tags exactly as before, including reassembly attempts", async () => {
  expect(await docx("<p>Hello <em>world</em></p>")).toBe("Hello world");
  expect(await docx("<p>x<scr<script>ipt>alert(1)</p>")).toBe("xipt>alert(1)");
  expect(await docx("<p>a <> b &lt;c&gt;</p>")).toBe("a <> b <c>");
});

it("strips a crafted run of unmatched brackets in linear time", async () => {
  // A regex retried from every "<" scans to the end each time: quadratic.
  const source = `<p>${"<".repeat(60_000)}tail</p>`;
  // The old loop takes ~10 s here; a linear scan takes milliseconds, so the
  // bound has two orders of magnitude of slack for a loaded CI runner.
  const started = performance.now();
  const out = await docx(source);
  const elapsed = performance.now() - started;
  expect(out.endsWith("tail")).toBe(true);
  expect(elapsed).toBeLessThan(1_000);
});

it("falls back to markdown OCR on scanned PDF pages while keeping text-layer pages", async () => {
  pdfMocks.pages = [[{ str: "Digital" }, { str: "header" }], []];
  pdfMocks.ocrPdfPages.mockResolvedValueOnce(new Map([[2, "| Col |\n| --- |\n| Val |"]]));

  const md = await extractPdfMarkdown(new ArrayBuffer(8));

  expect(pdfMocks.ocrPdfPages).toHaveBeenCalledWith(
    expect.any(ArrayBuffer),
    [2],
    { outputFormat: "markdown", totalPages: 2 },
  );
  expect(md).toBe("## Page 1\n\nDigital header\n\n## Page 2\n\n| Col |\n| --- |\n| Val |");
});
