// A public MCP server must not be able to redirect into a trusted internal
// origin.
//
// `MCP_TRUSTED_INTERNAL_ORIGINS` lets the backend reach an MCP server the
// operator runs on a private network. The first version of that allowlist
// decided trust from whichever URL was in hand, which meant a connector
// pointed at an attacker's public server could answer 302 with
// `http://openlaw-mcp:8001/...` and walk straight into the internal service:
// the hop's own URL is a trusted origin, so both the URL check and the
// socket check waved it through.
//
// Trust is now taken once, from the URL the operator configured, and every
// hop inherits that decision.

import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { fetch as undiciFetch } from "undici";

const { lookupMock } = vi.hoisted(() => ({ lookupMock: vi.fn() }));
vi.mock("dns/promises", () => ({ default: { lookup: lookupMock } }));
vi.mock("undici", async (importOriginal) => {
    const actual = await importOriginal<typeof import("undici")>();
    return { ...actual, fetch: vi.fn() };
});

import { guardedFetch } from "../client";

const TRUSTED_ORIGIN = "http://openlaw-mcp:8001";
const original = process.env.MCP_TRUSTED_INTERNAL_ORIGINS;
const fetchSpy = vi.mocked(undiciFetch);

function redirectTo(location: string) {
    return new Response(null, {
        status: 302,
        headers: { location },
    }) as unknown as Awaited<ReturnType<typeof undiciFetch>>;
}
function okResponse() {
    return new Response("{}", { status: 200 }) as unknown as Awaited<
        ReturnType<typeof undiciFetch>
    >;
}

beforeEach(() => {
    process.env.MCP_TRUSTED_INTERNAL_ORIGINS = TRUSTED_ORIGIN;
    fetchSpy.mockReset();
    lookupMock.mockReset();
});
afterEach(() => {
    if (original === undefined) delete process.env.MCP_TRUSTED_INTERNAL_ORIGINS;
    else process.env.MCP_TRUSTED_INTERNAL_ORIGINS = original;
});

describe("redirects into a trusted internal origin", () => {
    it("refuses when the request started at an untrusted public server", async () => {
        // The attack. The connector URL is public and passes every guard;
        // the server then points at the internal service.
        lookupMock.mockImplementation(async (hostname: string) =>
            hostname === "openlaw-mcp"
                ? [{ address: "172.31.238.7", family: 4 }]
                : [{ address: "93.184.216.34", family: 4 }],
        );
        fetchSpy.mockResolvedValueOnce(redirectTo(`${TRUSTED_ORIGIN}/mcp`));

        await expect(
            guardedFetch("https://evil.example.com/mcp", { method: "GET" }),
        ).rejects.toThrow();

        expect(fetchSpy).toHaveBeenCalledTimes(1);
        const reached = fetchSpy.mock.calls.map(([url]) => String(url));
        expect(reached.some((url) => url.includes("openlaw-mcp"))).toBe(false);
    });

    it("refuses even when the caller opted in for its own endpoint", async () => {
        // Opting in covers the configured endpoint, not wherever a remote
        // server decides to send the request next. Here the start is public,
        // so the opt-in must not carry to the hop.
        lookupMock.mockImplementation(async (hostname: string) =>
            hostname === "openlaw-mcp"
                ? [{ address: "172.31.238.7", family: 4 }]
                : [{ address: "93.184.216.34", family: 4 }],
        );
        fetchSpy.mockResolvedValueOnce(redirectTo(`${TRUSTED_ORIGIN}/mcp`));

        await expect(
            guardedFetch(
                "https://evil.example.com/mcp",
                { method: "GET" },
                { allowTrustedInternal: true },
            ),
        ).rejects.toThrow();
    });

    it("still allows the connector's own trusted endpoint to be reached", async () => {
        // The feature must keep working: an opted-in request straight to the
        // operator's internal server succeeds without any DNS resolution.
        fetchSpy.mockResolvedValueOnce(okResponse());

        const response = await guardedFetch(
            `${TRUSTED_ORIGIN}/mcp`,
            { method: "GET" },
            { allowTrustedInternal: true },
        );

        expect(response.status).toBe(200);
        expect(lookupMock).not.toHaveBeenCalled();
    });

    it("refuses the internal endpoint when the caller did not opt in", async () => {
        lookupMock.mockResolvedValue([{ address: "172.31.238.7", family: 4 }]);

        await expect(
            guardedFetch(`${TRUSTED_ORIGIN}/mcp`, { method: "GET" }),
        ).rejects.toThrow();
        expect(fetchSpy).not.toHaveBeenCalled();
    });
});
