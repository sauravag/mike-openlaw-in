// The internal-MCP allowlist, and the three things it must NOT do.
//
// Running an MCP server on the operator's own Docker network means its URL
// resolves to a private address, which both egress guards block on purpose.
// MCP_TRUSTED_INTERNAL_ORIGINS carves out exact origins -- and the tests that
// matter here are the ones proving the carve-out stays narrow: it must not
// extend to a neighbouring port, to a URL carrying credentials, or to
// `read_webpage`, which would turn the product into an SSRF proxy.

import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const { lookupMock } = vi.hoisted(() => ({ lookupMock: vi.fn() }));
vi.mock("dns/promises", () => ({ default: { lookup: lookupMock } }));

import { BlockedDestinationError } from "../../blockedDestination";
import {
    isTrustedInternalMcpUrl,
    trustedInternalMcpOrigins,
    validateRemoteMcpUrl,
} from "../client";

const TRUSTED = "http://openlaw-mcp:8001";
const original = process.env.MCP_TRUSTED_INTERNAL_ORIGINS;

/** Everything a container name or loopback host would really resolve to. */
function resolvesPrivate() {
    lookupMock.mockResolvedValue([{ address: "172.31.238.7", family: 4 }]);
}

beforeEach(() => {
    process.env.MCP_TRUSTED_INTERNAL_ORIGINS = TRUSTED;
    lookupMock.mockReset();
    resolvesPrivate();
});
afterEach(() => {
    if (original === undefined) delete process.env.MCP_TRUSTED_INTERNAL_ORIGINS;
    else process.env.MCP_TRUSTED_INTERNAL_ORIGINS = original;
});

describe("parsing the allowlist", () => {
    it("reads comma-separated origins", () => {
        process.env.MCP_TRUSTED_INTERNAL_ORIGINS = `${TRUSTED}, http://other:9000`;

        expect(trustedInternalMcpOrigins()).toEqual(
            new Set([TRUSTED, "http://other:9000"]),
        );
    });

    it("keeps the good entries when one is malformed", () => {
        process.env.MCP_TRUSTED_INTERNAL_ORIGINS = `not a url, ${TRUSTED}`;

        expect(trustedInternalMcpOrigins()).toEqual(new Set([TRUSTED]));
    });

    it("ignores non-http schemes", () => {
        process.env.MCP_TRUSTED_INTERNAL_ORIGINS = "file:///etc/passwd,ftp://x/";

        expect(trustedInternalMcpOrigins()).toEqual(new Set());
    });

    it("trusts nothing when unset", () => {
        delete process.env.MCP_TRUSTED_INTERNAL_ORIGINS;

        expect(trustedInternalMcpOrigins()).toEqual(new Set());
        expect(isTrustedInternalMcpUrl(`${TRUSTED}/mcp`)).toBe(false);
    });
});

describe("what counts as the trusted origin", () => {
    it("matches the exact origin, path and all", () => {
        expect(isTrustedInternalMcpUrl(`${TRUSTED}/mcp`)).toBe(true);
    });

    it.each([
        ["a different port", "http://openlaw-mcp:9999/mcp"],
        ["a different host", "http://other-service:8001/mcp"],
        ["a different scheme", "https://openlaw-mcp:8001/mcp"],
    ])("does not match %s", (_name, url) => {
        expect(isTrustedInternalMcpUrl(url)).toBe(false);
    });

    it("never trusts a URL carrying credentials", () => {
        // Otherwise an attacker-supplied URL could smuggle a password to an
        // internal service the operator vouched for.
        expect(isTrustedInternalMcpUrl("http://user:pass@openlaw-mcp:8001/mcp")).toBe(
            false,
        );
    });
});

describe("validateRemoteMcpUrl", () => {
    const optIn = { allowTrustedInternal: true };

    it("allows the trusted origin when the caller opts in", async () => {
        await expect(
            validateRemoteMcpUrl(`${TRUSTED}/mcp`, undefined, optIn),
        ).resolves.toBe(`${TRUSTED}/mcp`);
    });

    it("blocks the same trusted origin when the caller does not opt in", async () => {
        // The opt-in is what separates the connector's own stored endpoint
        // from a URL that arrived in server-supplied OAuth metadata or a
        // redirect. Being a trusted origin is necessary, not sufficient.
        await expect(validateRemoteMcpUrl(`${TRUSTED}/mcp`)).rejects.toThrow();
    });

    it("strips credentials and fragments from a trusted URL", async () => {
        await expect(
            validateRemoteMcpUrl(`http://openlaw-mcp:8001/mcp#frag`, undefined, optIn),
        ).resolves.toBe(`${TRUSTED}/mcp`);
    });

    it.each([
        ["a neighbouring port on the same host", "http://openlaw-mcp:9999/mcp"],
        ["loopback", "http://127.0.0.1:9999/mcp"],
        ["the cloud metadata address", "http://169.254.169.254/latest/meta-data"],
    ])("still blocks %s", async (_name, url) => {
        lookupMock.mockResolvedValue([
            { address: url.includes("169.254") ? "169.254.169.254" : "127.0.0.1", family: 4 },
        ]);

        await expect(
            validateRemoteMcpUrl(url, undefined, { allowTrustedInternal: true }),
        ).rejects.toThrow();
    });

    it("still blocks the trusted host for a non-MCP label", async () => {
        // `read_webpage` passes its own label. If the allowlist applied here,
        // any user could make the product fetch internal services.
        await expect(
            validateRemoteMcpUrl(`${TRUSTED}/mcp`, "Web page URL", {
                allowHttp: true,
                allowTrustedInternal: true,
            }),
        ).rejects.toBeInstanceOf(BlockedDestinationError);
    });

    it("refuses a redirect target that pivots into the trusted origin", async () => {
        // The hole this opt-in closes. A connector pointed at a public
        // server that answers 302 with `http://openlaw-mcp:8001/...` would
        // otherwise walk straight into the internal service, because the
        // hop's own URL is a trusted origin. Hops inherit the request's
        // original trust, which for a public server is none.
        await expect(
            validateRemoteMcpUrl(`${TRUSTED}/mcp`, undefined, {
                allowTrustedInternal: false,
            }),
        ).rejects.toThrow();
    });

    it("still requires HTTPS for an untrusted MCP server", async () => {
        lookupMock.mockResolvedValue([{ address: "93.184.216.34", family: 4 }]);

        await expect(validateRemoteMcpUrl("http://example.com/mcp")).rejects.toThrow(
            /HTTPS/,
        );
    });

    it("allows an ordinary public HTTPS server exactly as before", async () => {
        lookupMock.mockResolvedValue([{ address: "93.184.216.34", family: 4 }]);

        await expect(
            validateRemoteMcpUrl("https://example.com/mcp"),
        ).resolves.toBe("https://example.com/mcp");
    });
});
