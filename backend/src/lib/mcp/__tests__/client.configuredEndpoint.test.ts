// Trust belongs to a destination, never to the function that carries it.
//
// The MCP SDK hands one `fetch` to the transport AND to its auth provider,
// so the same function carries protocol calls, OAuth discovery, dynamic
// client registration and token requests -- and every URL but the first comes
// from the remote server. An earlier version of the connector wrapper passed
// `allowTrustedInternal: true` for anything that arrived through it, which
// handed a hostile server the internal-origin bypass it had just been denied
// at the redirect layer.
//
// `requestTargetsConfiguredServer` is what the wrapper asks instead.

import { describe, expect, it } from "vitest";
import { requestTargetsConfiguredServer } from "../client";

const CONFIGURED = "http://openlaw-mcp:8001/mcp";

describe("requestTargetsConfiguredServer", () => {
    it("recognises the configured endpoint", () => {
        expect(requestTargetsConfiguredServer(CONFIGURED, CONFIGURED)).toBe(true);
    });

    it("ignores a trailing slash on either side", () => {
        expect(requestTargetsConfiguredServer(`${CONFIGURED}/`, CONFIGURED)).toBe(true);
        expect(requestTargetsConfiguredServer(CONFIGURED, `${CONFIGURED}/`)).toBe(true);
    });

    it("ignores a query the transport appends to its own endpoint", () => {
        // Rejecting these would silently stop the connector working, which
        // is why this is not `sameMcpServerUrl` (that returns null on any
        // query string).
        expect(
            requestTargetsConfiguredServer(`${CONFIGURED}?sessionId=abc`, CONFIGURED),
        ).toBe(true);
        expect(requestTargetsConfiguredServer(`${CONFIGURED}#frag`, CONFIGURED)).toBe(
            true,
        );
    });

    it.each([
        ["OAuth discovery on the same host", "http://openlaw-mcp:8001/.well-known/oauth-authorization-server"],
        ["a token endpoint on the same host", "http://openlaw-mcp:8001/oauth/token"],
        ["dynamic client registration", "http://openlaw-mcp:8001/register"],
    ])("does NOT trust %s", (_name, url) => {
        // Same origin, different path. These URLs come from server-supplied
        // metadata, so they fall back to the full SSRF guard -- which, for a
        // private address, means refused. Failing this direction is correct.
        expect(requestTargetsConfiguredServer(url, CONFIGURED)).toBe(false);
    });

    it.each([
        ["a different port", "http://openlaw-mcp:9999/mcp"],
        ["a different host", "http://evil.example.com/mcp"],
        ["a different scheme", "https://openlaw-mcp:8001/mcp"],
        ["the cloud metadata address", "http://169.254.169.254/latest/meta-data"],
    ])("does NOT trust %s", (_name, url) => {
        expect(requestTargetsConfiguredServer(url, CONFIGURED)).toBe(false);
    });

    it("never trusts a URL carrying credentials", () => {
        expect(
            requestTargetsConfiguredServer("http://u:p@openlaw-mcp:8001/mcp", CONFIGURED),
        ).toBe(false);
    });

    it("returns false rather than throwing on an unparseable URL", () => {
        expect(requestTargetsConfiguredServer("not a url", CONFIGURED)).toBe(false);
        expect(requestTargetsConfiguredServer(CONFIGURED, "not a url")).toBe(false);
    });
});
