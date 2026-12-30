import { describe, expect, it, vi } from "vitest";
import { exportJWK, generateKeyPair, SignJWT } from "jose";
import { createFetchHandler } from "../src/http.js";
import { oauthFromEnv } from "../src/oauth.js";

const issuer = "https://owner.example/";
const resource = "https://garmin.example/mcp";
const subject = "auth0|owner";
const config = { issuer, resource, subject };

describe("single-owner OAuth", () => {
  it("requires complete configuration and refuses unauthenticated access", async () => {
    expect(() => oauthFromEnv({ MCP_OAUTH_ISSUER: issuer })).toThrow();
    const handler = createFetchHandler({ apiKey: "k", bearerToken: "old", oauth: config });
    const metadata = await handler(new Request("https://garmin.example/.well-known/oauth-protected-resource"));
    expect(await metadata.json()).toMatchObject({ resource, authorization_servers: [issuer], scopes_supported: ["garmin:read"] });
    for (const authorization of ["", "Bearer old", "Bearer bogus"]) {
      const response = await handler(new Request(resource, { headers: { authorization } }));
      expect(response.status).toBe(401);
      expect(response.headers.get("www-authenticate")).toContain("resource_metadata=");
    }
  });

  it("requires a signed, unexpired owner token for the exact resource and scope", async () => {
    const { privateKey, publicKey } = await generateKeyPair("RS256");
    const jwk = { ...await exportJWK(publicKey), kid: "test", alg: "RS256" };
    vi.stubGlobal("fetch", vi.fn(async (input: URL | string) => {
      if (String(input) !== issuer + ".well-known/jwks.json") throw new Error("Unexpected outbound request");
      return Response.json({ keys: [jwk] });
    }));
    try {
      const handler = createFetchHandler({ apiKey: "k", oauth: config });
      const sign = (sub: string, aud: string, scope: string, expiry = "5m") =>
        new SignJWT({ scope }).setProtectedHeader({ alg: "RS256", kid: "test" })
          .setIssuer(issuer).setSubject(sub).setAudience(aud).setExpirationTime(expiry).sign(privateKey);
      const call = async (token: string) => handler(new Request(resource, {
        method: "POST",
        headers: { authorization: "Bearer " + token, "content-type": "application/json", accept: "application/json, text/event-stream" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list", params: {} }),
      }));
      expect((await call(await sign("auth0|other", resource, "garmin:read"))).status).toBe(401);
      expect((await call(await sign(subject, "https://other.example/mcp", "garmin:read"))).status).toBe(401);
      expect((await call(await sign(subject, resource, "openid"))).status).toBe(401);
      expect((await call(await sign(subject, resource, "garmin:read", "-5m"))).status).toBe(401);
      const result = await call(await sign(subject, resource, "garmin:read"));
      expect(result.status).toBe(200);
      expect((await result.json()).result.tools.map((t: { name: string }) => t.name)).toContain("list_activities");
    } finally {
      vi.unstubAllGlobals();
    }
  });
});
