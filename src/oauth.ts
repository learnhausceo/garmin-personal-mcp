import { createRemoteJWKSet, jwtVerify } from "jose";

export const READ_SCOPE = "garmin:read";
export const METADATA_PATH = "/.well-known/oauth-protected-resource";

export interface OAuthConfig {
  issuer: string;
  resource: string;
  subject: string;
}

function httpsUrl(value: string): URL {
  const url = new URL(value);
  if (url.protocol !== "https:" || url.username || url.password || url.search || url.hash) {
    throw new Error("OAuth URLs must be clean HTTPS URLs");
  }
  return url;
}

export function configureOAuth(config: OAuthConfig) {
  const issuerUrl = httpsUrl(config.issuer);
  if (issuerUrl.pathname !== "/") throw new Error("Expected an Auth0 tenant issuer");
  const issuer = issuerUrl.href;
  const resourceUrl = httpsUrl(config.resource);
  if (resourceUrl.pathname !== "/mcp") throw new Error("OAuth resource must end in /mcp");
  const resource = resourceUrl.href;
  if (!config.subject.trim()) throw new Error("OAuth owner subject required");
  const jwks = createRemoteJWKSet(new URL(".well-known/jwks.json", issuer));

  return {
    metadata: {
      resource,
      authorization_servers: [issuer],
      scopes_supported: [READ_SCOPE],
      bearer_methods_supported: ["header"],
    },
    challenge: `Bearer resource_metadata="${resourceUrl.origin}${METADATA_PATH}", scope="${READ_SCOPE}"`,
    async verify(token: string): Promise<boolean> {
      try {
        const { payload } = await jwtVerify(token, jwks, {
          issuer,
          audience: resource,
          algorithms: ["RS256"],
          requiredClaims: ["exp", "sub"],
        });
        return payload.sub === config.subject &&
          typeof payload.scope === "string" &&
          payload.scope.split(/\s+/).includes(READ_SCOPE);
      } catch {
        return false;
      }
    },
  };
}

export function oauthFromEnv(env: NodeJS.ProcessEnv): OAuthConfig | undefined {
  const issuer = env.MCP_OAUTH_ISSUER;
  const resource = env.MCP_OAUTH_RESOURCE;
  const subject = env.MCP_OAUTH_SUBJECT;
  if (!issuer && !resource && !subject) return undefined;
  if (!issuer || !resource || !subject) throw new Error("Set all three MCP_OAUTH_* variables");
  return { issuer, resource, subject };
}
