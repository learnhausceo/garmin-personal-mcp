/**
 * Stateless Streamable HTTP: one server and transport per request, no session ids.
 *
 * Works the same on a long-running process and on serverless hosts (Vercel,
 * Cloudflare Workers, Deno Deploy), because nothing has to survive between calls.
 * The only thing worth keeping warm is the 24-hour Garmin bearer token, held in a
 * process-wide TokenProvider.
 */
import { WebStandardStreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/webStandardStreamableHttp.js";
import { timingSafeEqual } from "node:crypto";
import { TokenProvider, resolveApiKey } from "./auth.js";
import { GarminClient } from "./client.js";
import { buildServer } from "./server.js";
import { configureOAuth, METADATA_PATH, type OAuthConfig } from "./oauth.js";

export interface FetchHandlerOptions {
  apiKey?: string;
  apiKeyFile?: string;
  /** Static bearer mode for clients that support it. Ignored when OAuth is configured. */
  bearerToken?: string;
  /** OAuth mode accepts only a verified owner token with the read scope. */
  oauth?: OAuthConfig;
  /** Path(s) the handler answers on. Default "/mcp". */
  path?: string | string[];
}

export function createFetchHandler(opts: FetchHandlerOptions): (request: Request) => Promise<Response> {
  if (!opts.bearerToken && !opts.oauth) throw new Error("Authentication is required for HTTP mode");
  const oauth = opts.oauth && configureOAuth(opts.oauth);
  const expected = Buffer.from(opts.bearerToken ?? "");
  const paths = new Set(Array.isArray(opts.path) ? opts.path : [opts.path ?? "/mcp"]);
  let garmin: Promise<GarminClient> | undefined;
  const client = () =>
    (garmin ??= resolveApiKey(opts).then((apiKey) => new GarminClient(new TokenProvider({ apiKey }))));

  return async (request) => {
    const url = new URL(request.url);
    if (oauth && (url.pathname === METADATA_PATH || url.pathname === METADATA_PATH + "/mcp")) {
      if (request.method !== "GET") return new Response(null, { status: 405, headers: { Allow: "GET" } });
      return Response.json(oauth.metadata);
    }
    if (!paths.has(url.pathname)) return new Response("Not found", { status: 404 });
    const token = /^Bearer ([^\s]+)$/i.exec(request.headers.get("authorization") ?? "")?.[1];
    const given = Buffer.from(token ?? "");
    const valid = Boolean(token) && (oauth
      ? await oauth.verify(token!)
      : given.length === expected.length && timingSafeEqual(given, expected));
    if (!valid) {
      return new Response("Unauthorized", { status: 401, headers: { "WWW-Authenticate": oauth?.challenge ?? "Bearer", "Cache-Control": "no-store" } });
    }
    const transport = new WebStandardStreamableHTTPServerTransport({
      sessionIdGenerator: undefined,
      enableJsonResponse: true,
    });
    const server = buildServer(await client());
    await server.connect(transport);
    try {
      return await transport.handleRequest(request);
    } finally {
      // Nothing to keep: the next request builds its own.
      void transport.close().catch(() => {});
    }
  };
}
