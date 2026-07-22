import type { Env } from "./env";
import { handleMcpRequest } from "./mcp-server";
import {
  handleAuthorizationServerMetadata,
  handleAuthorize,
  handleClientRegistration,
  handleProtectedResourceMetadata,
  handleToken,
} from "./oauth";

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const { pathname } = new URL(request.url);

    switch (pathname) {
      case "/mcp":
        return handleMcpRequest(request, env);
      // OAuth 2.1(claude.aiカスタムコネクタ用)。MCP_OAUTH_KV未設定なら全て404。
      case "/.well-known/oauth-protected-resource":
        return handleProtectedResourceMetadata(request, env);
      case "/.well-known/oauth-authorization-server":
        return handleAuthorizationServerMetadata(request, env);
      case "/oauth/register":
        return handleClientRegistration(request, env);
      case "/oauth/authorize":
        return handleAuthorize(request, env);
      case "/oauth/token":
        return handleToken(request, env);
      default:
        return new Response("Not Found", { status: 404 });
    }
  },
} satisfies ExportedHandler<Env>;
