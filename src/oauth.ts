import type { Env } from "./env";
import { sha256, timingSafeEqual } from "./crypto-utils";

// リモートMCPサーバー(`/mcp`)のOAuth 2.1対応。
//
// 背景: claude.aiのカスタムコネクタは任意のHTTPヘッダを設定できず、MCP仕様のAuthorization
// フロー(OAuth 2.1 + Dynamic Client Registration + PKCE、RFC9728/RFC8414/RFC7591/RFC7636)を
// 話せるサーバーとしてしか繋がらない。Claude CodeのようにBearerヘッダを直接設定できる
// クライアントだけで使うなら、このファイルは丸ごと不要(MCP_OAUTH_KV未設定なら全て404になる)。
//
// 実装方針: CloudflareのworkersOAuthProviderライブラリはWorkerのfetchハンドラ全体をラップする
// 設計で、「1つのfetchハンドラでパスごとに分岐する」構成に合わせるには大掛かりな書き換えが
// 必要になる。ライブラリが実際に要求するのはKVのみでDurable Objectsは不要のため、KVだけを
// 使い、/oauth/*・/.well-known/*エンドポイントを個別の関数として手で実装している。
//
// シングルユーザー前提の設計: クライアント登録(DCR)は「誰でも登録できるが、登録しただけでは
// 何のデータにもアクセスできない」設計にし、実際の認可(/oauth/authorize)は既存の共有シークレット
// MCP_API_TOKENをそのまま「同意画面のパスワード」として使う(新しい秘密情報を増やさない)。

const AUTH_CODE_TTL_SECONDS = 300; // 5分(認可コードは短命かつワンタイム)
const ACCESS_TOKEN_TTL_SECONDS = 60 * 60; // 1時間
const REFRESH_TOKEN_TTL_SECONDS = 60 * 60 * 24 * 90; // 90日
// DCRは未認証で誰でも叩けるため、TTLなしで永続させるとbot等による大量登録でKVストレージ・
// 課金が際限なく膨らむ。登録から一定期間で自動失効させ、実際に使われ続けるクライアントは
// (claude.ai等)有効期限切れ時に自然に再登録される想定。
const CLIENT_REGISTRATION_TTL_SECONDS = 60 * 60 * 24 * 90; // 90日
// RFC7636のcode_challenge(S256)はSHA-256ダイジェストのbase64url表現なので、
// パディングなしで必ず43文字(base64url文字[A-Za-z0-9_-]のみ)になる。
const CODE_CHALLENGE_PATTERN = /^[A-Za-z0-9_-]{43}$/;
// RFC7636 §4.1: code_verifierは43〜128文字の[A-Za-z0-9-._~](unreserved)のみ。
const CODE_VERIFIER_PATTERN = /^[A-Za-z0-9\-._~]{43,128}$/;

interface RegisteredClient {
  clientId: string;
  redirectUris: string[];
  clientName?: string;
  createdAt: string;
}

interface AuthorizationCodeRecord {
  clientId: string;
  redirectUri: string;
  codeChallenge: string;
  resource?: string;
  createdAt: string;
}

interface TokenRecord {
  clientId: string;
}

// OAuth関連エンドポイントは、MCP_API_TOKEN(同意画面で使う共有シークレット)と
// MCP_OAUTH_KV(状態保存用KV)の両方が設定されていて初めて有効になる。
// どちらか片方でも未設定なら静かに404を返す(=機能ごと無効)。
function isOAuthConfigured(env: Env): env is Env & { MCP_OAUTH_KV: KVNamespace; MCP_API_TOKEN: string } {
  return Boolean(env.MCP_API_TOKEN) && Boolean(env.MCP_OAUTH_KV);
}

function notConfiguredResponse(): Response {
  return new Response("Not Found", { status: 404 });
}

function canonicalResourceUrl(request: Request): string {
  return `${new URL(request.url).origin}/mcp`;
}

function protectedResourceMetadataUrl(request: Request): string {
  return `${new URL(request.url).origin}/.well-known/oauth-protected-resource`;
}

// RFC9728 §5.1: 401応答のWWW-AuthenticateヘッダでProtected Resource Metadataの
// URLを案内する。MCPクライアントはこれを起点にOAuthサーバーを発見する。
export function buildMcpUnauthorizedHeaders(request: Request): HeadersInit {
  return { "www-authenticate": `Bearer resource_metadata="${protectedResourceMetadataUrl(request)}"` };
}

// 共有シークレット認証(mcp-server.ts)に加え、OAuthアクセストークンも受け付けるための検証。
export async function isOAuthAccessTokenValid(env: Env, request: Request): Promise<boolean> {
  if (!isOAuthConfigured(env)) return false;
  const authHeader = request.headers.get("authorization");
  if (!authHeader?.toLowerCase().startsWith("bearer ")) return false;
  const token = authHeader.slice("bearer ".length).trim();
  if (!token) return false;

  // トークンは平文でなくSHA-256ハッシュをKVキーにして保存している(KVの内容が漏れても
  // トークン原文は復元できない)。
  const record = await env.MCP_OAUTH_KV.get(`access:${await sha256Hex(token)}`);
  return record !== null;
}

// --- RFC9728: OAuth 2.0 Protected Resource Metadata ---
export async function handleProtectedResourceMetadata(request: Request, env: Env): Promise<Response> {
  if (!isOAuthConfigured(env)) return notConfiguredResponse();
  const origin = new URL(request.url).origin;
  return Response.json({
    resource: canonicalResourceUrl(request),
    authorization_servers: [origin],
  });
}

// --- RFC8414: OAuth 2.0 Authorization Server Metadata ---
export async function handleAuthorizationServerMetadata(request: Request, env: Env): Promise<Response> {
  if (!isOAuthConfigured(env)) return notConfiguredResponse();
  const origin = new URL(request.url).origin;
  return Response.json({
    issuer: origin,
    authorization_endpoint: `${origin}/oauth/authorize`,
    token_endpoint: `${origin}/oauth/token`,
    registration_endpoint: `${origin}/oauth/register`,
    response_types_supported: ["code"],
    grant_types_supported: ["authorization_code", "refresh_token"],
    code_challenge_methods_supported: ["S256"],
    token_endpoint_auth_methods_supported: ["none"],
    scopes_supported: ["mcp"],
  });
}

// --- RFC7591: Dynamic Client Registration ---
export async function handleClientRegistration(request: Request, env: Env): Promise<Response> {
  if (!isOAuthConfigured(env)) return notConfiguredResponse();
  if (request.method !== "POST") {
    return new Response("Method Not Allowed", { status: 405, headers: { allow: "POST" } });
  }

  let body: unknown;
  try {
    body = await request.json();
  } catch {
    return oauthErrorResponse("invalid_request", "request body must be JSON", 400);
  }
  if (typeof body !== "object" || body === null) {
    return oauthErrorResponse("invalid_request", "request body must be a JSON object", 400);
  }

  const redirectUrisRaw = (body as { redirect_uris?: unknown }).redirect_uris;
  if (!Array.isArray(redirectUrisRaw) || redirectUrisRaw.length === 0 || redirectUrisRaw.length > 10) {
    return oauthErrorResponse("invalid_client_metadata", "`redirect_uris` must be a non-empty array (max 10)", 400);
  }
  const redirectUris: string[] = [];
  for (const uri of redirectUrisRaw) {
    if (typeof uri !== "string" || uri.length > 2048 || !isAllowedRedirectUri(uri)) {
      return oauthErrorResponse(
        "invalid_redirect_uri",
        "each redirect_uri must be an https:// URL (or http://localhost for local testing)",
        400,
      );
    }
    redirectUris.push(uri);
  }

  const clientNameRaw = (body as { client_name?: unknown }).client_name;
  const clientName = typeof clientNameRaw === "string" ? clientNameRaw.slice(0, 200) : undefined;

  const clientId = crypto.randomUUID();
  const client: RegisteredClient = {
    clientId,
    redirectUris,
    clientName,
    createdAt: new Date().toISOString(),
  };
  await env.MCP_OAUTH_KV.put(`client:${clientId}`, JSON.stringify(client), {
    expirationTtl: CLIENT_REGISTRATION_TTL_SECONDS,
  });

  return Response.json(
    {
      client_id: clientId,
      client_id_issued_at: Math.floor(Date.now() / 1000),
      redirect_uris: redirectUris,
      token_endpoint_auth_method: "none",
      grant_types: ["authorization_code", "refresh_token"],
      response_types: ["code"],
      ...(clientName ? { client_name: clientName } : {}),
    },
    { status: 201 },
  );
}

// オープンリダイレクト対策: https、またはローカル開発向けのhttp://localhost / http://127.0.0.1
// のみ許可する(MCP仕様のセキュリティ考慮事項に準拠)。フラグメント(#...)付きのredirect_uriは
// OAuth 2.1で明示的に禁止されている(認可コードがフラグメント経由で漏洩しうる)ため合わせて拒否する。
function isAllowedRedirectUri(uri: string): boolean {
  let parsed: URL;
  try {
    parsed = new URL(uri);
  } catch {
    return false;
  }
  if (parsed.hash) return false;
  if (parsed.protocol === "https:") return true;
  if (parsed.protocol === "http:" && (parsed.hostname === "localhost" || parsed.hostname === "127.0.0.1")) {
    return true;
  }
  return false;
}

// --- 認可エンドポイント(/oauth/authorize) ---
// GET: 同意画面(パスワード=MCP_API_TOKEN入力フォーム)を表示する。
// POST: フォーム送信を検証し、成功なら認可コードを発行してredirect_uriへ302する。
export async function handleAuthorize(request: Request, env: Env): Promise<Response> {
  if (!isOAuthConfigured(env)) return notConfiguredResponse();
  if (request.method !== "GET" && request.method !== "POST") {
    return new Response("Method Not Allowed", { status: 405, headers: { allow: "GET, POST" } });
  }

  // GETはクエリ文字列、POSTはフォーム本文からパラメータを読む。form/paramsを1つの
  // URLSearchParamsとして扱うことで、`resource`の重複指定検出(getAll)が両経路で効く。
  const params = request.method === "GET" ? new URL(request.url).searchParams : await parseFormBody(request);

  const validated = await validateAuthorizeRequest(request, env, params);
  if (!validated.ok) {
    if (validated.fatal) {
      // クライアント/redirect_uri自体が不正な場合は、攻撃者の任意URLへリダイレクトしない
      // (オープンリダイレクト対策)。エラーページを直接返す。
      return oauthHtmlError(validated.message, 400);
    }
    // redirect_uriはこの時点で検証済み(登録値と完全一致)なので、RFC6749 §4.1.2.1に
    // 従いエラーをredirect_uriへ返してよい。
    return redirectWithError(params.get("redirect_uri")!, params.get("state"), "invalid_request", validated.message);
  }

  if (request.method === "GET") {
    return renderAuthorizePage(validated, params, undefined);
  }

  const submittedToken = params.get("mcp_api_token") ?? "";
  const tokenValid = await constantTimeCompare(submittedToken, env.MCP_API_TOKEN);
  if (!tokenValid) {
    return renderAuthorizePage(validated, params, "トークンが一致しません。もう一度入力してください。");
  }

  const code = randomToken();
  const record: AuthorizationCodeRecord = {
    clientId: validated.clientId,
    redirectUri: validated.redirectUri,
    codeChallenge: validated.codeChallenge,
    resource: validated.resource,
    createdAt: new Date().toISOString(),
  };
  await env.MCP_OAUTH_KV!.put(`code:${code}`, JSON.stringify(record), {
    expirationTtl: AUTH_CODE_TTL_SECONDS,
  });

  const redirectTarget = new URL(validated.redirectUri);
  redirectTarget.searchParams.set("code", code);
  if (validated.state !== undefined) redirectTarget.searchParams.set("state", validated.state);
  return new Response(null, { status: 302, headers: { location: redirectTarget.toString() } });
}

function redirectWithError(
  redirectUri: string,
  state: string | null,
  error: string,
  description: string,
): Response {
  const target = new URL(redirectUri);
  target.searchParams.set("error", error);
  target.searchParams.set("error_description", description);
  if (state) target.searchParams.set("state", state);
  return new Response(null, { status: 302, headers: { location: target.toString() } });
}

interface ValidatedAuthorizeRequest {
  ok: true;
  clientId: string;
  clientName?: string;
  redirectUri: string;
  codeChallenge: string;
  resource?: string;
  state?: string;
}

interface InvalidAuthorizeRequest {
  ok: false;
  // fatal=trueは「redirect_uri自体が信用できない」ケース。この場合は絶対にリダイレクトしない。
  fatal: boolean;
  message: string;
}

async function validateAuthorizeRequest(
  request: Request,
  env: Env,
  params: URLSearchParams,
): Promise<ValidatedAuthorizeRequest | InvalidAuthorizeRequest> {
  const clientId = params.get("client_id");
  if (!clientId) return { ok: false, fatal: true, message: "`client_id` is required" };

  const clientRaw = await env.MCP_OAUTH_KV!.get(`client:${clientId}`);
  if (!clientRaw) return { ok: false, fatal: true, message: "unknown client_id" };
  const client = JSON.parse(clientRaw) as RegisteredClient;

  const redirectUri = params.get("redirect_uri");
  if (!redirectUri || !client.redirectUris.includes(redirectUri)) {
    // 登録済みredirect_uriと完全一致しない限り拒否する(オープンリダイレクト対策、
    // MCP仕様「Authorization servers MUST validate exact redirect URIs」)。
    return { ok: false, fatal: true, message: "redirect_uri does not match a registered value for this client" };
  }

  // ここから先はredirect_uriを信用してよい(登録済みの値と完全一致したため)。

  const responseType = params.get("response_type");
  if (responseType !== "code") {
    return { ok: false, fatal: false, message: "unsupported response_type" };
  }

  const codeChallenge = params.get("code_challenge");
  const codeChallengeMethod = params.get("code_challenge_method");
  if (!codeChallenge || codeChallengeMethod !== "S256") {
    // PKCE必須、plainは許可しない(認可コード横取り対策、OAuth 2.1 §7.5.2)。
    return { ok: false, fatal: false, message: "PKCE (code_challenge with S256) is required" };
  }
  if (!CODE_CHALLENGE_PATTERN.test(codeChallenge)) {
    // RFC7636のS256形式(43文字のbase64url)に合わない値は明らかに不正なので早期に弾く。
    return { ok: false, fatal: false, message: "code_challenge is not a valid RFC7636 S256 value" };
  }

  // resourceパラメータ(RFC8707)を複数個含むリクエストは仕様上想定されないため拒否する。
  if (params.getAll("resource").length > 1) {
    return { ok: false, fatal: false, message: "multiple `resource` parameters are not supported" };
  }
  // RFC8707のresourceパラメータ: 値が付いている場合は、このMCPサーバー自身の正準URI
  // (`<origin>/mcp`)と完全一致することを必須にする。検証せずに任意の値を認可コードへ記録して
  // 後でトークンを発行すると、confused deputy(トークンが本来意図しないリソース向けだと誤認
  // される)攻撃を許してしまうため。resource未指定のクライアントは許容する。
  const resource = params.get("resource") ?? undefined;
  if (resource !== undefined && resource !== canonicalResourceUrl(request)) {
    return { ok: false, fatal: false, message: "`resource` must be this MCP server's canonical URI (<origin>/mcp)" };
  }

  const state = params.get("state") ?? undefined;

  return {
    ok: true,
    clientId,
    clientName: client.clientName,
    redirectUri,
    codeChallenge,
    resource,
    state,
  };
}

function renderAuthorizePage(
  validated: ValidatedAuthorizeRequest,
  params: URLSearchParams,
  error: string | undefined,
): Response {
  const hidden = (name: string, value: string | null) =>
    value !== null ? `<input type="hidden" name="${escapeHtml(name)}" value="${escapeHtml(value)}" />` : "";
  // DCRは未認証で誰でもクライアントを登録できるため、client_id(不透明なUUID)だけを表示すると
  // 悪意あるクライアントを見分けられない(同意画面フィッシング)。登録時のclient_nameを主表示に
  // しつつ、client_idは常に併記して「見た目の名前」だけで信用しないよう促す。
  const displayName = validated.clientName ? escapeHtml(validated.clientName) : "(unnamed client)";

  const html = `<!doctype html>
<html lang="ja">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>MCP接続の許可</title>
<style>${PAGE_STYLE}</style>
</head>
<body>
<h1>MCP接続の許可</h1>
<p><strong>${displayName}</strong> (client_id: <code>${escapeHtml(validated.clientId)}</code>) が
このMCPサーバーへのアクセスを要求しています。この名前・IDに見覚えがない場合は許可しないでください。
続行するには <code>MCP_API_TOKEN</code> を入力してください。</p>
${error ? `<p class="error">${escapeHtml(error)}</p>` : ""}
<form method="POST" action="/oauth/authorize">
${hidden("response_type", params.get("response_type"))}
${hidden("client_id", params.get("client_id"))}
${hidden("redirect_uri", params.get("redirect_uri"))}
${hidden("state", params.get("state"))}
${hidden("code_challenge", params.get("code_challenge"))}
${hidden("code_challenge_method", params.get("code_challenge_method"))}
${hidden("resource", params.get("resource"))}
${hidden("scope", params.get("scope"))}
<label for="mcp_api_token">MCP_API_TOKEN</label>
<input type="password" id="mcp_api_token" name="mcp_api_token" autocomplete="off" required />
<button type="submit">許可する</button>
</form>
</body>
</html>`;

  // 同意画面はシークレット(MCP_API_TOKEN)を入力させるため、iframe埋め込みによる
  // クリックジャッキングを禁止する(レビュー指摘)。
  return new Response(html, {
    status: 200,
    headers: {
      "content-type": "text/html; charset=utf-8",
      "x-frame-options": "DENY",
      "content-security-policy": "frame-ancestors 'none'",
    },
  });
}

const PAGE_STYLE = `
body { font-family: system-ui, sans-serif; max-width: 26rem; margin: 3rem auto; padding: 0 1rem; line-height: 1.6; }
label { display: block; margin-top: 1rem; font-weight: 600; }
input[type="password"] { width: 100%; padding: 0.5rem; margin-top: 0.25rem; box-sizing: border-box; }
button { margin-top: 1rem; padding: 0.5rem 1.5rem; }
.error { color: #c0392b; }
code { word-break: break-all; }
`;

function oauthHtmlError(message: string, status: number): Response {
  const html = `<!doctype html><html lang="ja"><head><meta charset="utf-8" /><title>エラー</title>
<style>${PAGE_STYLE}</style></head><body><h1>認可エラー</h1><p>${escapeHtml(message)}</p></body></html>`;
  return new Response(html, { status, headers: { "content-type": "text/html; charset=utf-8" } });
}

// --- トークンエンドポイント(/oauth/token) ---
export async function handleToken(request: Request, env: Env): Promise<Response> {
  if (!isOAuthConfigured(env)) return notConfiguredResponse();
  if (request.method !== "POST") {
    return new Response("Method Not Allowed", { status: 405, headers: { allow: "POST" } });
  }

  const form = await parseFormBody(request);
  const grantType = form.get("grant_type");

  if (grantType === "authorization_code") {
    return await handleAuthorizationCodeGrant(request, env, form);
  }
  if (grantType === "refresh_token") {
    return await handleRefreshTokenGrant(env, form);
  }
  return oauthErrorResponse("unsupported_grant_type", "grant_type must be authorization_code or refresh_token", 400);
}

async function handleAuthorizationCodeGrant(request: Request, env: Env, form: URLSearchParams): Promise<Response> {
  const code = form.get("code");
  const redirectUri = form.get("redirect_uri");
  const clientId = form.get("client_id");
  const codeVerifier = form.get("code_verifier");
  if (!code || !redirectUri || !clientId || !codeVerifier) {
    return oauthErrorResponse(
      "invalid_request",
      "code, redirect_uri, client_id and code_verifier are all required",
      400,
    );
  }
  // RFC7636の形式に合わないverifierは、challengeと照合するまでもなく不正なので早期に弾く。
  if (!CODE_VERIFIER_PATTERN.test(codeVerifier)) {
    return oauthErrorResponse("invalid_grant", "code_verifier is not a valid RFC7636 value (43-128 unreserved chars)", 400);
  }

  const key = `code:${code}`;
  const recordRaw = await env.MCP_OAUTH_KV!.get(key);
  if (!recordRaw) return oauthErrorResponse("invalid_grant", "authorization code is invalid or expired", 400);
  // 即座に削除しワンタイム性を担保する(認可コードの再利用防止)。
  // 既知の限界: Workers KVはget/deleteがアトミックでなく結果整合性モデルのため、理論上は
  // 極めて短い時間窓での同時リクエストが両方ともこのgetを通過しうる。真にアトミックな
  // 単一利用保証にはDurable Objectsが必要だが、シングルユーザー・低頻度のユースケースでは
  // 実害が乏しいリスクとして許容し、stateless構成(DO不使用)を優先している。
  await env.MCP_OAUTH_KV!.delete(key);

  const record = JSON.parse(recordRaw) as AuthorizationCodeRecord;
  if (record.clientId !== clientId || record.redirectUri !== redirectUri) {
    return oauthErrorResponse("invalid_grant", "client_id or redirect_uri does not match the authorization request", 400);
  }

  // resourceパラメータの重複指定は拒否する(authorize側と同じ理由)。
  if (form.getAll("resource").length > 1) {
    return oauthErrorResponse("invalid_target", "multiple `resource` parameters are not supported", 400);
  }
  // resourceは(a)認可リクエスト時の値と一致していること、(b)指定するなら正準URIそのもの
  // であること、の両方を要求する(confused deputy対策)。
  const resource = form.get("resource") ?? undefined;
  if (resource !== undefined && resource !== canonicalResourceUrl(request)) {
    return oauthErrorResponse("invalid_target", "`resource` must be this MCP server's canonical URI (<origin>/mcp)", 400);
  }
  // 認可時にresourceが束縛されていたなら、トークン交換でも同じ値を必須にする(省略や別値を
  // 許すと、認可時に絞ったaudienceをトークン交換で外せてしまう。レビュー指摘)。
  if (record.resource !== undefined && resource !== record.resource) {
    return oauthErrorResponse("invalid_target", "resource does not match the authorization request", 400);
  }

  const expectedChallenge = await sha256Base64Url(codeVerifier);
  if (expectedChallenge !== record.codeChallenge) {
    return oauthErrorResponse("invalid_grant", "code_verifier does not match code_challenge", 400);
  }

  return await issueTokenResponse(env, record.clientId);
}

async function handleRefreshTokenGrant(env: Env, form: URLSearchParams): Promise<Response> {
  const refreshToken = form.get("refresh_token");
  const clientId = form.get("client_id");
  if (!refreshToken || !clientId) {
    return oauthErrorResponse("invalid_request", "refresh_token and client_id are required", 400);
  }

  const key = `refresh:${await sha256Hex(refreshToken)}`;
  const recordRaw = await env.MCP_OAUTH_KV!.get(key);
  if (!recordRaw) return oauthErrorResponse("invalid_grant", "refresh_token is invalid or expired", 400);
  const record = JSON.parse(recordRaw) as TokenRecord;
  if (record.clientId !== clientId) {
    return oauthErrorResponse("invalid_grant", "client_id does not match the refresh token", 400);
  }
  // リフレッシュトークンはローテーションする(OAuth 2.1 §4.3.1、公開クライアント向け推奨)。
  // 既知の限界(認可コードのワンタイム性と同じKV非アトミック問題): get/deleteが結果整合性の
  // ため、極めて短い時間窓での同時refreshが両方通過し複数の有効トークンを発行しうる。真の
  // ローテーション保証にはトークンファミリを追跡できるDurable Objects/D1トランザクションが要る。
  // シングルユーザー・低頻度用途では許容し、stateless構成を優先している(READMEの設計メモ参照)。
  await env.MCP_OAUTH_KV!.delete(key);

  return await issueTokenResponse(env, record.clientId);
}

async function issueTokenResponse(env: Env, clientId: string): Promise<Response> {
  const accessToken = randomToken();
  const refreshToken = randomToken();

  await env.MCP_OAUTH_KV!.put(`access:${await sha256Hex(accessToken)}`, JSON.stringify({ clientId } satisfies TokenRecord), {
    expirationTtl: ACCESS_TOKEN_TTL_SECONDS,
  });
  await env.MCP_OAUTH_KV!.put(`refresh:${await sha256Hex(refreshToken)}`, JSON.stringify({ clientId } satisfies TokenRecord), {
    expirationTtl: REFRESH_TOKEN_TTL_SECONDS,
  });

  return Response.json(
    {
      access_token: accessToken,
      token_type: "Bearer",
      expires_in: ACCESS_TOKEN_TTL_SECONDS,
      refresh_token: refreshToken,
      scope: "mcp",
    },
    { headers: NO_STORE_HEADERS },
  );
}

// OAuth 2.1(RFC6749 §5.1由来)準拠: トークンエンドポイントの応答は認証情報を含むため
// 共有・プロキシキャッシュに保存されてはならない。
const NO_STORE_HEADERS = { "cache-control": "no-store", pragma: "no-cache" };

function oauthErrorResponse(error: string, description: string, status: number): Response {
  return Response.json({ error, error_description: description }, { status, headers: NO_STORE_HEADERS });
}

async function parseFormBody(request: Request): Promise<URLSearchParams> {
  const contentType = request.headers.get("content-type") ?? "";
  if (contentType.includes("application/json")) {
    try {
      const body = (await request.json()) as Record<string, unknown>;
      const params = new URLSearchParams();
      for (const [key, value] of Object.entries(body)) {
        if (typeof value === "string") {
          params.set(key, value);
        } else if (Array.isArray(value)) {
          // 配列(例: {"resource": ["a","b"]})を黙って捨てると、getAll(...).length>1 による
          // 重複検出やresource完全一致チェックをJSON経路だけすり抜けられてしまう
          // (レビュー指摘)。各要素をappendして、後段の検証が正しく重複・不一致を弾けるようにする。
          for (const item of value) params.append(key, typeof item === "string" ? item : String(item));
        }
        // それ以外(数値・オブジェクト等)はOAuthパラメータとして不正なので無視する。
      }
      return params;
    } catch {
      return new URLSearchParams();
    }
  }
  try {
    const text = await request.text();
    return new URLSearchParams(text);
  } catch {
    return new URLSearchParams();
  }
}

// SHA-256のダイジェストは入力長によらず常に32バイトなので、a/bの長さで早期returnせず
// 常にハッシュ化してから比較する(空文字での早期returnもタイミング差を生みうるため置かない)。
async function constantTimeCompare(a: string, b: string): Promise<boolean> {
  const [hashA, hashB] = await Promise.all([sha256(a), sha256(b)]);
  return timingSafeEqual(hashA, hashB);
}

async function sha256Hex(text: string): Promise<string> {
  const bytes = await sha256(text);
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

async function sha256Base64Url(text: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
  return base64UrlEncode(new Uint8Array(digest));
}

function randomToken(byteLength = 32): string {
  const bytes = new Uint8Array(byteLength);
  crypto.getRandomValues(bytes);
  return base64UrlEncode(bytes);
}

function base64UrlEncode(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function escapeHtml(value: string): string {
  return value
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}
