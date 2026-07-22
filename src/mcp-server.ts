import type { Env } from "./env";
import { sha256, timingSafeEqual } from "./crypto-utils";
import { buildMcpUnauthorizedHeaders, isOAuthAccessTokenValid } from "./oauth";

// リモートMCPサーバーの最小実装。
//
// 実装方式: Cloudflare Agents SDKの`McpAgent`はDurable Objectsを前提とするが、このサーバーは
// セッション状態を保持しない(読み取り中心+単発の書き込みのみ)。DOという重い依存を持ち込む
// よりも、`@modelcontextprotocol/sdk`すら使わず、Streamable HTTPのJSON-RPCメッセージを素の
// fetchハンドラで直接パース・応答するstateless構成にしている。セッションID(Mcp-Session-Id)は
// 発行しない。MCP仕様上、サーバーがセッションIDを発行しない場合はクライアントも送らなくてよい
// (=1リクエスト1レスポンスで完結するstatelessサーバーとして仕様に準拠する)。

const PROTOCOL_VERSION = "2025-06-18";
const SERVER_NAME = "workers-mcp-starter";
const SERVER_VERSION = "0.1.0";

const JSON_RPC_PARSE_ERROR = -32700;
const JSON_RPC_INVALID_REQUEST = -32600;
const JSON_RPC_METHOD_NOT_FOUND = -32601;
const JSON_RPC_INVALID_PARAMS = -32602;
const JSON_RPC_INTERNAL_ERROR = -32603;

interface JsonRpcRequestMessage {
  jsonrpc?: unknown;
  id?: string | number | null;
  method?: unknown;
  params?: unknown;
}

class McpProtocolError extends Error {
  constructor(
    public readonly code: number,
    message: string,
  ) {
    super(message);
  }
}

interface ToolContent {
  type: "text";
  text: string;
}

interface ToolCallResult {
  content: ToolContent[];
  isError?: boolean;
}

interface ToolDefinition {
  name: string;
  description: string;
  inputSchema: Record<string, unknown>;
}

// サンプルツール群(D1のnotesテーブルに対するCRUD)。ここと下のcallTool()のswitchを
// 自分のドメインに合わせて差し替えるのがこのスターターの使い方。
const TOOLS: ToolDefinition[] = [
  {
    name: "create_note",
    description: "テキストからノートを1件作成する。",
    inputSchema: {
      type: "object",
      properties: {
        text: { type: "string", description: "ノート本文(最大10,000文字)" },
      },
      required: ["text"],
    },
  },
  {
    name: "list_notes",
    description: "ノートを新しい順に一覧する。",
    inputSchema: {
      type: "object",
      properties: {
        limit: { type: "integer", description: "最大件数(既定20、最大50)", minimum: 1, maximum: 50 },
      },
    },
  },
  {
    name: "get_note",
    description: "IDを指定してノート1件を取得する。",
    inputSchema: {
      type: "object",
      properties: {
        id: { type: "integer", description: "ノートID" },
      },
      required: ["id"],
    },
  },
  {
    name: "search_notes",
    description: "ノート本文の部分一致検索(LIKE)。日本語も検索できる。",
    inputSchema: {
      type: "object",
      properties: {
        query: { type: "string", description: "検索キーワード" },
        limit: { type: "integer", description: "最大件数(既定20、最大50)", minimum: 1, maximum: 50 },
      },
      required: ["query"],
    },
  },
  {
    name: "delete_note",
    description: "IDを指定してノートを削除する。存在しないIDはエラーを返す。",
    inputSchema: {
      type: "object",
      properties: {
        id: { type: "integer", description: "ノートID" },
      },
      required: ["id"],
    },
  },
];

const DEFAULT_LIST_LIMIT = 20;
const MAX_LIST_LIMIT = 50;
const MAX_NOTE_LENGTH = 10_000;
const MAX_QUERY_LENGTH = 1_000;

// /mcpはBearer/OAuthトークン認証のみ(Cookieを使わない)ため、任意オリジンのブラウザ系MCP
// クライアントからのfetchを許可しても資格情報が漏れる経路がない。プリフライトとCORSヘッダを
// 付けてブラウザ経由でも使えるようにする(レビュー指摘)。
const MCP_CORS_HEADERS: Record<string, string> = {
  "access-control-allow-origin": "*",
  "access-control-allow-methods": "POST, OPTIONS",
  "access-control-allow-headers": "authorization, content-type",
  "access-control-max-age": "86400",
};

export async function handleMcpRequest(request: Request, env: Env): Promise<Response> {
  if (request.method === "OPTIONS") {
    return new Response(null, { status: 204, headers: MCP_CORS_HEADERS });
  }

  // Bearer共有シークレット(isMcpTokenValid)と、OAuthアクセストークン(oauth.ts)の両方を
  // 受け付ける。claude.aiカスタムコネクタはOAuth経由でのみ接続できる。
  const authorized = (await isMcpTokenValid(env, request)) || (await isOAuthAccessTokenValid(env, request));
  if (!authorized) {
    return jsonRpcErrorResponse(null, -32001, "Unauthorized", 401, buildMcpUnauthorizedHeaders(request));
  }

  if (request.method !== "POST") {
    return new Response("Method Not Allowed", { status: 405, headers: { allow: "POST", ...MCP_CORS_HEADERS } });
  }

  let rawBody: unknown;
  try {
    rawBody = await request.json();
  } catch {
    return jsonRpcErrorResponse(null, JSON_RPC_PARSE_ERROR, "Parse error", 400);
  }

  if (typeof rawBody !== "object" || rawBody === null || Array.isArray(rawBody)) {
    // JSON-RPCバッチリクエストは非対応(MCPクライアントは通常1メッセージずつ送る)。
    return jsonRpcErrorResponse(null, JSON_RPC_INVALID_REQUEST, "Invalid Request", 400);
  }

  const message = rawBody as JsonRpcRequestMessage;
  if (message.jsonrpc !== "2.0" || typeof message.method !== "string") {
    return jsonRpcErrorResponse(normalizeId(message.id), JSON_RPC_INVALID_REQUEST, "Invalid Request", 400);
  }

  const id = normalizeId(message.id);
  const isNotification = !("id" in message) || message.id === undefined;

  try {
    const result = await dispatch(message.method, message.params, env);
    if (isNotification) {
      // JSON-RPCの通知(idなし)にはレスポンスボディを返さない(202 Accepted)。
      return new Response(null, { status: 202, headers: MCP_CORS_HEADERS });
    }
    return jsonRpcSuccessResponse(id, result);
  } catch (error) {
    if (isNotification) {
      return new Response(null, { status: 202, headers: MCP_CORS_HEADERS });
    }
    if (error instanceof McpProtocolError) {
      return jsonRpcErrorResponse(id, error.code, error.message, 200);
    }
    console.error("[mcp] request handling failed:", error);
    return jsonRpcErrorResponse(id, JSON_RPC_INTERNAL_ERROR, "Internal error", 200);
  }
}

async function dispatch(method: string, params: unknown, env: Env): Promise<unknown> {
  switch (method) {
    case "initialize":
      // このサーバーはprotocolVersionを1つ(PROTOCOL_VERSION)だけサポートし、常にそれを返す。
      // MCP仕様上、クライアントは応答のバージョンが非対応なら切断する。複数版を跨ぐ
      // ネゴシエーションが必要になったらここでparams.protocolVersionを見て分岐する。
      return {
        protocolVersion: PROTOCOL_VERSION,
        capabilities: { tools: {} },
        serverInfo: { name: SERVER_NAME, version: SERVER_VERSION },
      };
    case "notifications/initialized":
    case "ping":
      return {};
    case "tools/list":
      return { tools: TOOLS };
    case "tools/call":
      return await callTool(params, env);
    default:
      throw new McpProtocolError(JSON_RPC_METHOD_NOT_FOUND, `Method not found: ${method}`);
  }
}

async function callTool(params: unknown, env: Env): Promise<ToolCallResult> {
  if (typeof params !== "object" || params === null) {
    throw new McpProtocolError(JSON_RPC_INVALID_PARAMS, "`params` must be an object");
  }
  const name = (params as { name?: unknown }).name;
  if (typeof name !== "string") {
    throw new McpProtocolError(JSON_RPC_INVALID_PARAMS, "`params.name` must be a string");
  }
  // `arguments`は省略(undefined/null)なら空オブジェクト、渡すならプレーンオブジェクトのみ許可する。
  // 文字列・数値・配列を渡された場合はここで弾く(後段のハンドラで曖昧な挙動になるのを防ぐ、レビュー指摘)。
  const rawArgs = (params as { arguments?: unknown }).arguments;
  if (rawArgs !== undefined && rawArgs !== null && (typeof rawArgs !== "object" || Array.isArray(rawArgs))) {
    throw new McpProtocolError(JSON_RPC_INVALID_PARAMS, "`params.arguments` must be an object");
  }
  const args = (rawArgs ?? {}) as Record<string, unknown>;

  switch (name) {
    case "create_note":
      return await toolCreateNote(env, args);
    case "list_notes":
      return await toolListNotes(env, args);
    case "get_note":
      return await toolGetNote(env, args);
    case "search_notes":
      return await toolSearchNotes(env, args);
    case "delete_note":
      return await toolDeleteNote(env, args);
    default:
      throw new McpProtocolError(JSON_RPC_INVALID_PARAMS, `Unknown tool: ${name}`);
  }
}

function jsonContent(value: unknown): ToolCallResult {
  return { content: [{ type: "text", text: JSON.stringify(value, null, 2) }] };
}

// ツール実行中のドメインエラー(見つからない・バリデーション違反等)はJSON-RPCエラーではなく
// isError付きの正常応答で返す。MCPクライアント(LLM)がエラーメッセージを読んで次の手を選べる。
function errorContent(message: string): ToolCallResult {
  return { content: [{ type: "text", text: message }], isError: true };
}

function clampLimit(value: unknown): number {
  if (typeof value !== "number" || !Number.isInteger(value) || value < 1) return DEFAULT_LIST_LIMIT;
  return Math.min(value, MAX_LIST_LIMIT);
}

async function toolCreateNote(env: Env, args: Record<string, unknown>): Promise<ToolCallResult> {
  const text = args.text;
  if (typeof text !== "string" || text.trim().length === 0) {
    return errorContent("`text` must be a non-empty string");
  }
  if (text.length > MAX_NOTE_LENGTH) {
    return errorContent(`\`text\` must be at most ${MAX_NOTE_LENGTH} characters`);
  }
  const result = await env.DB.prepare("INSERT INTO notes (text) VALUES (?) RETURNING id")
    .bind(text.trim())
    .first<{ id: number }>();
  if (!result) {
    // RETURNINGが行を返さない(想定外)なら、ok:trueだけ返してidを黙って落とさず失敗として扱う。
    return errorContent("failed to create note");
  }
  return jsonContent({ ok: true, id: result.id });
}

async function toolListNotes(env: Env, args: Record<string, unknown>): Promise<ToolCallResult> {
  const limit = clampLimit(args.limit);
  const { results } = await env.DB.prepare(
    "SELECT id, text, created_at FROM notes ORDER BY created_at DESC, id DESC LIMIT ?",
  )
    .bind(limit)
    .all();
  return jsonContent({ notes: results });
}

async function toolGetNote(env: Env, args: Record<string, unknown>): Promise<ToolCallResult> {
  const id = args.id;
  if (typeof id !== "number" || !Number.isInteger(id)) {
    return errorContent("`id` must be an integer");
  }
  const row = await env.DB.prepare("SELECT id, text, created_at FROM notes WHERE id = ?").bind(id).first();
  if (!row) {
    return errorContent(`note ${id} not found`);
  }
  return jsonContent(row);
}

async function toolSearchNotes(env: Env, args: Record<string, unknown>): Promise<ToolCallResult> {
  const query = args.query;
  if (typeof query !== "string" || query.trim().length === 0) {
    return errorContent("`query` must be a non-empty string");
  }
  if (query.length > MAX_QUERY_LENGTH) {
    return errorContent(`\`query\` must be at most ${MAX_QUERY_LENGTH} characters`);
  }
  const limit = clampLimit(args.limit);
  // LIKEのメタ文字(% _)をエスケープして「入力そのものの部分一致」に限定する。
  const escaped = query.trim().replace(/[\\%_]/g, (c) => `\\${c}`);
  const { results } = await env.DB.prepare(
    "SELECT id, text, created_at FROM notes WHERE text LIKE ? ESCAPE '\\' ORDER BY created_at DESC, id DESC LIMIT ?",
  )
    .bind(`%${escaped}%`, limit)
    .all();
  return jsonContent({ notes: results });
}

async function toolDeleteNote(env: Env, args: Record<string, unknown>): Promise<ToolCallResult> {
  const id = args.id;
  if (typeof id !== "number" || !Number.isInteger(id)) {
    return errorContent("`id` must be an integer");
  }
  const result = await env.DB.prepare("DELETE FROM notes WHERE id = ?").bind(id).run();
  if (result.meta.changes === 0) {
    return errorContent(`note ${id} not found`);
  }
  return jsonContent({ ok: true, id });
}

function normalizeId(id: unknown): string | number | null {
  if (typeof id === "string" || typeof id === "number") return id;
  return null;
}

function jsonRpcSuccessResponse(id: string | number | null, result: unknown): Response {
  return Response.json(
    { jsonrpc: "2.0", id, result },
    { headers: { "content-type": "application/json", ...MCP_CORS_HEADERS } },
  );
}

function jsonRpcErrorResponse(
  id: string | number | null,
  code: number,
  message: string,
  status: number,
  extraHeaders?: HeadersInit,
): Response {
  return Response.json(
    { jsonrpc: "2.0", id, error: { code, message } },
    { status, headers: { "content-type": "application/json", ...MCP_CORS_HEADERS, ...extraHeaders } },
  );
}

// 認証: Authorization: Bearerヘッダのみ受け付ける(MCPクライアントは通常カスタムヘッダを
// 設定できるため、シークレットがURL・ログに残りうるクエリパラメータのフォールバックは
// 用意しない)。MCP_API_TOKEN未設定なら常にfalse(=常に401でエンドポイント無効)。
// タイミング攻撃を避けるため、SHA-256でハッシュ化してから定数時間比較する。
export async function isMcpTokenValid(env: Env, request: Request): Promise<boolean> {
  const expected = env.MCP_API_TOKEN;
  if (!expected) return false;

  const authHeader = request.headers.get("authorization");
  if (!authHeader?.toLowerCase().startsWith("bearer ")) return false;
  const provided = authHeader.slice("bearer ".length).trim();
  if (!provided) return false;

  const [providedHash, expectedHash] = await Promise.all([sha256(provided), sha256(expected)]);
  return timingSafeEqual(providedHash, expectedHash);
}
