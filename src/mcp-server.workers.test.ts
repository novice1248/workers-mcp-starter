import { env, SELF } from "cloudflare:test";
import { beforeAll, describe, expect, it } from "vitest";

// 実D1(miniflare)相手の統合テスト。SELF.fetchでWorker全体(ルーティング・認証・ツール実行)を
// 通して検証する。MCP_API_TOKENはvitest.workers.config.tsで"test-mcp-token"が注入されている。

const MCP_URL = "https://example.com/mcp";
const AUTH = { authorization: "Bearer test-mcp-token" };

interface JsonRpcResponse {
  jsonrpc: "2.0";
  id: string | number | null;
  result?: unknown;
  error?: { code: number; message: string };
}

async function rpc(method: string, params?: unknown, id: number = 1): Promise<JsonRpcResponse> {
  const res = await SELF.fetch(MCP_URL, {
    method: "POST",
    headers: { ...AUTH, "content-type": "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", id, method, ...(params !== undefined ? { params } : {}) }),
  });
  return (await res.json()) as JsonRpcResponse;
}

async function callTool(name: string, args: Record<string, unknown>): Promise<{ text: string; isError?: boolean }> {
  const response = await rpc("tools/call", { name, arguments: args });
  const result = response.result as { content: Array<{ type: string; text: string }>; isError?: boolean };
  return { text: result.content[0]!.text, isError: result.isError };
}

beforeAll(async () => {
  await env.DB.exec(
    "CREATE TABLE IF NOT EXISTS notes (id INTEGER PRIMARY KEY AUTOINCREMENT, text TEXT NOT NULL, created_at TEXT NOT NULL DEFAULT (datetime('now')))",
  );
});

describe("認証", () => {
  it("Authorizationヘッダなしは401", async () => {
    const res = await SELF.fetch(MCP_URL, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "ping" }),
    });
    expect(res.status).toBe(401);
    // RFC9728: 401はWWW-AuthenticateでProtected Resource Metadataを案内する
    expect(res.headers.get("www-authenticate")).toContain("resource_metadata");
  });

  it("間違ったトークンは401", async () => {
    const res = await SELF.fetch(MCP_URL, {
      method: "POST",
      headers: { authorization: "Bearer wrong-token", "content-type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "ping" }),
    });
    expect(res.status).toBe(401);
  });
});

describe("MCPプロトコル", () => {
  it("initializeがサーバー情報を返す", async () => {
    const response = await rpc("initialize");
    expect(response.error).toBeUndefined();
    const result = response.result as { protocolVersion: string; serverInfo: { name: string } };
    expect(result.protocolVersion).toBe("2025-06-18");
    expect(result.serverInfo.name).toBe("workers-mcp-starter");
  });

  it("tools/listが全ツールを返す", async () => {
    const response = await rpc("tools/list");
    const result = response.result as { tools: Array<{ name: string }> };
    expect(result.tools.map((t) => t.name)).toEqual([
      "create_note",
      "list_notes",
      "get_note",
      "search_notes",
      "delete_note",
    ]);
  });

  it("未知のメソッドはMethod not found", async () => {
    const response = await rpc("no/such/method");
    expect(response.error?.code).toBe(-32601);
  });

  it("argumentsがオブジェクトでない(文字列)場合はInvalid params", async () => {
    const response = await rpc("tools/call", { name: "list_notes", arguments: "not-an-object" });
    expect(response.error?.code).toBe(-32602);
  });

  it("OPTIONSプリフライトは204でCORSヘッダを返す", async () => {
    const res = await SELF.fetch(MCP_URL, { method: "OPTIONS" });
    expect(res.status).toBe(204);
    expect(res.headers.get("access-control-allow-origin")).toBe("*");
  });

  it("id無しの通知は202で本文なし", async () => {
    const res = await SELF.fetch(MCP_URL, {
      method: "POST",
      headers: { ...AUTH, "content-type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" }),
    });
    expect(res.status).toBe(202);
    expect(await res.text()).toBe("");
  });
});

describe("notesツール", () => {
  it("create→get→search→delete が一巡する", async () => {
    const created = await callTool("create_note", { text: "統合テストのノート(日本語検索確認用)" });
    expect(created.isError).toBeUndefined();
    const { id } = JSON.parse(created.text) as { ok: boolean; id: number };
    expect(id).toBeGreaterThan(0);

    const got = await callTool("get_note", { id });
    expect(JSON.parse(got.text).text).toBe("統合テストのノート(日本語検索確認用)");

    const searched = await callTool("search_notes", { query: "日本語検索" });
    const searchResults = JSON.parse(searched.text) as { notes: Array<{ id: number }> };
    expect(searchResults.notes.some((n) => n.id === id)).toBe(true);

    const listed = await callTool("list_notes", {});
    const listResults = JSON.parse(listed.text) as { notes: Array<{ id: number }> };
    expect(listResults.notes.some((n) => n.id === id)).toBe(true);

    const deleted = await callTool("delete_note", { id });
    expect(JSON.parse(deleted.text).ok).toBe(true);

    const gotAfter = await callTool("get_note", { id });
    expect(gotAfter.isError).toBe(true);
  });

  it("空テキストのcreate_noteはisErrorで返る", async () => {
    const result = await callTool("create_note", { text: "  " });
    expect(result.isError).toBe(true);
  });

  it("存在しないIDのdelete_noteはisErrorで返る", async () => {
    const result = await callTool("delete_note", { id: 999999 });
    expect(result.isError).toBe(true);
  });

  it("search_notesはLIKEメタ文字をエスケープする", async () => {
    await callTool("create_note", { text: "escape-test 100% literal" });
    // "100%"がリテラル一致すること(%がワイルドカード扱いなら無関係な行もヒットする)
    const searched = await callTool("search_notes", { query: "100% literal" });
    const results = JSON.parse(searched.text) as { notes: Array<{ text: string }> };
    expect(results.notes.length).toBeGreaterThan(0);
    expect(results.notes.every((n) => n.text.includes("100% literal"))).toBe(true);
  });
});

describe("OAuth 2.1フロー", () => {
  // クライアント登録(DCR)→認可(同意画面へのトークン入力)→PKCE付きトークン交換→
  // 取得したアクセストークンで/mcpを叩く、までの一気通貫テスト。
  it("登録→認可→トークン交換→MCPアクセスが一巡する", async () => {
    // 1. RFC7591: クライアント登録
    const registerRes = await SELF.fetch("https://example.com/oauth/register", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ redirect_uris: ["https://client.example/callback"], client_name: "test-client" }),
    });
    expect(registerRes.status).toBe(201);
    const { client_id } = (await registerRes.json()) as { client_id: string };

    // 2. PKCE: verifier(43文字以上のbase64url)とS256 challengeを用意
    const verifier = "test-verifier-0123456789-0123456789-0123456789";
    const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier));
    const challenge = btoa(String.fromCharCode(...new Uint8Array(digest)))
      .replace(/\+/g, "-")
      .replace(/\//g, "_")
      .replace(/=+$/, "");

    // 3. 認可: 同意画面のPOST(正しいMCP_API_TOKEN)で認可コードが302で返る
    const authorizeForm = new URLSearchParams({
      response_type: "code",
      client_id,
      redirect_uri: "https://client.example/callback",
      code_challenge: challenge,
      code_challenge_method: "S256",
      state: "test-state",
      mcp_api_token: "test-mcp-token",
    });
    const authorizeRes = await SELF.fetch("https://example.com/oauth/authorize", {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: authorizeForm.toString(),
      redirect: "manual",
    });
    expect(authorizeRes.status).toBe(302);
    const location = new URL(authorizeRes.headers.get("location")!);
    expect(location.origin).toBe("https://client.example");
    expect(location.searchParams.get("state")).toBe("test-state");
    const code = location.searchParams.get("code")!;
    expect(code).toBeTruthy();

    // 4. トークン交換(PKCE verifier必須)
    const tokenRes = await SELF.fetch("https://example.com/oauth/token", {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "authorization_code",
        code,
        redirect_uri: "https://client.example/callback",
        client_id,
        code_verifier: verifier,
      }).toString(),
    });
    expect(tokenRes.status).toBe(200);
    expect(tokenRes.headers.get("cache-control")).toBe("no-store");
    const token = (await tokenRes.json()) as { access_token: string; refresh_token: string };

    // 5. 取得したアクセストークンで/mcpが叩ける
    const mcpRes = await SELF.fetch(MCP_URL, {
      method: "POST",
      headers: { authorization: `Bearer ${token.access_token}`, "content-type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "ping" }),
    });
    expect(mcpRes.status).toBe(200);

    // 6. 認可コードはワンタイム: 同じcodeの再利用は拒否される
    const replayRes = await SELF.fetch("https://example.com/oauth/token", {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "authorization_code",
        code,
        redirect_uri: "https://client.example/callback",
        client_id,
        code_verifier: verifier,
      }).toString(),
    });
    expect(replayRes.status).toBe(400);
  });

  it("間違ったMCP_API_TOKENでは認可コードが発行されない", async () => {
    const registerRes = await SELF.fetch("https://example.com/oauth/register", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ redirect_uris: ["https://client.example/callback"] }),
    });
    const { client_id } = (await registerRes.json()) as { client_id: string };

    const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode("another-verifier-value-for-this-test-case"));
    const challenge = btoa(String.fromCharCode(...new Uint8Array(digest)))
      .replace(/\+/g, "-")
      .replace(/\//g, "_")
      .replace(/=+$/, "");

    const res = await SELF.fetch("https://example.com/oauth/authorize", {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        response_type: "code",
        client_id,
        redirect_uri: "https://client.example/callback",
        code_challenge: challenge,
        code_challenge_method: "S256",
        mcp_api_token: "wrong-token",
      }).toString(),
      redirect: "manual",
    });
    // 302ではなく同意画面の再表示(200)になる
    expect(res.status).toBe(200);
    expect(await res.text()).toContain("トークンが一致しません");
  });

  it("RFC7636の形式に合わないcode_verifierは拒否される", async () => {
    const registerRes = await SELF.fetch("https://example.com/oauth/register", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ redirect_uris: ["https://client.example/callback"] }),
    });
    const { client_id } = (await registerRes.json()) as { client_id: string };
    // 短すぎるcode_verifier(43文字未満)はトークン交換前に弾かれる
    const res = await SELF.fetch("https://example.com/oauth/token", {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "authorization_code",
        code: "irrelevant",
        redirect_uri: "https://client.example/callback",
        client_id,
        code_verifier: "too-short",
      }).toString(),
    });
    expect(res.status).toBe(400);
    expect(((await res.json()) as { error_description: string }).error_description).toContain("RFC7636");
  });

  it("未登録のredirect_uriへはリダイレクトしない(オープンリダイレクト対策)", async () => {
    const registerRes = await SELF.fetch("https://example.com/oauth/register", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ redirect_uris: ["https://client.example/callback"] }),
    });
    const { client_id } = (await registerRes.json()) as { client_id: string };

    const res = await SELF.fetch(
      `https://example.com/oauth/authorize?response_type=code&client_id=${client_id}&redirect_uri=${encodeURIComponent("https://evil.example/steal")}`,
      { redirect: "manual" },
    );
    // 攻撃者URLへの302ではなく、エラーページを直接返す
    expect(res.status).toBe(400);
  });
});
