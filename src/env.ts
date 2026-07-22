export interface Env {
  DB: D1Database;

  // リモートMCPサーバー(`POST /mcp`)の共有シークレット。MCPクライアント(Claude Code等)が
  // `Authorization: Bearer <値>` で提示する。未設定なら/mcpは常に401(=エンドポイント無効)。
  // `wrangler secret put MCP_API_TOKEN` で設定する。
  MCP_API_TOKEN?: string;

  // OAuth 2.1対応(claude.aiカスタムコネクタ用)の状態保存KV。認可コード・アクセス/リフレッシュ
  // トークン・登録クライアントを保存する。未設定ならOAuth関連エンドポイントは静かに404を返し、
  // Bearer認証のみのサーバーとして動く。
  MCP_OAUTH_KV?: KVNamespace;
}
