import { defineWorkersConfig } from "@cloudflare/vitest-pool-workers/config";

// 実D1(miniflare)相手にSELF.fetch経由でMCPサーバーを検証する統合テスト設定。
export default defineWorkersConfig({
  test: {
    include: ["src/**/*.workers.test.ts"],
    poolOptions: {
      workers: {
        wrangler: { configPath: "./wrangler.jsonc" },
        // リモートバインディング(実Cloudflareへのプロキシ)を無効化する。有効(既定)だと
        // テスト起動時にwranglerログインを要求され、CI・未認証環境で落ちるため。
        remoteBindings: false,
        // テスト環境限定でMCP_API_TOKENを注入する(本番はwrangler secretで別途設定)。
        miniflare: { bindings: { MCP_API_TOKEN: "test-mcp-token" } },
      },
    },
  },
});
