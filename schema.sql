-- サンプルツール(notes)用の最小スキーマ。
-- 自分のドメインに合わせてテーブルとsrc/mcp-server.tsのツール実装を差し替える。
CREATE TABLE IF NOT EXISTS notes (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  text TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
