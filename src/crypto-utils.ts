// 共有シークレット認証(mcp-server.ts, oauth.ts)で使い回す小さな暗号ヘルパー。
// タイミング攻撃を避けるため、シークレットはSHA-256でハッシュ化してから定数時間比較する。

export async function sha256(text: string): Promise<Uint8Array> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
  return new Uint8Array(digest);
}

export function timingSafeEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.byteLength !== b.byteLength) return false;
  let diff = 0;
  for (let i = 0; i < a.byteLength; i++) {
    diff |= (a[i] ?? 0) ^ (b[i] ?? 0);
  }
  return diff === 0;
}
