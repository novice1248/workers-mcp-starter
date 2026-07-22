import type { Env } from "./env";

declare module "cloudflare:test" {
  // cloudflare:testの`env`にこのWorkerのバインディング型を与える
  interface ProvidedEnv extends Env {}
}
