import { type Env, RelayNetwork as Network } from "../src/index.ts";

export { default } from "../src/index.ts";

// The tagged peer needs the public key before it can construct a binding.
export class RelayNetwork extends Network {
  constructor(ctx: DurableObjectState, env: Env & { PAIR: string }) {
    super(ctx, env);
    ctx.blockConcurrencyWhile(async () => {
      const pair = JSON.parse(env.PAIR);
      const bytes = (s: string) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
      await ctx.storage.put("keypair", {
        pkcs8: bytes(pair.pkcs8),
        publicKey: bytes(pair.publicKey),
      });
    });
  }
}
