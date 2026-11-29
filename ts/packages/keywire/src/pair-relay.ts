import { create, toBinary } from "@bufbuild/protobuf";
import { checkPairOptions, limitsOf, MAX_BUFFERED, type PairOptions, pairPath } from "./conn.ts";
import { forwardPath } from "./forward.ts";
import { RelayHelloSchema } from "./gen/keywire/v1/relay_pb.ts";
import { type Bytes, generateKeypair } from "./noise/crypto.ts";
import { type PairResult, pullRoster } from "./pair.ts";
import { dialRelayPath } from "./relay.ts";
import { relayNetworkUrl } from "./relay-url.ts";
import { checkUrl } from "./urls.ts";
import { WsPath } from "./ws.ts";

// pairRelay pairs with the Node node (its 16-byte id) through the relay at
// url, which lets a device outside the Network reach only that Node's
// pairing. The relay session uses a key of its own, so the relay never
// learns the device's. Without a secret it knocks, for the Node's
// application to let the device in. As with pair, the connection carries
// only the roster pull and is closed before pairRelay returns.
export async function pairRelay(url: string, node: Bytes, opts: PairOptions): Promise<PairResult> {
  checkUrl(url);
  checkPairOptions(opts);
  if (node.length !== 16) throw new Error("keywire: node id must be 16 bytes");
  const limits = limitsOf(opts);
  const hello = toBinary(
    RelayHelloSchema,
    create(RelayHelloSchema, { pairNode: node, knock: !opts.secret }),
  );
  const { signal } = opts;
  const path = await WsPath.open(
    relayNetworkUrl(url, opts.network),
    MAX_BUFFERED,
    limits.handshakeTimeoutMs,
    signal,
  ).catch((e: unknown) => {
    throw signal?.aborted ? signal.reason : e;
  });
  const via = await dialRelayPath(
    path,
    {
      network: opts.network,
      keypair: await generateKeypair(),
      limits,
      ...(signal && { signal }),
    },
    () => hello,
    url,
  ).catch((e: unknown) => {
    throw signal?.aborted ? signal.reason : e;
  });
  try {
    const forwarded = await forwardPath(via, node, { limits, ...(signal && { signal }) }).catch(
      (e: unknown) => {
        throw signal?.aborted ? signal.reason : e;
      },
    );
    return await pullRoster(
      await pairPath(forwarded, opts, url),
      opts.network,
      opts.now,
      signal,
      opts.domain,
    );
  } finally {
    via.close();
  }
}
