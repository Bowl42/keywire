# keywire

End-to-end encrypted transport between your own devices, for browsers and
Node: pairing, Noise channels, direct paths and relays. It speaks the same
protocol as the Go implementation, `github.com/openvandra/keywire/go`.

```ts
import { Client, generateKeypair, pair, Roster } from "@openvandra/keywire";

const keypair = await generateKeypair();
// Pairing gives the roster: who is admitted, and where each Node is.
const { records } = await pair("wss://device.example/", {
  app: "example.chat",
  network,
  keypair,
  remote,
  secret,
  name: "Laptop",
  onCode: (code) => console.log("compare", code),
});
const client = new Client({
  app: "example.chat",
  network,
  keypair,
  roster: Roster.open(network, records, Date.now()),
  saveRoster: (records) => save(records),
});
// An address learned outside the roster, such as where it paired, helps.
await client.connect("wss://device.example/", remote);
// Devices are reached by key: a Node at its endpoints, through other
// Nodes or its relays; a member through the Nodes that hold it.
const stream = await client.openStream(remote);
const { peer, stream: incoming } = await client.acceptStream();
```

The Client keeps connected to the Network's Nodes, which makes this device
reachable; `passive: true` connects only on demand instead, as for a device
saving battery. `keywire/dial` makes a single connection over a path of
your choosing, for tools and relay tests.

`keywire/state`, optional and bundled only if imported, keeps shared
collections every device of the Network holds in step over the Client's
connections, and is a client of the collections, logs, commands and blobs
its Nodes serve. Its limits are yours; devices of a Network should share
them:

```ts
import { indexedDBStore, State } from "@openvandra/keywire/state";

const state = await State.open({
  store: indexedDBStore("state"),
  collections: [
    {
      name: "settings",
      participants: "admitted",
      limits: { maxValue: 256 << 10, maxBytes: 4 << 20 },
    },
  ],
});
const client = new Client({ app, network, keypair, roster, extensions: [state.extension()] });
await state.update((tx) => tx.put("settings", "theme", new TextEncoder().encode("dark")));
state.watch("settings", () => render([...state.rows("settings")]));
```

`keywire/nodekit` pairs a device and keeps it, in IndexedDB or a store of
your own, with the roster it holds; runs a Client as that device, which
keeps the roster in the store as it syncs; and tells of its standing:

```ts
import { indexedDBDeviceStore, KeptDevice, pairDevice } from "@openvandra/keywire/nodekit";

const store = indexedDBDeviceStore();
const device =
  (await KeptDevice.open(store)) ??
  (await pairDevice(
    { network, node: remote, url, secret },
    { app: "example.chat", name: "Laptop", store },
  ));
const client = device.client({ app: "example.chat" });
device.watch(async ({ standing, lapsing }) => {
  if (standing !== "ok") await device.forget();
  else if (lapsing) warn("not renewed: connect to a Node soon");
});
```

Its Nodes renew the grant of a device in use; the Client keeps connected
to them unless `passive`.

See https://github.com/openvandra/keywire for the protocol and examples.

License: MIT

Streams can be compressed. The codec is a separate entry point, so a bundle
that does not use it carries none of it; a stream asks for compression
when it is opened, and is compressed where both devices support it:

```ts
import { deflate } from "@openvandra/keywire/compress";

const client = new Client({ ...options, compression: deflate });
const stream = await client.openStream(remote, undefined, { compress: true });
stream.setWriteCompression(false); // a secret goes plain, out of the context
```

`compressionMode` (on `Client`, `dial`, `pair`, `acceptPath` and guest
dialing) chooses what this device compresses of what it sends: `"auto"` by
default, `"off"` for none, `"force"` for all a stream asks for. `"off"`
opens streams uncompressed and writes plain on compressed streams a peer
opens; it does not stop this device decoding. A connection in TypeScript
never counts as end-to-end loopback (a WebSocket does not tell its socket),
so `"auto"` compresses as `"force"` does; an application that knows it runs
on the same host as its Node passes `"off"`, where compressing costs more
time than it saves.

The codec encodes and decodes with zlib-rs built to WebAssembly, inline in
`keywire/compress`, where WebAssembly runs; a page whose
Content-Security-Policy does not allow `'wasm-unsafe-eval'`, or a runtime
without WebAssembly, gets keywire's own JavaScript encoder and decoder
instead, slower, on the same wire.
