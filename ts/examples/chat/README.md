# Chat, joining from TypeScript

Joins a chat that [`go/examples/chat`](../../../go/examples/chat/) hosts:
directly if the host's address answers, else through the relay the host
registered at.

```sh
cd ts && pnpm install && pnpm build
cd examples/chat
pnpm start <invite> [name]
```

Run the host with a relay so that this works across networks, for example
with a relay deployed from [`deploy/relay`](../../../deploy/relay/):

```sh
go run ./examples/chat host -relay wss://relay.example.com/
```
