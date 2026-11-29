# Working on keywire

keywire is a general-purpose transport library: device identity, signed
membership, pairing, Noise channels, path selection (LAN, direct, WebRTC,
relay) and stream multiplexing, in Go and TypeScript with shared interop
vectors. It knows nothing about any application built on it.

- English throughout: code, comments, docs, commit messages.
- Generic only: never name a product or project that uses keywire, in code,
  tests, docs or commit messages. Applications pass their own identifiers
  (domain separators, channel labels); none are hard-coded here.
- Every buffer and queue is bounded; limits are fixed before allocation.
- Commit messages end with `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`.
