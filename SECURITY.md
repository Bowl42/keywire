# Security

keywire is a transport library whose job is to keep traffic between a
Network's devices confidential and authenticated. Flaws in it matter, so
please report them privately.

## Reporting a vulnerability

Use GitHub's private vulnerability reporting: the **Security** tab of this
repository, then **Report a vulnerability**. Please do not open a public
issue for a suspected vulnerability.

Include what you can of:

- the affected component (Go or TypeScript; handshake, roster, pairing,
  relay, guests, state, …) and version or commit;
- what an attacker needs (a member device, a guest share, a position on the
  network, control of a relay) and what they gain;
- steps or a test that shows it.

You will get an acknowledgement, and we will work with you on a fix and on
when to disclose it.

## Scope

In scope: the protocol as specified in `spec/` and both implementations,
including the relays (`go/cmd/keywire-relay`, `@openvandra/keywire/relay-server`,
`ts/packages/relay-cloudflare`) and the optional modules.

Relays are untrusted for what devices say to each other: the streams they
forward are end-to-end encrypted between the devices, so a relay cannot
read or change them. A relay does see metadata and control data: which
devices of which Network connect and when, the sizes and timing of their
traffic, the roster credentials a device presents to be let in, and, if it
serves discovery, the listings Nodes give it. A relay reading or changing
end-to-end traffic, or admitting a device the roster does not, would be a
vulnerability; a relay refusing service, or learning that metadata, is not.

## Status

keywire has not had an independent security audit. The cryptography is
standard (Noise IK, XX and XXpsk3 over X25519, AES-256-GCM and
SHA-256; Ed25519 signatures), from established libraries, and the
specification, the test vectors shared by both implementations, and the
tests are public for review.
