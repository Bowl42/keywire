// keywire/dial: one connection to one device over one path, without a
// Client: directly at a URL, through a Node, or through a relay. A
// connection made so runs no roster sync and no extensions, and is not
// moved to a better path; applications reach devices by key with Client.
// This is for what needs a path of its own choosing, such as a relay's
// tests.
export { type Conn, type DialOptions, dial } from "../conn.ts";
export { dialVia, dialViaRelay } from "../forward.ts";
export { dialRelay, type RelayOptions } from "../relay.ts";
