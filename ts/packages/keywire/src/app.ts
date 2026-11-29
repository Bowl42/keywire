// MAX_APP bounds an application identifier, in bytes.
export const MAX_APP = 64;

// validApp says whether app may identify an application: 1 to MAX_APP bytes
// of lowercase ASCII letters, digits, ".", "-" and "_", as in "chat" or
// "com.example.chat".
//
// Every handshake between devices binds the application identifier, so
// devices of different applications never complete one, even on the same
// Network keys. Relays carry no application identifier and serve any.
export function validApp(app: string): boolean {
  return /^[a-z0-9._-]{1,64}$/.test(app);
}
