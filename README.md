# Rizzbase for React Native

**Build without limits. Own what you build.**

The database that never phones home.

Your database. Your device. Your keys.

Simple React Native SDK for Rizzbase. One encrypted `.rizz` file on
the phone. No server. No account. Records stay sealed on the device
and open only with the passphrase. Built for offline first apps
where the records are money records: sales, stock, savings and
field data that must survive bad network.

## Status

Version 0.1.1 patch release prepared. The core is pure TypeScript
and fully tested in Node, including the V1 conformance vector byte
exact and cross opening a file with the Ruby SDK.

Android device proof passed on 22 December 2026. A development
build carrying this patch ran on a real Android device, Android
version 37, and passed all 8 proof steps: create sealed file,
insert sale and stock records, reopen and read back, update and
delete persisted, wrong passphrase rejected, tampered file
rejected, no plaintext visible in the file, and persistence
across a full app restart. iOS proof remains open.

Honest limit: the published 0.1.0 package is defective. Its npm
tarball shipped without the dist folder, Metro could not resolve
its subpath export, and its adapter loaded peers with a dynamic
require Metro cannot bundle. The device proof used a local build
with these fixes. Do not build a real app on 0.1.0. Use 0.1.1
once it is published to npm.

## Install

Once 0.1.1 is published:

```sh
npm install rizzbase-react-native
npm install react-native-quick-crypto react-native-fs
```

Until then, install from GitHub:

```sh
npm install github:Rizzbase/react-native
npm install react-native-quick-crypto react-native-fs
```

Plain truth about Expo: this package needs native modules, so it
needs a development build or a bare React Native app. It does not
run in Expo Go, because Expo Go cannot load custom native code.
Android is the first target. iOS follows after Android proof.

## Use

Offline sales records, Key POS style. One shop, one device file,
sales saved with no signal, reopened with the passphrase.

```ts
import { Rizzbase } from "rizzbase-react-native";
import { documentDirectory, reactNativeAdapter } from "rizzbase-react-native/react-native";

const adapter = reactNativeAdapter();
const path = `${documentDirectory()}/keypos.rizz`;

// First run. Create the sealed shop file.
const db = await Rizzbase.create(path, {
  passphrase: userPassphrase,
  name: "Key POS",
  adapter,
});
const sales = await db.createLobby("sales");
await db.insert(sales, "sale-1", {
  total: 2500,
  currency: "TZS",
  items: [{ name: "Rice 5kg", qty: 1 }],
  soldAt: new Date().toISOString(),
});
await db.save();

// Later runs. Open the same file with the same passphrase.
const reopened = await Rizzbase.open(path, { passphrase: userPassphrase, adapter });
const lobbies = await reopened.listLobbies();
const allSales = await reopened.list(lobbies[0].id);
```

Get the passphrase from your own secure input flow. Never hardcode
it in a shipped app, log it, or commit it.

## API

- `Rizzbase.create(path, { passphrase, name, adapter })` creates a new project file. It fails if the file exists.
- `Rizzbase.open(path, { passphrase, adapter })` opens an existing project file.
- `db.createLobby(name)` creates a named collection and returns its id.
- `db.listLobbies()` and `db.deleteLobby(id)`.
- `db.insert(lobby, id, data)` inserts a JSON document. It fails if the id exists.
- `db.put(lobby, id, data)` inserts or replaces a document.
- `db.get(lobby, id)`, `db.list(lobby)`, `db.delete(lobby, id)`.
- `db.save()` writes the encrypted file back to storage.

Every method returns a promise. Documents are any JSON value.
Changes live in memory until you call `save`.

Errors are exported classes: `InvalidArgument`, `NotFound`,
`AlreadyExists`, `AuthenticationFailed`, `InvalidFormat` and
`UnsupportedSync`. All of them extend `RizzbaseError`.

## Format

This package reads and writes the Rizzbase V1 file format directly,
exactly as the Go engine and the Node, Python, Go, Rust and Ruby
SDKs. Brainrot text encoding, AES 256 GCM, PBKDF2 HMAC SHA256 with
600000 iterations, header as additional authenticated data. Files
written here open in the other SDKs, and the reverse holds for V1
projects without a sync extension. The conformance vector from the
main repository is covered by a test in this package.

## Honest limits

This is the simple version, on purpose.

- V1 format only. No V2 paged projects.
- No cloud, no sync, no realtime. A project with a sync extension is rejected instead of silently discarding sync data.
- No query builder. `list` returns every document in a lobby, ordered by id.
- Whole file in memory. Encoded file limit is 64 MiB.
- One writer at a time. There is no file lock or multi writer safety. Do not open the same file from two places and save from both.
- No passphrase recovery and no key rotation. Lose the passphrase, lose the data. Wrong passphrase and damaged file look the same, by design.
- Brainrot encoding adds no secrecy. The encryption is the protection.
- Android adapter device tested in a proof build on 22 December 2026, all 8 steps passed including restart. iOS not tested yet. Development build required, Expo Go does not work.

## Development

```sh
npm install
npm test
npm run typecheck
```

Tests run in Node against the Node adapter and prove create,
insert, save, reopen, get, list, delete, wrong passphrase failure,
tamper failure, the conformance vector byte exact, and cross
opening with the Ruby SDK when Ruby is present.

## License

MIT. Site: https://rizzbase.tech

 --- [Website](https://www.rizzbase.tech) · [SDKs](https://www.rizzbase.tech/sdks/) · [Tools](https://www.rizzbase.tech/tools/) · [Electron store guide](https://www.rizzbase.tech/electron-store/)
