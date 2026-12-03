<p align="center">
  <img src="desktop/assets/app-icon.svg" alt="NoctweaveJS icon" width="112">
</p>

<a id="noctweavejs"></a>

<h1 align="center">NoctweaveJS</h1>

<p align="center"><strong>Encrypted messaging primitives for browser, Node, and desktop hosts.</strong></p>

<p align="center">
  <a href="#overview">Overview</a> ·
  <a href="#quick-start">Quick start</a> ·
  <a href="#features">Features</a> ·
  <a href="#security-and-privacy">Security</a> ·
  <a href="#documentation">Documentation</a>
</p>

## Overview

NoctweaveJS implements the Noctweave 1.0 protocol base in JavaScript. It
combines bounded relay access, post-quantum contact establishment, encrypted
local storage, and a browser client with an optional Electrobun desktop host.
Each relationship receives fresh cryptographic material; personas remain local
labels.

| Detail | At a glance |
| --- | --- |
| Platform | Browser · Node.js · Electrobun desktop |
| Built with | JavaScript · WebCrypto · liboqs WASM |
| License | [Apache-2.0; helper licenses apply](LICENSE) |

> **Status:** Protocol candidate. Call primitives are experimental; browser storage and desktop host guarantees differ.

<a id="clone-and-verify"></a>

## Quick start

Requires Node.js 22+ and Bun 1.4.5+. Run the browser client from a source checkout:

```sh
git clone https://github.com/luizwidmer/NoctweaveJS.git
cd NoctweaveJS
bun install --frozen-lockfile
npm run dev:client
```

Open the local address printed by the development server. Choose an explicit
storage profile, check an HTTPS relay you control, and create an encrypted local
persona. Direct messaging uses fresh v5 relationships. Existing v4 history is
available locally as a read-only archive. For the desktop wrapper, use
`bun run desktop:dev`. Hardware-key support also requires the
[native helper setup](INTEGRATION_GUIDE.md#hardware-security-key-unlock).

The optional Groups page uses a local Core companion. Interactive server runs
display a fresh token once in the terminal; enter it on the Groups page. The
token lasts only for that server process and is held in the browser tab's memory.
For non-interactive runs, supply a random 64-character lowercase hex token as
`NOCTWEAVE_GROUP_COMPANION_TOKEN` through a secret manager. The server refuses
to start without one. The app does not write this token to a file. Terminal
scrollback, shell history, and external logging remain under operator control.
If a prerelease `.local/group-companion/access-token` file exists, the server
refuses to start. The browser client similarly refuses plaintext preferences or
old IndexedDB anchors. These developer records are preserved for explicit
cleanup. Group names are session-only; backgrounding the Groups tab clears its
ordinary token, messages, and drafts. A pending one-use Welcome remains in the
tab until explicitly cleared or the page closes, because a committed admission cannot
recreate it. The current one-use admission exchange still
uses private temporary request/Welcome files while the Core CLI requires file
arguments; a process crash can leave those files behind.

`bun.lock` is the reproducible dependency source used by CI. An `npm install`
checkout is a development alternative.

<a id="screenshots"></a>

<a id="client-workspace"></a>

<a id="encrypted-persona-setup"></a>

## Features

| Surface | What it provides |
| --- | --- |
| Relay client | Exact HTTP/WebSocket envelopes, bounded responses, and capability discovery. |
| Pairwise messaging | Fresh relationship authority, encrypted events, durable retry, and cursor sync. |
| Encrypted storage | Wrappers for local stores, a separately managed key, and explicit host authority. |
| Client workspace | Persona setup, pairing, conversations, and local vault controls. |
| Noctweb site data | Bounded origin-scoped document operations for hosted sites. |
| Experimental calls | ML-KEM call setup and encrypted frames for an application-supplied media transport. |

![NoctweaveJS client workspace](docs/screenshots/client-overview.png)

<details>
<summary>View encrypted persona setup</summary>

![NoctweaveJS encrypted persona setup](docs/screenshots/persona-setup.png)

</details>

<a id="transport-and-security-boundaries"></a>

## Security and privacy

The first-run workspace requires an explicit storage/security profile
acknowledgment, a relay connectivity check, and then creates the encrypted
local persona. Plain browsers seal their atomic IndexedDB anchors and state
envelopes with AES-256-GCM and use keyed opaque record IDs. The non-extractable
WebCrypto keys also live in that browser profile, so this remains a
best-effort, rollbackable profile; ordinary browser storage has no hardware
rollback resistance and is not equivalent to the hardened Electrobun host
anchor. Missing or wrong keys fail closed without replacing the ciphertext.
There is no silent storage fallback. The web client locks and clears its
decrypted conversation view when the tab goes into the background.

Electrobun uses durable host anchors backed by macOS Keychain, Linux Secret
Service, or Windows Credential Manager. If the platform backend is unavailable,
onboarding exposes the limitation and keeps persona creation disabled.

- Browser clients support explicit HTTP(S) and WebSocket(S) relay endpoints.
- Raw TCP endpoints fail explicitly in the browser client.
- Request and response byte ceilings are enforced before unbounded allocation.
- HTTP redirects, ambient credentials, referrers, and caching are disabled.
- Relay errors are classified without echoing response bodies or bearer data.
- Opaque route authority proofs are verified locally before submission.
- Route responses are exact-field decoded and bound to the initiating request.
- Endpoint manifests advertise exact module and application-content major-version
  capabilities; two-field manifests without `contentTypes` are invalid.
- Direct v5 uses fresh generation 2 relationships with explicit ML-KEM-1024
  and ML-DSA-87. The SDK retains Direct v4 wire decoding and verification
  for archived relationships.

Noctweave relays route and retain ciphertext. They are not plaintext processors,
key escrow services, identity providers, or required notification providers.

## Development

```sh
bun install --frozen-lockfile --ignore-scripts
npm run desktop:prepare
npm test
npm run desktop:test
npm run typecheck:desktop
```

The desktop host pins Electrobun 2.0.8, which packages Bun 1.4.4 for its main
process. Source tooling requires Bun 1.4.5 or newer, and CI uses Bun 1.4.5.
Desktop prepare, build, dev, and watch commands check the host version before
starting Electrobun.
`desktop:prepare` verifies the paired build tools in an owner-only
`.local/hutch-store` on macOS and Linux, or `%LOCALAPPDATA%/NoctweaveJS/hutch-store`
on Windows, and projects the SDK into the ignored `.hutch/devkit` directory.
On Unix, a cache path accessible to other users or replaced by a symlink fails
before the toolchain starts. Windows uses the current user's LocalAppData ACL;
keep that profile directory private. TypeScript 7 clears the SDK's inherited
legacy `baseUrl` while retaining its SDK aliases. Run `npm run desktop:build`
for checked stable archives and installers. With those tools already prepared,
`DASH_RELEASE_OFFLINE=1 npm run desktop:build` requires cached tools. Artifact
checks need `tar` with Zstd support. Existing macOS signing/notarization settings
remain disabled; these local packages are not notarized distribution builds.

The loopback development server serves only browser runtime assets. Private
companion state, checkout metadata, host scripts, and symlink targets are not
public files. Group admission links must match the group selected in the UI
before the companion invokes the CLI.

The checked-in liboqs WASM artifact is the reference post-quantum runtime.
Build it with Emscripten 7.0.1 at compiler revision
`ac0578743420bcbe9a4f77d0b6599c25f8d43702` and the pinned liboqs 0.16.0
checkout. The official SDK uses build revision
`9146b21a8350e85c9934cf570f7a6ceb7470623b`. [SDK release and archive hashes](https://github.com/emscripten-core/emsdk/commit/a7c808831a666cc903fedb906c171a718cd97341)

```sh
git clone https://github.com/open-quantum-safe/liboqs.git vendor/liboqs
git -C vendor/liboqs checkout 5a1a854b0dc9f2141bdc771c555ee60c37950183
npm run build:oqs-wasm
```

Set `NOCTWEAVE_LIBOQS_DIR` when the pinned liboqs checkout lives elsewhere.

Verify the checked-in loader and module with `shasum -a 256`.

```text
9608fb1bdd935d662b560a6acbb515e6acd9177b690dae16555d21f2014d4a39  wasm/dist/noctweave_oqs.js
c9133bbbf1e8974f47182e28811728de1995d2cd95af368b0678f899599081b4  wasm/dist/noctweave_oqs.wasm
```

The WASM adapter defaults to ML-KEM-768 and ML-DSA-65 for existing Noctweave
protocol flows. For integrations that explicitly select ML-KEM-1024 and
ML-DSA-87, call `NoctweaveOQSWasmAdapter.fromFactoryForProfile(oqsFactory,
"ML-KEM-1024/ML-DSA-87")`. Each WASM instance uses one profile for its lifetime.

<a id="related-repositories"></a>

## Documentation

| Read | For |
| --- | --- |
| [Hardware security-key unlock](INTEGRATION_GUIDE.md#hardware-security-key-unlock) | Integration requirements and worked examples |
| [Experimental calls](INTEGRATION_GUIDE.md#experimental-calls) | Integration requirements and worked examples |
| [Relay client](INTEGRATION_GUIDE.md#relay-client) | Integration requirements and worked examples |
| [Noctweb site data](INTEGRATION_GUIDE.md#noctweb-site-data) | Integration requirements and worked examples |
| [Pairwise contact establishment](INTEGRATION_GUIDE.md#pairwise-contact-establishment) | Integration requirements and worked examples |
| [Direct v5 bootstrap preview](INTEGRATION_GUIDE.md#direct-v5-bootstrap-preview) | Generation 2 relationship handshake with ML-KEM-1024 and ML-DSA-87 |
| [Durable pairwise messaging](INTEGRATION_GUIDE.md#durable-pairwise-messaging) | Integration requirements and worked examples |
| [Storage](INTEGRATION_GUIDE.md#storage) | Integration requirements and worked examples |

- [Noctweave](https://github.com/luizwidmer/Noctweave) — protocol specification, Swift core, CLI, and relay server
- [Noctweave protocol documentation](https://github.com/luizwidmer/Noctweave/tree/main/NoctweaveDocumentation)

<details>
<summary>Links from earlier README versions</summary>

<a id="hardware-security-key-unlock"></a>

**Hardware security-key unlock:** [Open the integration guide](INTEGRATION_GUIDE.md#hardware-security-key-unlock).

<a id="experimental-calls"></a>

**Experimental calls:** [Open the integration guide](INTEGRATION_GUIDE.md#experimental-calls).

<a id="relay-client"></a>

**Relay client:** [Open the integration guide](INTEGRATION_GUIDE.md#relay-client).

<a id="noctweb-site-data"></a>

**Noctweb site data:** [Open the integration guide](INTEGRATION_GUIDE.md#noctweb-site-data).

<a id="pairwise-contact-establishment"></a>

**Pairwise contact establishment:** [Open the integration guide](INTEGRATION_GUIDE.md#pairwise-contact-establishment).

<a id="durable-pairwise-messaging"></a>

**Durable pairwise messaging:** [Open the integration guide](INTEGRATION_GUIDE.md#durable-pairwise-messaging).

<a id="storage"></a>

**Storage:** [Open the integration guide](INTEGRATION_GUIDE.md#storage).

</details>

## License

The main project is licensed under Apache-2.0. Browser examples under
`examples/` are MIT licensed. Shared protocol test vectors under
`test/fixtures/protocol/` retain their CC-BY-SA-4.0 notice. See the nearest
`LICENSE` file and [NOTICE](NOTICE).
