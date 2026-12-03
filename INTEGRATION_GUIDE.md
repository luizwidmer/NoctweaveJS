# NoctweaveJS integration guide

[← Project overview](README.md)

Examples and commands use the repository root as their working directory.
The [security overview](README.md#security-and-privacy) describes the host,
storage, and transport requirements that apply throughout this guide.

[Hardware security-key unlock](#hardware-security-key-unlock) · [Experimental calls](#experimental-calls) · [Relay client](#relay-client) · [Noctweb site data](#noctweb-site-data) · [Pairwise contact establishment](#pairwise-contact-establishment) · [Durable pairwise messaging](#durable-pairwise-messaging) · [Storage](#storage)

## Hardware security-key unlock

In the client **Settings → Security keys**, confirm the current vault passphrase, name the key, and choose **Register key**. A compatible FIDO2 authenticator must support user verification and the PRF extension (or CTAP2 `hmac-secret` through the native SDK). Enrollment creates the credential and verifies a fresh assertion before storing an authenticated, encrypted passphrase wrapper. Up to eight keys can be registered. The hardware-key PIN is entered only in the desktop app; a browser presents its own trusted WebAuthn prompt.

Ordinary key unlock retains the vault passphrase as an explicit recovery method. On macOS desktop, **Keep key connected** additionally requires a registered USB key throughout the unlocked session. Enabling or disabling it requires the passphrase and a fresh key assertion. While it is enabled, the vault rejects passphrase-only unlock. Removal or a failed connection monitor locks the vault; reinsertion requires a new key verification. Add spare keys before enabling this option, or authenticate and disable it before changing the active key.

**Settings → Security keys → Lock-screen privacy** can hide the security-key controls on the waiting screen. The waiting passphrase form disappears and clears its input when the key flow starts; cancellation or key removal restores it. Older hidden-passphrase preferences no longer conceal the waiting form. Confirm the current vault passphrase and choose **Save lock-screen privacy**; an active connection requirement also needs a fresh key assertion. There is no hidden-method menu or icon action. On macOS desktop, connecting a USB key starts its normal authentication flow while the app is active and locked. Cancelling does not repeatedly prompt for the same attachment. In a browser, choose the ordinary **Unlock** action with the passphrase field empty to start WebAuthn; browsers do not expose passive USB attachment discovery here. Unlock errors are neutral. Visibility preferences never change encryption, passphrase recovery policy, or the optional connection requirement. OS/browser authentication prompts may identify the method once its ceremony starts.

The native Apple client's duress action plans are not part of this JavaScript vault. This vault remains passphrase encrypted: deleting a cached key would not make retained ciphertext unrecoverable because the passphrase can derive that key again.

This option controls app access. The existing vault is still passphrase encrypted, and this feature is not tamper-resistant licensing against someone who controls the host or modifies the app. Browsers, NFC, Linux desktop, and Windows desktop do not expose continuous presence in this implementation. Browser PRF support depends on both the browser and the authenticator; unsupported combinations report an error instead of falling back silently. Browser and desktop credentials have different RP scopes and must be enrolled separately.

The macOS build bundles `NoctweaveSecurityKeyBridge`, built from `../NoctweaveSecurityKeys` in the parent Noctweave checkout. Alternatively, set `NOCTWEAVE_SECURITY_KEYS_PACKAGE` to that package's absolute path. A full Xcode installation with Swift 6.1 or later is required. The package includes the official YubiKit Swift 1.5.0 library source and a documented read-only USB attachment accessor. The bridge handles local FIDO unlock and attachment presence.

NoctweaveJS remains Apache-2.0 licensed. The separately bundled helper is AGPL-3.0-or-later and includes YubiKit's Apache-2.0 license and notices. Distributions must also provide the corresponding helper source as required by its license. No key credential or unlock operation changes Noctweave protocol identities or messaging encryption.

## Experimental one-to-one calls

Enable Call v2 after wiring capture, playback and a media transport. Both peers
advertise `nw.call@2` and `org.noctweave.call/signal:2.0` on an authenticated
Direct v5 relationship. Use the WASM adapter's `ML-KEM-1024/ML-DSA-87` profile
and WebCrypto for SHA-384, HKDF-SHA-384, and AES-256-GCM.

```js
const local = enableCallV2(createProtocolCapabilityManifest());
if (!supportsCallV2(local) || !supportsCallV2(peerManifest)) {
  throw new Error("Both peers must support Call v2");
}

const initiatorRole = "initiator";
const pqc = await NoctweaveOQSWasmAdapter.fromFactoryForProfile(createOQSWasm, "ML-KEM-1024/ML-DSA-87");
const crypto = new NoctweaveCryptoSuite({ pqc });
const pending = await createPendingCallOfferV2({
  crypto,
  relationshipBinding: await directState.callRelationshipBinding(initiatorRole),
  tracks: [{
    trackID: 1,
    mediaKind: "audio",
    direction: "sendReceive",
    codecs: [callCodecV2.opus]
  }],
  candidates: [transportCandidate]
});

const offer = await directState.sealCallSignal(pending.offerSignal, initiatorRole);
```

Commit the returned `offer.state` and `offer.wire` before sending the wire.
The peer calls `openCallSignal` on its own session, selects parameters with
`answerCallOfferV2`, and seals the answer on the state returned by opening the
offer. The caller opens the answer and passes it to `acceptCallAnswerV2`.
Either Direct v5 role may place a call.

`CallMediaSenderV2` and `CallMediaReceiverV2` protect encoded codec bytes in
fixed buckets with directional epoch keys and replay windows. Media adapters
can carry those bytes over WebRTC, datagrams, or WebSockets.

Both SDKs consume `call_v2.json` for canonical KDF and media conformance.
See the [Call v2 protocol specification](https://github.com/luizwidmer/Noctweave/blob/main/NoctweaveDocumentation/call_protocol_v2.md).

## Relay client

Every relay operation uses one exact correlated envelope:

```text
request:  requestID, module, version, method, body, authToken
response: requestID, module, version, method, status, body, error
```

There is no alternate health endpoint, tagged legacy body, or uncorrelated
response form. Relationship delivery uses opaque-route v2:

- `createOpaqueRoute`
- `renewOpaqueRoute`
- `teardownOpaqueRoute`
- `enqueueOpaqueRoute`
- `syncOpaqueRoute`
- `commitOpaqueRoute`

One-use contact rendezvous uses the separate identity-blind
`nw.rendezvous-transport@2` surface:

- `registerRendezvousTransportV2`
- `appendRendezvousTransportV2`
- `syncRendezvousTransportV2`
- `deleteRendezvousTransportV2`

An operator may also expose the default-off `nw.pairing-lobby@1` shortcut:

- `acquirePairingLobbyV1`
- `listPairingLobbyV1`
- `releasePairingLobbyV1`

`PairingLobbyHostSessionV1` and `PairingLobbyRequesterSessionV1` generate fresh
ML-DSA/ML-KEM authorities, signed two-minute announcements, disposable
realtime routes, and encrypted approval responses. The browser shell exposes
**Be visible** and **Find people**, then feeds an accepted one-use link into
the unchanged rendezvous flow. Compare the displayed badge in person; it is a
short human check, not a relay identity. Listings contain no persona label and
the relay never receives the plaintext invitation.

Encrypted attachment storage uses the exact `nw.blobs@1` request builders:

- `relayRequests.uploadAttachment`
- `relayRequests.fetchAttachment`

An upload requires a base64-encoded 32-byte `idempotencyKey`. Keep the complete
request unchanged for retries. While the relay retains an
`(attachmentId, chunkIndex)` coordinate, the same key and canonical body
returns the original chunk without refreshing TTL or rewriting blob storage;
any key, payload, or requested-TTL change is a non-retryable conflict. Use a
fresh attachment UUID for replacement content. The payload must already be
end-to-end encrypted; the relay request never carries plaintext or its content
key.

Noctweave Net content hosting uses the typed `nw.net-host@1` client:

```js
const hosted = await relay.putNetHostObject({
  payload: signedCapsuleBytes,
  ttlSeconds: 86_400
}, {
  expectedHostSigningPublicKey
});

const fetched = await relay.getNetHostObject(hosted.objectID, {
  expectedHostSigningPublicKey
});
const present = await relay.hasNetHostObject(hosted.objectID);

await relay.releaseNetHostObject({
  objectID: hosted.objectID,
  releaseCapability: hosted.releaseCapability
});
```

The client derives the lowercase SHA-256 object ID from the exact bytes,
generates a 32-byte release capability and idempotency key, verifies the
returned content address and byte count, and verifies the V2 ML-DSA-87
hosting receipt with the bundled liboqs WASM verifier. Pass the independent
2,592-byte key from the selected relay's verified identity as
`expectedHostSigningPublicKey` to authenticate the host that issued the
receipt. Serve the bundled JavaScript and WASM assets together when using
the client in a browser. The default bounded request budget carries the full 1 MiB
host-object profile after base64 and JSON expansion. Preserve
`releaseCapability` in protected
publisher state; the relay receives only its domain-separated digest until a
release request. A hosting receipt means **stored by this relay until the
stated bound**, not publisher identity, site safety, consensus finality, or
continued availability.

## Noctweb site data

`nw.noctweb-data@2` gives verified sites a bounded document database. Operators
provision a fresh site-data publisher key and fixed collection schema.

```js
import {
  NoctwebDataAccountAuthorityV2,
  NoctwebDataPageCapabilityV2,
  NoctwebDataPublisherAuthorityV2,
  NoctweaveCryptoSuite,
  NoctweaveOQSWasmAdapter,
  NoctweaveRelayClient
} from "@noctweave/js-client";

const pqc = await NoctweaveOQSWasmAdapter.fromFactoryForProfile(
  bundledLiboqsFactory,
  "ML-KEM-1024/ML-DSA-87"
);
const crypto = new NoctweaveCryptoSuite({ pqc });
const provisioningRelay = new NoctweaveRelayClient("https://relay.example", {
  crypto,
  authToken: operatorSuppliedPublisherPassword
});
const collections = [
  { name: "catalog", readPolicy: "public", writePolicy: "publisher" },
  { name: "carts", readPolicy: "owner", writePolicy: "owner" }
];
const publisher = await NoctwebDataPublisherAuthorityV2.generate({
  crypto,
  relaySuffix: ".atelier",
  siteLabel: "shop"
});
const database = await provisioningRelay.createNoctwebDatabase(
  await publisher.createDatabaseRequest(collections)
);

const account = await NoctwebDataAccountAuthorityV2.generate({
  crypto,
  databaseID: database.databaseID
});
await provisioningRelay.registerNoctwebAccount(
  await account.registrationRequest()
);
const relay = new NoctweaveRelayClient("https://relay.example", { crypto });
const encryptionKey = crypto.randomBytes(32); // persist separately from relay state
const data = await NoctwebDataPageCapabilityV2.create({
  relay,
  account,
  origin: publisher.origin,
  encryptionKey,
  collections
});
await data.put("carts", "active", { sku: "tea", quantity: 2 });
```

Both authorities sign with ML-DSA-87. SHA-384 derives the publisher ID,
database ID, account ID, and the key identifier bound into each AES-256-GCM
payload. Use fresh v2 publisher and account credentials for new databases.
The browser host persists account key pairs in encrypted, rollback-aware
state and injects only the origin-bound `window.noctweb.data` capability.
Publisher tooling can export its v2 key pair for the same protected storage.
The relay's default-off database creation and account registration require
the publisher/access password. The capability checks each returned revision
against its publisher or account signature before decryption.
For public collections, `get` and `list` accept `ownerScope: "account"` for
publisher-written records targeted to the current page account or
`ownerScope: "global"` for the unowned namespace. The default remains global
for publisher-only collections and account-scoped for visitor-writable ones;
the page capability never permits an arbitrary account identifier.
Call `destroy()` on each injected page data capability when its document is
revoked or navigated away; this overwrites the capability's copied payload key
and permanently disables that object. Relay timestamps are observations only,
not author-signed freshness evidence.
Use `npm run smoke:noctweb-data -- https://relay.example .atelier` for a live
publisher/account CRUD check after setting `NOCTWEAVE_RELAY_AUTH_TOKEN`.
Exact policies, limits, and metadata exposure are documented in the
[service specification](https://github.com/luizwidmer/Noctweave/blob/main/NoctweaveDocumentation/noctweb_data_service_v2.md).

Route creation returns relay-authoritative state. Enqueue accepts independently
padded, end-to-end encrypted packets. Every synchronized packet carries a
monotonic sequence plus previous/current record digests, and every batch binds
its start, continuation, high watermark, and retention floor. The client
recomputes that chain and rejects omissions, reordering, substitution, and
cursor regression before commit. `LocalOpaqueReceiveRouteV2` persists the
opaque cursor together with `committedSequence` and `committedRecordDigest`;
the initial values are zero and cannot be inferred from a global identity.

`NoctweaveWebClient.syncOpaqueRoute(localReceiveRoute)` is the state-aware
entry point. Commit requires a real application persistence transaction:

```js
const synced = await client.syncOpaqueRoute(localReceiveRoute);
const committed = await client.commitOpaqueRoute({
  localReceiveRoute,
  batch: synced.batch,
  persistLocalState: async ({ localReceiveRoute: candidate, batch }) => {
    // Atomically store `candidate`, its reassembly snapshot, and every local
    // effect derived from `batch` as one encrypted application record before
    // this callback resolves.
    await encryptedStore.set(routeStateKey, {
      localReceiveRoute: candidate,
      appliedBatchDigest: batch.nextRecordDigest,
      effects: deriveApplicationEffects(batch)
    });
  }
});
localReceiveRoute = committed.localReceiveRoute;
```

The relay cursor commit happens only after that callback succeeds and is
best-effort; `committed.relayCommit.status === "deferred"` is safe to retry.
A boolean assertion cannot substitute for durable storage. The lower-level
`NoctweaveRelayClient` exposes exact relay submissions for integrations that
already own equivalent durable state handling. Committing a cursor advances
only that route's durable read position. The persisted route includes a bounded
1 MiB exact reassembly snapshot so fragmented bundles survive restarts; it is
not a plaintext receipt or a peer-read signal.

```js
import {
  NoctweaveRelayClient,
  WebCryptoPrimitives,
  createOpaqueRouteClientCapabilityMaterialV2,
  createOpaqueRouteIdempotencyKeyV2,
  createOpaqueRouteLeaseV2,
  createOpaqueRoutePolicyV2,
  createOpaqueRouteProofNonceV2,
  createRendezvousRelayAdapterV2,
  makeOpaqueRouteCreateRequestV2,
  makeOpaqueRouteSyncRequestV2,
  swiftISODate
} from "@noctweave/js-client";

const crypto = new WebCryptoPrimitives();
const relay = new NoctweaveRelayClient("https://relay.example", { crypto });
const capabilities = await createOpaqueRouteClientCapabilityMaterialV2(crypto);
const issuedAt = new Date();
const lease = createOpaqueRouteLeaseV2({
  issuedAt: swiftISODate(issuedAt),
  expiresAt: swiftISODate(new Date(issuedAt.getTime() + 60 * 60 * 1000)),
  policy: createOpaqueRoutePolicyV2({
    paddingBucket: 4096,
    retentionBucket: 3600,
    quotaBucket: 64
  })
});
const createRequest = await makeOpaqueRouteCreateRequestV2({
  crypto,
  capabilities,
  lease,
  idempotencyKey: await createOpaqueRouteIdempotencyKeyV2(crypto),
  nonce: await createOpaqueRouteProofNonceV2(crypto)
});

const created = await relay.createOpaqueRoute({
  request: createRequest,
  renewCapability: capabilities.renewCapability
});

const request = await makeOpaqueRouteSyncRequestV2({
  crypto,
  capabilities,
  limit: 64
});
const batch = await relay.syncOpaqueRoute({
  request,
  readCredential: capabilities.readCredential
});

console.log(created.status, batch.hasMore);
```

`createRendezvousRelayAdapterV2({ crypto, offer })` deterministically derives
one route capability and two directional lanes from the invitation's one-use
transport capability. Publish, read, and delete authorities are independent;
the relay receives no relationship key, endpoint binding, or contact
identifier. The adapter wraps both the PQ open and encrypted session frames in
authenticated outer buckets of 4096, 16384, 65536, or 131072 bytes.

```js
const transport = await createRendezvousRelayAdapterV2({ crypto, offer });
await relay.registerRendezvousTransportV2(transport.registrationRequest);

const outbound = await transport.sealOpen({ open });
await relay.appendRendezvousTransportV2(outbound);

const incoming = await relay.syncRendezvousTransportV2(
  transport.syncRequest({ receivingAs: "offerer" })
);
for (const frame of incoming.frames) {
  await transport.open({ frame, direction: "responderToOfferer" });
}

for (const request of transport.deletionRequests()) {
  await relay.deleteRendezvousTransportV2(request);
}
```

The application deletes both temporary lanes when pairing finishes or is
abandoned. Registration is bounded to ten minutes; each lane accepts at most
32 frames and 2 MiB of fixed-bucket ciphertext.

`send()` is the bounded transport primitive. It accepts only the exact current
module/version/method envelope and rejects any other field set before network
I/O.

Relay operators can use the bounded `nw.federation@1` methods
`registerFederationNode` and `listFederationNodes`. Their exact directories
contain relay endpoints and operator metadata only; they carry no persona,
relationship, or global identity. Federation coordinates relay discovery and
policy. Ordinary user-message delivery remains direct to the endpoint selected
from the peer's relationship-encrypted route set and is never forwarded between
relays.

Run a complete create/enqueue/sync/commit/teardown probe against a local relay:

```sh
npm run smoke:relay -- --relay http://127.0.0.1:9340
```

The repository's historical transport smoke exercises the legacy lobby
wire protocol against a disposable relay with realtime routes, rendezvous,
and the explicit pairing-lobby switch enabled:

```sh
npm run smoke:pairing-lobby -- --relay http://127.0.0.1:9340
```

## Pairwise contact establishment

Create fresh relationships with the Direct v5 generation 2 workflow below.
The browser and desktop apps use a separately authenticated enrollment and
keep private pairing state and relay capabilities in their local encrypted
vaults. Each participant creates its own relationship keys. A persona is a
local display label.

The SDK retains Direct v4 wire decoders and verification for existing
archives. Direct v4 invitation creation, relationship setup, and live
delivery have been retired from the package entry point.

Group access requests and welcome packages use bounded `.noctgroup` files by
default. The browser validates the exact artifact prefix and UTF-8 payload
before importing it. Web Share is used only after an explicit user action.
Raw clipboard exchange remains available for manual transfer.

## Direct v5 bootstrap preview

`DirectV5Bootstrap.fromOQSWasmFactory(oqsFactory)` selects ML-KEM-1024 and
ML-DSA-87 explicitly. Fresh relationships start at generation 2 using
`nw.direct-v5.ml-kem-1024.ml-dsa-87.sha384.aes-256-gcm.attachments-v1`.
`DirectV5Invitation.create({ initiatorAuthorityKey, responderAuthorityKey,
issuedAt, expiresAt })` returns the private invitation bytes and their SHA-384
digest. Times are Unix seconds and the invitation lasts at most ten minutes.
Each peer obtains the expected digest independently through an authenticated
exchange and calls `DirectV5Invitation.authenticate({ bytes, expectedDigest,
initiatorAuthorityKey, responderAuthorityKey, now })` to get a verified
`context`. Keep the invitation and handshake frames on confidential channels
and reserve the invitation before sending any frame. Each peer supplies its
own fresh `authority` and `endpoint` signing keypairs. Byte inputs and outputs
are `Uint8Array` values.

1. The initiator calls `createOffer({ context, authority, endpoint })` and sends
   `offer` while retaining `state`.
2. The responder calls `answerOffer({ context, offer, authority, endpoint })`
   and sends `answer` while retaining its own `state`.
3. The initiator calls `finishOffer({ state, answer })` and sends `finish`,
   keeping the returned replacement `state`.
4. The responder calls `confirmFinish({ state, finish })`, verifies the
   initiator, and returns `confirmation` and the responder's authenticated
   result.
5. The initiator calls `acceptConfirmation({ state, confirmation })`, which
   returns its authenticated result after verifying the responder.

Send each returned frame as exact canonical bytes. A failed validation keeps
the pending state available for retry. Each state allows one operation at a
time and can be cleared between operations with `discard(state)`. Pending
state lives in memory for this preview. An authenticated result contains the
role, ordered endpoint keys, transcript hash, and a 48-byte session root for
the eventual durable relationship commit. The browser and desktop shells use
the authenticated relay pairing flow below.

`DirectV5RelayEnrollment.create` packages a fresh invitation and an
independent 32-byte carrier secret for confidential transfer. The peer calls
`DirectV5RelayEnrollment.authenticate` with both independently authenticated
authority pins and the separate SHA-384 digest of the exact artifact.

`DirectV5RelayPairing.create` uses a `NoctweaveRelayClient` over HTTPS with
redirects disabled to keep relay capabilities scoped to the configured
origin. WebSocket redirect behavior varies across supported WebViews. Tests
can explicitly enable HTTP to a numeric loopback address. The runner requires
caller-supplied `reserve(context, role)` and
`record(evidence, confirmation, context)` callbacks. Resolve each callback after its
durable write. The reserve callback makes the invitation one-use. The
record callback receives authenticated evidence without the session root and
stores any exact responder confirmation before the runner publishes it.
Call `advance()` for one step
and apply your polling and retry policy. Keep the same runner on a transient
failure so it can retry cached append records verbatim. A process restart
requires a fresh invitation for any incomplete exchange.

`createBrowserDirectV5RelayPairing` in `client/direct-v5-enrollment.js`
authenticates the artifact, generates the local endpoint key, and binds the
runner to the unlocked host-anchored application vault. Its encrypted
journal survives reopening and ordinary persona saves. Lock or burn
invalidates the lease and aborts pending HTTP requests when observed by the
runner. The binding atomically commits the authentication receipt and initial
directional chains with the local endpoint signer. The responder's state
becomes active after the relay acknowledges its exact confirmation append.
The runner then uses `DirectV5RelayRouteExchange` to provision fresh opaque
routes and verify the peer's endpoint-signed send grant through separate
encrypted lanes. The vault commits both directions with the active session
before the completed pairing returns proof metadata. Keep the same pairing
runner for exact retries after an ambiguous route create or append.

While the vault is unlocked, call `vault.listDirectV5Relationships()` to
read the IDs, committed relay endpoint, and lease expiries of installed
sessions without accessing route credentials or contacting the relay. Open
an installed session through
`vault.openDirectV5Messaging({relationshipId, relay, pqc})`. Call
`prepareSend({messageId, payload})` with a stable uppercase
UUID to store the new chain and exact packets, then call `resumeSend()`.
After reopening the same anchored vault, call `resumeSend()` again to
finish an interrupted publish. `maintainReceiveRoute()` extends a live local
receive lease when at most six hours remain and publishes a signed update.
Call it again after an interrupted renewal. The returned `status` is
`"current"` when no extension is due, `"deferred"` when the signed update
cannot be sent on the peer's current route, or `"renewed"` when the relay
has accepted the update packets. Pass `{allowEarlyRenewal: true}` to
request an extension before the six-hour window.
`syncReceive({limit})` applies authenticated peer lease updates and commits
receive state before acknowledging the relay. `snapshot()` retrieves its
committed inbox after restart. Call `publishPendingReceipt()` after sync
to publish the latest signed cumulative delivery receipt. Repeat the call
after an interrupted publish. A sender retains up to 32 unconfirmed
envelopes, including a pending send, until the peer confirms receipt.
`snapshot().peerReceivedThrough` gives the highest confirmed message count.
Call `acknowledgeReceived(through)` using
the one-based message counter after the application saves those events.

Call `enqueueAttachment({ messageId, bytes, mimeType, ttlSeconds })` on
the generation 2 delivery service to upload files up to 2 MiB. The relay
must expose `nw.media-blobs@1`. The vault anchors the encrypted requests
before any upload and queues the signed descriptor after every chunk is
acknowledged. Call `resumeSend({ messageId })` to publish that transaction. After an interruption,
`retryAttachmentUpload({ messageId })` uses the saved ciphertext, and
`cancelAttachmentUpload({ messageId })` discards a still-unfinished upload.
Relay storage expires on its original lease.

An authenticated attachment appears in sync results and the committed inbox
as `{ counter, kind: "attachment", attachment }` with descriptor metadata.
Call `fetchAttachment({ counter })` on explicit request while the event is
still in that inbox. The same relationship relay serves the encrypted media
through `nw.media-blobs@1`, including during route recovery. The method
returns `{ attachment, bytes }` after authenticating the chunks and checking
the whole file's SHA-384 digest. Hand the bytes to the application's export
flow and clear the buffer when done.
Applications opening low-level message envelopes for this profile use
`openTyped(wire)` to distinguish application bytes from an authenticated
attachment descriptor.

When both v5 delivery leases have expired or one endpoint's sync has
recorded a retention gap, call `createRecoveryInvitation()` on the eligible
endpoint. Sync records the gap without advancing the receive cursor.
Share the returned bytes
confidentially and call `acceptRecoveryInvitation(wire)` on the peer.
Both sides call `advanceRouteRecovery()` until its `status` is
`"recovered"`, with a pause when it returns `"waiting"`. Repeat on the
same unlocked vault after a restart. Call `replayRecoveredMessages()`
until it reports `"complete"` before sending new messages. The exchange
keeps the existing v5 ratchets and replaces the delivery routes on the
same relay. The invitation expires after five minutes.

If advancement reports `"continuationRequired"`, call
`exportRecoveryContinuation()` and share the sealed bytes with the peer.
Call `acceptRecoveryContinuation(wire)` with the peer's sealed bytes.
Each endpoint needs its original staged grant. Exchange updated proofs until
both endpoints report `"recovered"` or `"replacementRequired"`. If both
original replacement leases have expired, the exchange records the authenticated
route generation and reports `"replacementRequired"` on the endpoint that
records it offline. Create or accept a fresh invitation before replaying
queued messages. The exchange waits if only one of the original replacement
leases has expired. An installed endpoint can use
`exportRecoveryContinuation({ previousAttempt: true })` to export its most
recent completed proof for a lagging peer, including after a new invitation
was reserved.

If advancement reports `"abandonmentRequired"`, call
`abandonExpiredRecovery()` on the endpoint without a staged grant. Deliver
the signed bytes confidentially and call `acceptRecoveryAbandonment(wire)`
on the peer before making a fresh invitation. An endpoint that never
reserved the old invitation can supply its original expired bytes to
`abandonExpiredRecovery(invitationWire)`. The author can use
`exportReservedRecoveryInvitation()` to retrieve the original, and the
proof signer can use `exportRecoveryAbandonment()` to re-export the proof.

The public browser and Electrobun desktop check the `v5-g2-only` release
marker before opening vault state. The shell supports fresh Direct v5
generation 2 pairing, text and attachments, signed delivery
receipts, and lease maintenance. Generation 1 invitations and snapshots are
rejected for live use. Saved v4 history and fully cached attachments are
available in the read-only archive. The app leaves pending v4 invitations
and deliveries inactive even when the vault came from an older backup.
Each v5 attempt in this shell generates a fresh ML-DSA-87 authority. Exchange the
two public authorities over an authenticated channel, send the initiator's
private enrollment confidentially, and authenticate its digest over a
separate channel. Keep the clients open through route activation.
Use **Recover delivery routes** in a v5 chat to exchange a recovery
invitation, resume the exchange, and replay queued messages. A verified
retention gap during inbox sync opens the same recovery controls. The
continuation controls finish the staged exchange if the invitation has
expired. If both replacement leases have expired, exchange the continuation
proofs and make a fresh invitation before resuming delivery.

The browser's invitation, continuation, and abandonment fields contain
padded base64 for the binary artifacts used by the CLI. Decode that text
when transferring it to a private CLI input file, or encode a CLI output
file before pasting it into the browser.

`DirectV5MessageSession.start({ result, localEndpoint, pqc })` requires a
genuine live bootstrap result and its bound local ML-DSA-87 endpoint signer.
Call `state.seal(plaintext)` to produce a signed envelope or `state.open(wire)`
to authenticate and decrypt the next peer envelope. Both methods return
candidate state. Commit it with the exact outgoing bytes or received event
before publication or delivery. The session rejects replay and reports gaps
without changing the input state.

## Archived Direct v4 messages

The browser shell reads anchored v4 history and fully cached attachments
locally through `createBrowserV4ArchiveReader({crypto, pqc, store,
stateAnchorStoreFactory, assertUsable})`. Supply a synchronous
`assertUsable` from the current unlock lease. The reader rechecks that
lease before returning plaintext, uses only signature verification from
the v4 PQ provider, and exposes no relay operations or state writes.

Ordinary browser storage cannot honestly provide the required monotonic CAS,
so the browser shell leaves durable messaging unavailable unless its embedding
host supplies `noctweaveRelationshipStateAnchorStoreFactory`. The Electrobun
client supplies that boundary on macOS:

- the encrypted local persona aggregate uses one fixed host application-state
  slot. Its random vault scope and salt come only from the authenticated slot,
  never a URL, profile name, or Web Storage selector. The slot is local storage
  coordination, not a persona or protocol identity;
- aggregate burn advances `active -> burning -> burned`. `burning` cannot be
  unlocked for ordinary use or replaced with a fresh scope; it can only decrypt
  into the terminal recovery path. Every relationship is then blocked and
  tombstoned before aggregate ciphertext is removed, and relay cleanup begins
  only afterward. Fresh post-burn initialization requires CAS from the
  authenticated burned generation;
- the WebView encrypts each relationship record with the unlocked vault key;
- Bun receives only the relationship ID that binds a fixed application scope and the
  `EncryptedNoctweaveStore` envelope during normal operation, never message
  content, decrypted protocol state, WebView storage keys, URL profile names,
  or the vault key; changing those WebView details cannot mint a new burn scope,
  and this remains a local encryption boundary rather than anonymity from the
  desktop host;
- a user-approved attachment export is the sole deliberate plaintext exception:
  the WebView first requests a native destination-folder chooser, then a one-use,
  short-lived capability carries the file to Bun. Direct v5 downloads use
  SHA-384 and support up to 8 MiB. Archived downloads use SHA-256 and support
  up to 3 MiB. Bun rechecks the authenticated byte count and digest, refuses
  overwrites and symlinks, and writes the local file with mode `0600`;
- a fsynced filesystem journal uses hashed scope identifiers, stages the
  ciphertext and transition, and a fail-closed scope lock serializes competing
  host processes without race-prone stale-lock reclamation;
- macOS Keychain stores the OS-protected current generation, host-computed
  ciphertext digest, and permanent burn tombstone, and is the transaction
  commit point;
- startup recovery completes or aborts interrupted commits and destructive
  relationship burns; a valid older ciphertext cannot be paired with the
  newer Keychain generation, and restored files cannot resurrect a burned
  relationship scope.

This boundary assumes the user's macOS login Keychain is available and that
the operating system and logged-in user session are not compromised. A locked,
missing, reset, or conflicting Keychain item is an availability failure; the
client does not recreate authority over existing relationship files.

The macOS `security` command has no generic-password stdin form. The host never
passes a secret through it: the Keychain value contains only opaque hashed
scope metadata, generations, digests, erasure state, and a corruption
checksum. Encryption keys and plaintext remain in the WebView. The Keychain
item itself—not that checksum—is the independent rollback authority.

The current Linux and Windows Electrobun builds have no audited OS-backed
monotonic coordinator and therefore fail closed for durable messaging. A file,
Web Storage, or IndexedDB HMAC stored beside its ciphertext is not accepted as
rollback resistance.

Swift and JavaScript freeze the direct-v4 root/session KDF in
`test/fixtures/protocol/direct_v4_root_session_v1.json`. The JS
test imports the implementation module directly; the derivation helper is
intentionally absent from the package's public index.

## Storage

Raw adapters (`MemoryNoctweaveStore`, `BrowserLocalStorageStore`,
`IndexedDBNoctweaveStore`, and `DatabaseNoctweaveStore`) store the values they
receive. Wrap sensitive state with `EncryptedNoctweaveStore` and keep its key
outside the same backing store.

```js
import {
  EncryptedNoctweaveStore,
  IndexedDBNoctweaveStore,
  NoctweaveStateRepository,
  WebCryptoPrimitives
} from "@noctweave/js-client";

const crypto = new WebCryptoPrimitives();
const encrypted = new EncryptedNoctweaveStore(
  new IndexedDBNoctweaveStore(),
  { key: crypto.randomBytes(32), crypto }
);
const repository = new NoctweaveStateRepository(encrypted);
```
