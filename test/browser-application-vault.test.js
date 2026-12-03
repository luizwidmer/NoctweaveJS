import { SecurityKeyFixture } from "./helpers/security-key-fixture.js";
import { directV5SessionFixture } from "./helpers/direct-v5-session-fixture.js";
import assert from "node:assert/strict";
import test from "node:test";

import {
  HostAnchoredBrowserApplicationVaultV2,
  browserApplicationVaultSlotV2,
  executeAnchoredBrowserLocalBurnV2
} from "../client/messaging-service.js";
import {
  base64,
  canonicalJsonBytes,
  createDirectV5AttachmentDescriptor,
  createOpaqueReceiveRouteV2,
  createOpaqueRoutePayloadKeyV2,
  deriveDirectV5AttachmentBlobCapability,
  directV5AttachmentLimits,
  directV5BootstrapGeneration,
  directV5BootstrapProfile,
  DirectV5RelayEnrollment,
  encodeDirectV5AttachmentDescriptor,
  EncryptedNoctweaveStore,
  MemoryNoctweaveStore,
  NoctweaveOQSWasmAdapter,
  NoctweaveRelayClient,
  opaqueRouteRecordDigestV2,
  renewOpaqueReceiveRouteV2,
  sealDirectV5AttachmentChunk,
  sealOpaqueRouteBundleV2,
  swiftISODate,
  WebCryptoPrimitives
} from "../src/index.js";
import {
  directV5JournalReservation,
  emptyDirectV5BootstrapJournal,
  reserveDirectV5Bootstrap
} from "../client/direct-v5-bootstrap-journal.js";
import { createBrowserDirectV5PairingAttempt, createBrowserDirectV5RelayPairing } from "../client/direct-v5-enrollment.js";
import { maximumBrowserDirectV5AttachmentSendBytes } from "../client/direct-v5-messaging-delivery.js";
import {
  directV5PacketEpoch, installDirectV5Routing, unpackDirectV5SessionSnapshot, wipeDirectV5SnapshotSecrets
} from "../client/direct-v5-messaging-state.js";
import { unlockFailureMessage } from "../client/unlock-visibility.js";
import { disposeDirectV5MessageSessionState, restoreDirectV5MessageSessionState } from "../src/crypto/direct-v5-message-session.js";
import { createDirectV5RecoveryAbandonment } from "../src/crypto/direct-v5-route-recovery.js";
import createOQSWasm from "../wasm/dist/noctweave_oqs.js";

const passphrase = "correct horse battery staple";

test("Direct v5 journal survives reopen and persona saves, and records only an exact authenticated receipt", async () => {
  const host = new AtomicApplicationSlotHost();
  const vault = applicationVault(host);
  const persona = journalPersona();
  await vault.initialize({ passphrase, persona });
  assert.equal(Object.hasOwn(host.currentRecord(), "directV5BootstrapJournal"), false);
  const context = journalContext(1);
  const hooks = vault.directV5BootstrapJournalHooks();
  assert.equal(Object.isFrozen(hooks), true);
  const result = journalResult(context, "responder");
  const confirmation = journalConfirmation(result);
  await assert.rejects(() => hooks.record(result, confirmation, context), /reservation is missing/);
  await hooks.reserve(context, "responder");
  const beforeReceipt = host.currentRecord();
  assert.equal(beforeReceipt.directV5BootstrapJournal.algorithm, "AES-256-GCM");
  const priorGeneration = { ...result, generation: 1, profile: "nw.direct-v5.ml-kem-1024.ml-dsa-87.sha384.aes-256-gcm" };
  const reservedAnchor = host.anchor.generation;
  await assert.rejects(() => hooks.record(priorGeneration, journalConfirmation(priorGeneration), context), /invalid generation or profile/);
  assert.equal(host.anchor.generation, reservedAnchor);
  await assert.rejects(() => hooks.record(result, confirmation), /reservation context/);
  await assert.rejects(() => hooks.record(result, confirmation, {
    ...context,
    initiatorAuthorityKey: context.responderAuthorityKey,
    responderAuthorityKey: context.initiatorAuthorityKey
  }), /conflicts with the reserved invitation context/);
  await assert.rejects(() => hooks.record({ ...result, role: "initiator" }, null, context), /conflicts with the reserved invitation context/);
  await hooks.record(result, confirmation, context);
  const committed = host.currentRecord();
  const receiptGeneration = host.anchor.generation;
  await hooks.record(result, confirmation, context);
  assert.equal(host.anchor.generation, receiptGeneration);
  await assert.rejects(() => hooks.record(result, journalConfirmation(result, 0x79), context), /conflicts with the recorded receipt/);

  const other = applicationVault(host);
  const reopened = await other.unlock({ passphrase });
  const otherHooks = other.directV5BootstrapJournalHooks();
  await assert.rejects(() => otherHooks.reserve(context, "responder"), /already reserved/);
  await otherHooks.record(result, confirmation, context);
  assert.equal(host.anchor.generation, receiptGeneration);
  await assert.rejects(() => otherHooks.reserve({
    ...journalContext(2), conversationId: context.relationshipId
  }, "initiator"), /reservation conflicts/);
  await assert.rejects(() => otherHooks.reserve({
    ...journalContext(2), initiatorAuthorityKey: context.responderAuthorityKey
  }, "initiator"), /reservation conflicts/);
  await other.save({ ...reopened.persona, displayName: "Updated" });
  const afterSave = host.currentRecord();
  assert.deepEqual(afterSave.directV5BootstrapJournal, committed.directV5BootstrapJournal);
  host.replaceRecord(beforeReceipt);
  await assert.rejects(() => otherHooks.reserve(journalContext(2), "initiator"), { code: "vaultRollbackDetected" });
  host.replaceRecord(afterSave);
  assert.equal((await applicationVault(host).unlock({ passphrase })).persona.displayName, "Updated");
  const key = `browser-direct-v5-bootstrap-journal-v1:${committed.vaultScopeID}`;
  const decrypted = new EncryptedNoctweaveStore(new MemoryNoctweaveStore([[key, committed.directV5BootstrapJournal]]), {
    key: await reopened.encryptedStore.encryptionKey()
  });
  const { entries } = await decrypted.get(key);
  assert.deepEqual(entries[0].receipt, {
    transcriptHash: base64(result.transcriptHash),
    generation: directV5BootstrapGeneration,
    profile: directV5BootstrapProfile,
    outboundConfirmation: base64(confirmation)
  });
});

test("Direct v5 journal keeps legacy accepted and materialized pending IDs across later persona edits", async () => {
  const host = new AtomicApplicationSlotHost();
  const context = journalContext(5);
  const persona = journalPersona({
    relationships: [{ relationshipID: context.relationshipId.toLowerCase() }],
    pendingPairings: [{ relationshipID: context.conversationId.toLowerCase() }, { relationshipID: null }]
  });
  const vault = applicationVault(host);
  await vault.initialize({ passphrase, persona });
  const hooks = vault.directV5BootstrapJournalHooks();
  await assert.rejects(() => hooks.reserve({
    ...journalContext(4), conversationId: context.relationshipId
  }, "initiator"), /legacy relationship or conversation identifier/);
  await assert.rejects(() => hooks.reserve({
    ...journalContext(4), relationshipId: context.conversationId
  }, "initiator"), /legacy relationship or conversation identifier/);
  await hooks.reserve(journalContext(4), "initiator");
  const additionalPending = journalContext(6);
  await vault.save({
    ...persona, pendingPairings: [...persona.pendingPairings, { relationshipID: additionalPending.relationshipId }]
  });
  await vault.preserveDirectV5LegacyIdentifiers();
  await vault.save(journalPersona());
  const reopened = applicationVault(host);
  await reopened.unlock({ passphrase });
  for (const former of [context, additionalPending]) {
    await assert.rejects(
      () => reopened.directV5BootstrapJournalHooks().reserve(former, "initiator"),
      /legacy relationship or conversation identifier/
    );
  }
});

test("Direct v5 reservations compare and swap across vault instances", async () => {
  const host = new AtomicApplicationSlotHost();
  const first = applicationVault(host);
  const second = applicationVault(host);
  await first.initialize({ passphrase, persona: journalPersona() });
  await second.unlock({ passphrase });
  const firstHooks = first.directV5BootstrapJournalHooks();
  const secondHooks = second.directV5BootstrapJournalHooks();
  const originalCommit = host.commit.bind(host);
  let markHeld, resume;
  const held = new Promise((resolve) => { markHeld = resolve; });
  const resumed = new Promise((resolve) => { resume = resolve; });
  host.commit = async (...args) => {
    host.commit = originalCommit;
    markHeld();
    await resumed;
    return originalCommit(...args);
  };
  const context = journalContext(5);
  const stale = firstHooks.reserve(context, "initiator");
  await held;
  await secondHooks.reserve(context, "initiator");
  resume();
  await assert.rejects(stale, { code: "ERR_ASSERTION" });
  await assert.rejects(() => firstHooks.reserve(context, "initiator"), /already reserved/);
  assert.equal(host.anchor.generation, 2);
});

test("Direct v5 journal refuses old unlock hooks and erases its encrypted sidecar during burn", async () => {
  const host = new AtomicApplicationSlotHost();
  const vault = applicationVault(host);
  await vault.initialize({ passphrase, persona: journalPersona() });
  const old = vault.directV5BootstrapJournalHooks();
  await old.reserve(journalContext(6), "initiator");
  vault.lock();
  assert.equal(old.signal.aborted, true);
  assert.throws(() => old.assertUsable(), { code: "vaultLocked" });
  await vault.unlock({ passphrase });
  const reopened = vault.directV5BootstrapJournalHooks();
  assert.equal(reopened.signal.aborted, false);
  await assert.rejects(() => old.reserve(journalContext(7), "initiator"), { code: "vaultLocked" });
  await vault.beginBurn();
  assert.equal(reopened.signal.aborted, true);
  assert.equal(Object.hasOwn(host.currentRecord(), "directV5BootstrapJournal"), true);
  await assert.rejects(() => reopened.reserve(journalContext(7), "initiator"), { code: "vaultLocked" });
  await vault.finishBurn();
  assert.equal(Object.hasOwn(host.currentRecord(), "directV5BootstrapJournal"), false);
  assert.throws(() => vault.directV5BootstrapJournalHooks(), { code: "vaultLocked" });
  await vault.initialize({ passphrase, persona: journalPersona() });
  const fresh = vault.directV5BootstrapJournalHooks();
  assert.equal(fresh.signal.aborted, false);
  assert.notEqual(fresh.signal, reopened.signal);
});

test("Direct v5 journal fails closed at its reservation capacity", async () => {
  const journal = emptyDirectV5BootstrapJournal();
  for (let index = 1; index <= 256; index++) {
    reserveDirectV5Bootstrap(journal, await directV5JournalReservation(journalContext(index), "initiator", globalThis.crypto));
  }
  const overflow = await directV5JournalReservation(journalContext(257), "initiator", globalThis.crypto);
  assert.throws(() => reserveDirectV5Bootstrap(journal, overflow), /reservation capacity is exhausted/);
  assert.equal(journal.entries.length, 256);
});

test("Direct v5 initial state and receipt commit together and retry through ambiguous host responses", async () => {
  const fixture = await directV5SessionFixture();
  const host = new AtomicApplicationSlotHost();
  const vault = applicationVault(host);
  try {
    const { encryptedStore } = await vault.initialize({ passphrase, persona: journalPersona() });
    const hooks = vault.directV5BootstrapJournalHooks();
    await assert.rejects(() => hooks.stageSession(fixture.responder), /requires a reservation from this vault lease/);
    await hooks.reserve(fixture.context, "responder");
    await assert.rejects(() => hooks.stageSession({ ...fixture.responder, sessionState: {} }));
    const reservedRecord = host.currentRecord();
    assert.equal(Object.hasOwn(reservedRecord, "directV5MessagingState"), false);

    loseNextCommitResponse(host);
    await assert.rejects(() => hooks.stageSession(fixture.responder), /response lost/);
    const staged = host.currentRecord();
    assert.equal(host.anchor.generation, 3);
    assert.notDeepEqual(staged.directV5BootstrapJournal, reservedRecord.directV5BootstrapJournal);
    assert.equal(staged.directV5MessagingState.algorithm, "AES-256-GCM");
    const state = await readInitialMessagingState(staged, encryptedStore);
    assert.equal(state.sessions[0].status, "awaitingConfirmationPublication");
    assert.equal(state.sessions[0].snapshot.sendCounter, 0);
    assert.equal(state.sessions[0].snapshot.receiveCounter, 0);
    assert.equal(Object.hasOwn(state.sessions[0].snapshot, "sessionRoot"), false);

    const token = await hooks.stageSession(fixture.responder);
    assert.equal(host.anchor.generation, 3);
    assert.equal(await hooks.stageSession(fixture.responder), token);
    const alternate = await fixture.alternateAppend();
    await assert.rejects(() => hooks.stageSession({ ...fixture.responder, confirmationAppend: alternate }),
      /conflicts with the staged session/);
    await assert.rejects(() => hooks.promoteSession(token, alternate), /does not match the staged append/);
    assert.equal(host.anchor.generation, 3);
    await vault.save(journalPersona({ displayName: "Unrelated change" }));
    assert.deepEqual(host.currentRecord().directV5MessagingState, staged.directV5MessagingState);
    assert.deepEqual(host.currentRecord().directV5BootstrapJournal, staged.directV5BootstrapJournal);

    loseNextCommitResponse(host);
    await assert.rejects(() => hooks.promoteSession(token, fixture.responder.confirmationAppend), /response lost/);
    const activatedGeneration = host.anchor.generation;
    assert.equal((await readInitialMessagingState(host.currentRecord(), encryptedStore)).sessions[0].status, "active");
    await hooks.promoteSession(token, fixture.responder.confirmationAppend);
    assert.equal(await hooks.stageSession(fixture.responder), token);
    assert.equal(host.anchor.generation, activatedGeneration);
    await vault.beginBurn();
    await assert.rejects(() => hooks.promoteSession(token, fixture.responder.confirmationAppend), { code: "vaultLocked" });
    await vault.finishBurn();
    assert.equal(Object.hasOwn(host.currentRecord(), "directV5BootstrapJournal"), false);
    assert.equal(Object.hasOwn(host.currentRecord(), "directV5MessagingState"), false);
  } finally {
    fixture.dispose();
  }
});

test("Direct v5 responder stage remains inactive after lock and reopen before live acknowledgement", async () => {
  const fixture = await directV5SessionFixture();
  const host = new AtomicApplicationSlotHost();
  const vault = applicationVault(host);
  try {
    await vault.initialize({ passphrase, persona: journalPersona() });
    const hooks = vault.directV5BootstrapJournalHooks();
    await hooks.reserve(fixture.context, "responder");
    const token = await hooks.stageSession(fixture.responder);
    vault.lock();
    const reopened = applicationVault(host);
    const { encryptedStore } = await reopened.unlock({ passphrase });
    const newHooks = reopened.directV5BootstrapJournalHooks();
    await assert.rejects(() => hooks.promoteSession(token, fixture.responder.confirmationAppend), { code: "vaultLocked" });
    await assert.rejects(() => newHooks.promoteSession(token, fixture.responder.confirmationAppend),
      /requires a publication token from this vault lease/);
    await assert.rejects(() => newHooks.stageSession(fixture.responder), /requires a reservation from this vault lease/);
    await assert.rejects(() => newHooks.reserve(fixture.context, "responder"), /already reserved/);
    assert.equal((await readInitialMessagingState(host.currentRecord(), encryptedStore)).sessions[0].status,
      "awaitingConfirmationPublication");
    assert.equal(host.anchor.generation, 3);
  } finally {
    fixture.dispose();
  }
});

function loseNextCommitResponse(host) {
  const originalCommit = host.commit.bind(host);
  host.commit = async (...arguments_) => {
    host.commit = originalCommit;
    await originalCommit(...arguments_);
    throw new Error("host response lost after commit");
  };
}

async function readInitialMessagingState(record, store) {
  const key = `browser-direct-v5-messaging-state-v1:${record.vaultScopeID}`;
  const encrypted = new EncryptedNoctweaveStore(new MemoryNoctweaveStore([[key, record.directV5MessagingState]]), {
    key: await store.encryptionKey()
  });
  return JSON.parse(await encrypted.get(key));
}

test("browser pairing attempts generate fresh authorities and open anchored v5 delivery", async () => {
  const initiatorVault = applicationVault(new AtomicApplicationSlotHost());
  const responderVault = applicationVault(new AtomicApplicationSlotHost());
  await initiatorVault.initialize({ passphrase, persona: journalPersona() });
  await responderVault.initialize({ passphrase, persona: journalPersona() });
  const pqc = await NoctweaveOQSWasmAdapter.fromFactoryForProfile(createOQSWasm, "ML-KEM-1024/ML-DSA-87");
  const events = [];
  const relay = journalEnrollmentRelay(events, async () => {}, { renewals: [] });
  const initiator = createBrowserDirectV5PairingAttempt({ vault: initiatorVault, pqc, role: "initiator" });
  const responder = createBrowserDirectV5PairingAttempt({ vault: responderVault, pqc, role: "responder" });
  const another = createBrowserDirectV5PairingAttempt({ vault: initiatorVault, pqc, role: "initiator" });
  assert.notDeepEqual(initiator.publicKey, another.publicKey);
  another.close();
  await assert.rejects(another.createEnrollment(responder.publicKey), { name: "AbortError" });
  const artifact = await initiator.createEnrollment(responder.publicKey);
  try {
    await assert.rejects(initiator.createEnrollment(responder.publicKey), /fresh initiator authority/);
    await assert.rejects(responder.connect({
      relay, peerAuthorityKey: initiator.publicKey, enrollment: artifact.bytes, expectedDigest: new Uint8Array(48)
    }), /authenticated digest/);
    assert.deepEqual(events, []);
    const offerer = await initiator.connect({ relay, peerAuthorityKey: responder.publicKey });
    const joiner = await responder.connect({
      relay, peerAuthorityKey: initiator.publicKey, enrollment: artifact.bytes, expectedDigest: artifact.digest
    });
    let offered, joined, retryConfirmation = false;
    for (let step = 0; step < 32 && (!offered || !joined); step++) {
      offered ??= (await offerer.advance()).result;
      try {
        joined ??= (await joiner.advance()).result;
      } catch (error) {
        assert.equal(retryConfirmation, false);
        assert.match(error.message, /confirmation response lost after append/);
        retryConfirmation = true;
      }
    }
    assert.ok(offered && joined);
    assert.equal(retryConfirmation, true);
    const { relationshipId, conversationId } = offered;
    assert.equal(relationshipId, joined.relationshipId);
    assert.equal(conversationId, joined.conversationId);
    assert.deepEqual(offered.transcriptHash, joined.transcriptHash);
    for (const vault of [initiatorVault, responderVault]) {
      const [relationship] = await vault.listDirectV5Relationships();
      assert.equal(relationship.relationshipId, relationshipId);
      const delivery = await vault.openDirectV5Messaging({ relay, relationshipId, pqc });
      assert.deepEqual((await delivery.snapshot()).inbox, []);
    }
    responder.close();
    await assert.rejects(joiner.advance(), { name: "AbortError" });
  } finally {
    artifact.bytes.fill(0);
    initiator.close();
    responder.close();
  }
});

test("browser Direct v5 enrollment and lease renewal preserve anchored delivery", async (t) => {
  const initiatorHost = new AtomicApplicationSlotHost();
  const responderHost = new AtomicApplicationSlotHost();
  const initiatorVault = applicationVault(initiatorHost);
  const responderVault = applicationVault(responderHost);
  const initiatorOpened = await initiatorVault.initialize({ passphrase, persona: journalPersona() });
  const responderOpened = await responderVault.initialize({ passphrase, persona: journalPersona() });
  assert.deepEqual(await initiatorVault.listDirectV5Relationships(), []);
  const unpublished = initiatorVault.directV5BootstrapJournalHooks();
  await assert.rejects(() => unpublished.installRouting(Object.freeze({})), /requires a verified route exchange/);
  assert.equal(initiatorHost.anchor.generation, 1);
  const commit = initiatorHost.commit.bind(initiatorHost);
  initiatorHost.commit = async (request) => {
    const result = await commit(request);
    if (request.nextGeneration === 4) throw new Error("route installation response lost after commit");
    return result;
  };
  const pqc = await NoctweaveOQSWasmAdapter.fromFactoryForProfile(createOQSWasm, "ML-KEM-1024/ML-DSA-87");
  const initiatorAuthority = pqc.generateSigningKeypair();
  const responderAuthority = pqc.generateSigningKeypair();
  const pins = {
    initiatorAuthorityKey: initiatorAuthority.publicKey,
    responderAuthorityKey: responderAuthority.publicKey
  };
  const issuedAt = Math.floor(Date.now() / 1_000);
  const events = [];
  const faults = { renewals: [] };
  const relay = journalEnrollmentRelay(events, async () => {
    assert.equal(responderHost.anchor.generation, 3);
    const record = responderHost.currentRecord();
    assert.ok(record.directV5BootstrapJournal);
    const session = (await readInitialMessagingState(record, responderOpened.encryptedStore)).sessions[0];
    assert.equal(session.status, "awaitingConfirmationPublication");
    assert.equal(Object.hasOwn(session, "routes"), false);
    assert.deepEqual(await responderVault.listDirectV5Relationships(), []);
    assert.equal(responderHost.anchor.generation, 3);
  }, faults);
  try {
    const { bytes: enrollment, digest: expectedDigest } = await DirectV5RelayEnrollment.create({
      ...pins, issuedAt, expiresAt: issuedAt + 600
    });
    const options = { pqc, relay, enrollment, expectedDigest, ...pins };
    const initiatorOptions = { ...options, vault: initiatorVault, role: "initiator", authority: initiatorAuthority };
    const incorrectPin = new Uint8Array(pins.responderAuthorityKey);
    incorrectPin[0] ^= 1;
    await assert.rejects(() => createBrowserDirectV5RelayPairing({
      ...initiatorOptions, responderAuthorityKey: incorrectPin
    }), /different authority keys/);
    const expired = await DirectV5RelayEnrollment.create({ ...pins, issuedAt: issuedAt - 2, expiresAt: issuedAt - 1 });
    await assert.rejects(() => createBrowserDirectV5RelayPairing({
      ...initiatorOptions, enrollment: expired.bytes, expectedDigest: expired.digest
    }), /expired/);
    assert.deepEqual(events, []);

    const initiator = await createBrowserDirectV5RelayPairing(initiatorOptions);
    const responder = await createBrowserDirectV5RelayPairing({
      ...options, vault: responderVault, role: "responder", authority: responderAuthority
    });
    assert.equal((await initiator.advance()).type, "advanced");
    assert.equal((await responder.advance()).type, "advanced");
    assert.deepEqual(events, []);
    assert.equal(initiatorHost.anchor.generation, 2);
    assert.equal(responderHost.anchor.generation, 2);

    let initiatorResult, responderResult;
    let confirmationResponseLost = false, installResponseLost = false;
    for (let step = 0; step < 32 && (!initiatorResult || !responderResult); step++) {
      if (!initiatorResult) {
        try {
          initiatorResult = (await initiator.advance()).result;
        } catch (error) {
          assert.match(error.message, /route installation response lost after commit/);
          assert.equal(installResponseLost, false);
          installResponseLost = true;
        }
      }
      if (!responderResult) {
        try {
          responderResult = (await responder.advance()).result;
        } catch (error) {
          assert.match(error.message, /confirmation response lost after append/);
          assert.equal(confirmationResponseLost, false);
          confirmationResponseLost = true;
        }
      }
    }
    assert.ok(initiatorResult && responderResult);
    assert.equal(confirmationResponseLost, true);
    assert.equal(installResponseLost, true);
    assert.deepEqual(initiatorResult.transcriptHash, responderResult.transcriptHash);
    assert.equal(Object.hasOwn(initiatorResult, "sessionRoot"), false);
    assert.equal(Object.hasOwn(responderResult, "sessionRoot"), false);
    assert.equal(initiatorHost.anchor.generation, 4);
    assert.equal(responderHost.anchor.generation, 5);
    const [initiatorState, responderState] = await Promise.all([
      readInitialMessagingState(initiatorHost.currentRecord(), initiatorOpened.encryptedStore),
      readInitialMessagingState(responderHost.currentRecord(), responderOpened.encryptedStore)
    ]);
    const [initiatorSession] = initiatorState.sessions;
    const [responderSession] = responderState.sessions;
    assert.equal(initiatorSession.status, "active");
    assert.equal(responderSession.status, "active");
    assert.equal(initiatorSession.snapshot.sendChain, responderSession.snapshot.receiveChain);
    assert.equal(initiatorSession.snapshot.receiveChain, responderSession.snapshot.sendChain);
    assert.equal(initiatorSession.snapshot.sendCounter, 0);
    assert.equal(responderSession.snapshot.receiveCounter, 0);
    assert.equal(events.filter((method) => method === "create").length, 2);
    assertInstalledRoutePair(initiatorSession, responderSession);
    assertInstalledRoutePair(responderSession, initiatorSession);
    const withoutRoutes = structuredClone(initiatorState);
    delete withoutRoutes.sessions[0].routes;
    const { role, relationshipId, conversationId, transcriptHash } = initiatorSession.snapshot;
    const binding = { invitationDigest: initiatorSession.invitationDigest, role, relationshipId, conversationId, transcriptHash };
    const reusedHandle = initiatorSession.routes.peerSendRoute.routeID;
    assert.throws(() => installDirectV5Routing(withoutRoutes, binding, { binding, routes: initiatorSession.routes },
      journalPersona({ pendingPairings: [{ participant: { localReceiveRoute: { route: { routeID: reusedHandle } } } }] })),
    /route handle was already used/);
    assert.equal(Object.hasOwn(withoutRoutes.sessions[0], "routes"), false);

    initiatorVault.lock();
    await assert.rejects(() => initiator.advance(), { name: "AbortError" });
    await assert.rejects(() => initiatorVault.listDirectV5Relationships(), { code: "vaultLocked" });
    const reopened = applicationVault(initiatorHost);
    await reopened.unlock({ passphrase });
    const replay = await createBrowserDirectV5RelayPairing({ ...initiatorOptions, vault: reopened });
    const count = events.length;
    await assert.rejects(() => replay.advance(), /already reserved/);
    assert.deepEqual(await reopened.listDirectV5Relationships(), [{
      relationshipId,
      conversationId,
      relayEndpoint: relay.endpoint,
      receiveExpiresAt: initiatorSession.routes.localReceiveRoute.route.lease.expiresAt,
      sendExpiresAt: initiatorSession.routes.peerSendRoute.expiresAt
    }]);
    assert.equal(events.length, count);
    assert.equal(initiatorHost.anchor.generation, 4);
    const deliveryOptions = { relationshipId, pqc, relay };
    await assert.rejects(() => reopened.openDirectV5Messaging({
      ...deliveryOptions, relay: new NoctweaveRelayClient("https://different-relay.example")
    }), /differs from the committed route endpoint/);
    const outbound = await reopened.openDirectV5Messaging(deliveryOptions);
    const messageId = "00000000-0000-4000-8000-000000000001";
    const payload = new TextEncoder().encode("Exact send survives an ambiguous publish and restart.");
    assert.deepEqual(await outbound.prepareSend({ messageId, payload }), { messageId, counter: 1, status: "prepared" });
    assert.equal((await outbound.snapshot()).sendCounter, 1);
    await assert.rejects(() => outbound.prepareSend({ messageId, payload: Uint8Array.of(1) }), /different payload/);
    await assert.rejects(() => outbound.prepareSend({
      messageId: "00000000-0000-4000-8000-000000000002", payload
    }), /one pending send/);
    await assert.rejects(() => outbound.resumeSend(), /message response lost after append/);
    assert.equal((await outbound.snapshot()).pending.nextPacketIndex, 0);
    reopened.lock();
    await assert.rejects(() => outbound.resumeSend(), { code: "vaultLocked" });
    const recoveredVault = applicationVault(initiatorHost);
    try {
      await recoveredVault.unlock({ passphrase });
      const recovered = await recoveredVault.openDirectV5Messaging(deliveryOptions);
      assert.equal((await recovered.prepareSend({ messageId, payload })).status, "prepared");
      assert.deepEqual(await recovered.resumeSend(), { status: "relayAccepted", messageId });
      assert.equal((await recovered.prepareSend({ messageId, payload })).status, "relayAccepted");
      const deliveryState = await recovered.snapshot();
      assert.equal(deliveryState.pending, null);
      assert.equal(deliveryState.sendCounter, 1);
      assert.deepEqual(deliveryState.sent, [{ messageId, counter: 1 }]);
      const generation = initiatorHost.anchor.generation;
      assert.equal(await recovered.acknowledgeReceived(0), 0);
      await assert.rejects(() => recovered.acknowledgeReceived(1), /exceeds committed messages/);
      assert.equal(initiatorHost.anchor.generation, generation);

      const inbound = await responderVault.openDirectV5Messaging(deliveryOptions);
      assert.deepEqual((await inbound.syncReceive()).received, [{ counter: 1, payload }]);
      const fragmented = new Uint8Array(6_000).fill(0x86);
      const fragmentedID = "00000000-0000-4000-8000-000000000002";
      await recovered.prepareSend({ messageId: fragmentedID, payload: fragmented });
      faults.dropNextAppend = true;
      await assert.rejects(() => recovered.resumeSend(), /message response lost after append/);
      assert.deepEqual((await inbound.syncReceive({ limit: 1 })).received, []);
      assert.equal((await inbound.snapshot()).receiveCounter, 1);
      assert.deepEqual(await inbound.maintainReceiveRoute(), { status: "current" });

      let clock = Date.now() + 10_000;
      t.mock.method(Date, "now", () => clock);
      faults.dropNextRenew = true;
      await assert.rejects(() => inbound.maintainReceiveRoute({ allowEarlyRenewal: true }), /renew response lost/);
      responderVault.lock();
      const responderReopened = applicationVault(responderHost);
      try {
        await responderReopened.unlock({ passphrase });
        let receiver = await responderReopened.openDirectV5Messaging(deliveryOptions);
        faults.dropNextAppend = true;
        await assert.rejects(() => receiver.maintainReceiveRoute(), /message response lost after append/);
        assert.deepEqual(faults.renewals, [faults.renewals[0], faults.renewals[0]]);
        responderReopened.lock();
        await responderReopened.unlock({ passphrase });
        receiver = await responderReopened.openDirectV5Messaging(deliveryOptions);

        assert.deepEqual(await recovered.resumeSend(), { status: "relayAccepted", messageId: fragmentedID });
        const beforeBadPage = responderHost.anchor.generation;
        faults.nextBatchRevision = 2;
        await assert.rejects(() => receiver.syncReceive(), /exceeds the installed route lease revision/);
        assert.equal(responderHost.anchor.generation, beforeBadPage);
        assert.deepEqual((await receiver.syncReceive()).received, [{ counter: 2, payload: fragmented }]);

        assert.deepEqual(await receiver.maintainReceiveRoute(), { status: "renewed" });
        assert.deepEqual((await recovered.syncReceive()).received, []);
        assert.equal((await recovered.snapshot()).receiveCounter, 0);
        assert.equal((await recoveredVault.listDirectV5Relationships())[0].sendExpiresAt, faults.renewals[0].newExpiry);
        assert.equal(await recovered.publishPendingReceipt(), false);
        assert.equal((await recovered.snapshot()).peerReceivedThrough, 0);
        faults.dropNextAppend = true;
        await assert.rejects(() => receiver.publishPendingReceipt(), /message response lost after append/);
        assert.equal((await receiver.snapshot()).sendCounter, 0);
        assert.deepEqual((await recovered.syncReceive()).received, []);
        assert.equal((await recovered.snapshot()).peerReceivedThrough, 0);
        assert.equal((await recovered.snapshot()).receiveCounter, 0);
        responderReopened.lock();
        await responderReopened.unlock({ passphrase });
        receiver = await responderReopened.openDirectV5Messaging(deliveryOptions);
        assert.equal(await receiver.publishPendingReceipt(), true);
        assert.equal(await receiver.publishPendingReceipt(), false);
        assert.equal((await receiver.snapshot()).sendCounter, 0);
        assert.deepEqual((await recovered.syncReceive()).received, []);
        const confirmed = await recovered.snapshot();
        assert.equal(confirmed.peerReceivedThrough, 2);
        assert.equal(confirmed.receiveCounter, 0);

        const pendingID = "00000000-0000-4000-8000-000000000003";
        await recovered.prepareSend({ messageId: pendingID, payload });
        faults.dropAppendAfter = (await recovered.snapshot()).pending.packetCount - 1;
        await assert.rejects(() => recovered.resumeSend(), /message response lost after append/);
        assert.deepEqual((await receiver.syncReceive()).received, [{ counter: 3, payload }]);
        assert.equal(await receiver.publishPendingReceipt(), true);
        assert.deepEqual((await recovered.syncReceive()).received, []);
        const proved = await recovered.snapshot();
        assert.equal(proved.peerReceivedThrough, 3);
        assert.equal(proved.pending, null);
        assert.equal(proved.sent.at(-1).messageId, pendingID);

        const oldLocalExpiry = Date.parse(initiatorSession.routes.localReceiveRoute.route.lease.expiresAt);
        const oldPeerExpiry = Date.parse(initiatorSession.routes.peerSendRoute.expiresAt);
        clock = Math.max(oldLocalExpiry, oldPeerExpiry) + 1_000;
        const lateMessageID = "00000000-0000-4000-8000-000000000004";
        await recovered.prepareSend({ messageId: lateMessageID, payload });
        assert.deepEqual(await recovered.resumeSend(), { status: "relayAccepted", messageId: lateMessageID });
        const beforeRollback = responderHost.anchor.generation;
        faults.nextBatchRevision = 0;
        await assert.rejects(() => receiver.syncReceive(), /rolls back the observed route lease revision/);
        assert.equal(responderHost.anchor.generation, beforeRollback);
        assert.deepEqual((await receiver.syncReceive()).received, [{ counter: 4, payload }]);
        const beforeExpired = events.length;
        await assert.rejects(() => recovered.maintainReceiveRoute({ allowEarlyRenewal: true }), /outside its active lease/);
        assert.equal(events.length, beforeExpired);
        // The receiver can extend its own still-live lease and preserve the control while its peer's route is inactive.
        assert.deepEqual(await receiver.maintainReceiveRoute(), { status: "deferred" });
        assert.deepEqual(events.slice(beforeExpired), ["renew"]);
        clock = Date.parse(faults.renewals.at(-1).newExpiry);
        await assert.rejects(() => receiver.maintainReceiveRoute(), /outside its active lease/);
        assert.deepEqual(events.slice(beforeExpired), ["renew"]);
      } finally {
        responderReopened.lock();
      }
    } finally {
      recoveredVault.lock();
    }
  } finally {
    initiatorAuthority.secretKey.fill(0);
    responderAuthority.secretKey.fill(0);
    initiatorVault.lock();
    responderVault.lock();
  }
});

test("browser Direct v5 route recovery anchors exact publication and replays only the retained suffix", async (t) => {
  t.mock.timers.enable({ apis: ["Date"] });
  const { initiatorHost, responderHost, initiatorVault, responderVault, options, faults } = await recoverableVaultPair(t);
  let outbound = await initiatorVault.openDirectV5Messaging(options);
  const inbound = await responderVault.openDirectV5Messaging(options);
  await assert.rejects(() => outbound.createRecoveryInvitation(), /both current routes to have expired/);
  const messages = [1, 2, 3].map((counter) => ({
    messageId: `00000000-0000-4000-8000-00000000000${counter}`,
    payload: new Uint8Array(counter === 2 ? 6_000 : 16).fill(counter)
  }));
  await outbound.prepareSend(messages[0]);
  await assert.rejects(() => outbound.resumeSend(), /message response lost after append/);
  await outbound.resumeSend();
  assert.deepEqual((await inbound.syncReceive()).received, [{ counter: 1, payload: messages[0].payload }]);
  await inbound.acknowledgeReceived(1);
  await outbound.prepareSend(messages[1]);
  await outbound.resumeSend();
  await outbound.prepareSend(messages[2]);

  const [oldRelationship] = await initiatorVault.listDirectV5Relationships();
  t.mock.timers.setTime(Math.max(Date.parse(oldRelationship.receiveExpiresAt), Date.parse(oldRelationship.sendExpiresAt)) + 1_000);
  const invite = await inbound.createRecoveryInvitation();
  t.after(() => invite.fill(0));
  assert.deepEqual(await inbound.createRecoveryInvitation(), invite);
  assert.equal(await outbound.acceptRecoveryInvitation(invite), 1);
  assert.deepEqual(await outbound.advanceRouteRecovery(), { status: "advanced" });
  assert.deepEqual(await outbound.advanceRouteRecovery(), { status: "advanced" });
  faults.dropNextRendezvousAppend = true;
  await assert.rejects(() => outbound.advanceRouteRecovery(), /recovery response lost after append/);
  initiatorVault.lock();
  const unlocked = await initiatorVault.unlock({ passphrase });
  outbound = await initiatorVault.openDirectV5Messaging(options);
  assert.equal(await outbound.acceptRecoveryInvitation(invite), 1);
  assert.deepEqual(await outbound.advanceRouteRecovery(), { status: "advanced" });
  let recoveredOutbound, recoveredInbound;
  for (let step = 0; step < 16 && (!recoveredOutbound || !recoveredInbound); step++) {
    if (!recoveredOutbound) recoveredOutbound = (await outbound.advanceRouteRecovery()).status === "recovered";
    if (!recoveredInbound) recoveredInbound = (await inbound.advanceRouteRecovery()).status === "recovered";
  }
  assert.ok(recoveredOutbound && recoveredInbound);
  const [after] = await initiatorVault.listDirectV5Relationships();
  assert.equal(after.relationshipId, oldRelationship.relationshipId);
  assert.equal(after.conversationId, oldRelationship.conversationId);
  assert.ok(Date.parse(after.sendExpiresAt) > Date.parse(oldRelationship.sendExpiresAt));
  let [state] = (await readInitialMessagingState(initiatorHost.currentRecord(), unlocked.encryptedStore)).sessions;
  assert.equal(state.installedRouteRecovery.generation, 1);
  assert.equal(state.installedRouteRecovery.retiredRouteIDs.length, 2);
  assert.equal(Object.hasOwn(state, "routeRecovery"), false);
  assert.equal(state.delivery.routeReplay.nextCounter, 1);
  assert.equal(state.delivery.receipts.confirmedThrough, 0);
  assert.equal(state.snapshot.sendCounter, 3);
  const exactEnvelopes = structuredClone(state.delivery.receipts.unconfirmed);
  const staleHost = new AtomicApplicationSlotHost();
  staleHost.anchor = structuredClone(responderHost.anchor);
  staleHost.highWatermark = staleHost.anchor.generation;
  staleHost.records = structuredClone(responderHost.records);
  faults.dropNextAppend = true;
  await assert.rejects(() => outbound.replayRecoveredMessages(), /message response lost after append/);
  [state] = (await readInitialMessagingState(initiatorHost.currentRecord(), unlocked.encryptedStore)).sessions;
  assert.deepEqual(state.delivery.receipts.unconfirmed, exactEnvelopes);
  assert.equal(state.delivery.routeReplay.publication.nextPacketIndex, 0);
  initiatorVault.lock();
  await initiatorVault.unlock({ passphrase });
  outbound = await initiatorVault.openDirectV5Messaging(options);
  assert.equal((await outbound.replayRecoveredMessages()).status, "complete");
  assert.deepEqual((await inbound.syncReceive()).received, [
    { counter: 2, payload: messages[1].payload }, { counter: 3, payload: messages[2].payload }
  ]);
  assert.equal((await outbound.snapshot()).sendCounter, 3);
  assert.equal((await outbound.snapshot()).pending, null);
  assert.equal(await inbound.publishPendingReceipt(), true);
  await outbound.syncReceive();
  assert.equal((await outbound.snapshot()).peerReceivedThrough, 3);

  const staleVault = applicationVault(staleHost);
  t.after(() => staleVault.lock());
  await staleVault.unlock({ passphrase });
  const stalePeer = await staleVault.openDirectV5Messaging(options);
  assert.equal((await stalePeer.snapshot()).receiveCounter, 1);
  t.mock.timers.setTime(Math.max(Date.parse(after.receiveExpiresAt), Date.parse(after.sendExpiresAt)) + 1_000);
  assert.deepEqual(await outbound.advanceRouteRecovery(), { status: "idle" });
  const rejectedInvite = await stalePeer.createRecoveryInvitation();
  t.after(() => rejectedInvite.fill(0));
  assert.equal(await outbound.acceptRecoveryInvitation(rejectedInvite), 2);
  for (let stage = 0; stage < 3; stage++) {
    assert.deepEqual(await stalePeer.advanceRouteRecovery(), { status: "advanced" });
    assert.deepEqual(await outbound.advanceRouteRecovery(), { status: "advanced" });
  }
  const generationBeforeRollback = initiatorHost.anchor.generation;
  await assert.rejects(() => outbound.advanceRouteRecovery(), /checkpoint rolls back authenticated delivery/);
  assert.equal(initiatorHost.anchor.generation, generationBeforeRollback);
  assert.deepEqual((await initiatorVault.listDirectV5Relationships())[0], after);
  assert.equal((await outbound.snapshot()).peerReceivedThrough, 3);
});

test("browser Direct v5 stores typed attachments privately and fetches only verified media on explicit request", async (t) => {
  t.mock.timers.enable({ apis: ["Date"] });
  const { initiatorHost, initiatorVault, responderVault, options, faults } = await recoverableVaultPair(t);
  const outbound = await initiatorVault.openDirectV5Messaging(options);
  let inbound = await responderVault.openDirectV5Messaging(options);
  const crypto = new WebCryptoPrimitives();
  const file = new Uint8Array(directV5AttachmentLimits.chunkSize + 5).fill(71);
  const descriptor = await createDirectV5AttachmentDescriptor({ crypto, bytes: file, mimeType: "text/html", ttlSeconds: 604_800 });
  const descriptorWire = encodeDirectV5AttachmentDescriptor(descriptor);
  t.after(() => descriptorWire.fill(0));
  await outbound.prepareSend({ messageId: "00000000-0000-4000-8000-000000000001", payload: descriptorWire });
  await assert.rejects(() => outbound.resumeSend(), /message response lost after append/);
  await outbound.resumeSend();

  initiatorVault.lock();
  const opened = await initiatorVault.unlock({ passphrase });
  const [sender] = (await readInitialMessagingState(initiatorHost.currentRecord(), opened.encryptedStore)).sessions;
  const snapshot = unpackDirectV5SessionSnapshot(sender.snapshot);
  const state = await restoreDirectV5MessageSessionState({ snapshot, pqc: options.pqc });
  wipeDirectV5SnapshotSecrets(snapshot);
  const typed = await state.sealAttachment(descriptorWire);
  t.after(() => { typed.wire.fill(0); disposeDirectV5MessageSessionState(state); disposeDirectV5MessageSessionState(typed.state); });
  const route = sender.routes.peerSendRoute;
  const bundle = await sealOpaqueRouteBundleV2({ crypto, payload: typed.wire, routeRevision: directV5PacketEpoch,
    paddingBucket: route.policy.paddingBucket, payloadKey: route.payloadKey,
    sendAuthority: { routeID: route.routeID, sendCapability: route.sendCapability } });
  for (const packet of bundle.packets) await options.relay.enqueueOpaqueRoute({ packet, sendCapability: route.sendCapability }, { crypto });

  const { relationshipId, conversationId, transcriptHash } = sender.snapshot;
  const binding = { relationshipId, conversationId, transcriptHash, sender: "initiator" };
  const parts = [];
  for (const [chunkIndex, plaintext] of [file.subarray(0, directV5AttachmentLimits.chunkSize), file.subarray(directV5AttachmentLimits.chunkSize)].entries()) {
    parts.push(await sealDirectV5AttachmentChunk({ crypto, binding, descriptor, chunkIndex, plaintext }));
  }
  const capability = await deriveDirectV5AttachmentBlobCapability({ crypto, binding, descriptor });
  t.after(() => { capability.fill(0); for (const chunk of parts) chunk.fill(0); });
  faults.media = { blobID: descriptor.metadata.id.toLowerCase(), blobCapability: base64(capability), parts, fetched: [] };
  const attachmentEvent = { counter: 2, kind: "attachment", attachment: descriptor.metadata };
  assert.deepEqual((await inbound.syncReceive()).received, [{ counter: 1, payload: descriptorWire }, attachmentEvent]);
  assert.deepEqual(faults.media.fetched, []);

  responderVault.lock();
  await responderVault.unlock({ passphrase });
  inbound = await responderVault.openDirectV5Messaging(options);
  assert.deepEqual((await inbound.snapshot()).inbox, [{ counter: 1, payload: descriptorWire }, attachmentEvent]);
  await assert.rejects(() => inbound.fetchAttachment({ counter: 1 }), /protected inbox/);
  assert.deepEqual(faults.media.fetched, []);
  const [relationship] = await responderVault.listDirectV5Relationships();
  t.mock.timers.setTime(Math.max(Date.parse(relationship.receiveExpiresAt), Date.parse(relationship.sendExpiresAt)) + 1_000);
  const recovery = await inbound.createRecoveryInvitation();
  recovery.fill(0);
  faults.media.corrupt = true;
  await assert.rejects(() => inbound.fetchAttachment({ counter: 2 }));
  faults.media.corrupt = false;
  const downloaded = await inbound.fetchAttachment({ counter: 2 });
  assert.deepEqual(downloaded, { attachment: descriptor.metadata, bytes: file });
  downloaded.bytes.fill(0);
  assert.deepEqual(faults.media.fetched, [0, 0, 1]);

  let release, started;
  const waiting = new Promise((resolve) => { release = resolve; });
  const requestStarted = new Promise((resolve) => { started = resolve; });
  faults.media.wait = () => { started(); return waiting; };
  const staleDownload = assert.rejects(() => inbound.fetchAttachment({ counter: 2 }), /protected inbox/);
  try {
    await requestStarted;
    await inbound.acknowledgeReceived(2);
  } finally {
    release();
  }
  await staleDownload;
  assert.deepEqual(faults.media.fetched, [0, 0, 1, 0]);
});

test("browser Direct v5 anchors an attachment upload before I/O and resumes exact requests after reopen", async (t) => {
  t.mock.timers.enable({ apis: ["Date"] });
  const { initiatorHost, initiatorVault, responderVault, options, faults, events } = await recoverableVaultPair(t);
  let sender = await initiatorVault.openDirectV5Messaging(options);
  const receiver = await responderVault.openDirectV5Messaging(options);
  const bytes = new Uint8Array(directV5AttachmentLimits.chunkSize + 5).fill(42);
  const input = { messageId: "00000000-0000-4000-8000-000000000001", bytes, mimeType: "text/plain", ttlSeconds: 60 };
  const text = { messageId: "00000000-0000-4000-8000-000000000002", payload: Uint8Array.of(7) };
  const requests = [];
  const initialAnchor = initiatorHost.anchor.generation;
  const relay = faults.mediaUpload = { requests, blobs: new Map(), dropCreate: true,
    observe(method) {
      if (method === "create") assert.ok(initiatorHost.anchor.generation > initialAnchor);
    } };
  await assert.rejects(() => sender.enqueueAttachment({ ...input, bytes: new Uint8Array(maximumBrowserDirectV5AttachmentSendBytes + 1) }), /2 MiB/);
  await assert.rejects(() => sender.enqueueAttachment({ ...input, mimeType: "text/plain\n" }), /MIME/);
  t.mock.method(initiatorHost, "commit", async () => { throw new Error("test upload stage write failed"); }, { times: 1 });
  await assert.rejects(() => sender.enqueueAttachment(input), /test upload stage write failed/);
  assert.equal(initiatorHost.anchor.generation, initialAnchor);
  assert.deepEqual(requests, []);
  await assert.rejects(() => sender.enqueueAttachment(input), /create receipt lost/);
  assert.equal((await sender.snapshot()).sendCounter, 0);
  assert.equal((await sender.snapshot()).pending, null);
  assert.deepEqual((await sender.snapshot()).attachmentUpload,
    { messageId: input.messageId, uploadedChunks: 0, chunkCount: 2, expiresAt: null });
  await assert.rejects(() => sender.prepareSend(text), /unfinished attachment upload/);
  await assert.rejects(() => sender.prepareSend({ ...text, messageId: input.messageId }), /different payload/);
  await assert.rejects(() => sender.enqueueAttachment({ ...input, bytes: new Uint8Array(bytes.length).fill(43) }), /different payload/);
  assert.equal(requests.length, 1);

  initiatorVault.lock();
  const reopened = await initiatorVault.unlock({ passphrase });
  sender = await initiatorVault.openDirectV5Messaging(options);
  const readProtected = async () => (await readInitialMessagingState(initiatorHost.currentRecord(), reopened.encryptedStore)).sessions[0];
  const firstIntent = (await readProtected()).delivery.attachmentUpload;
  relay.dropChunk = 1;
  await assert.rejects(() => sender.retryAttachmentUpload({ messageId: input.messageId }), /upload receipt lost/);
  const committed = await readProtected();
  assert.equal(committed.snapshot.sendCounter, 0);
  assert.equal(committed.delivery.attachmentUpload.uploadedChunks, 1);
  assert.equal(committed.delivery.attachmentUpload.descriptorWire, firstIntent.descriptorWire);
  assert.deepEqual(committed.delivery.attachmentUpload.chunks, firstIntent.chunks);
  assert.deepEqual(requests[0], requests[1]);
  assert.equal(requests[3][1].idempotencyKey, firstIntent.chunks[1].idempotencyKey);
  assert.equal(requests[3][1].payload, firstIntent.chunks[1].payload);
  assert.deepEqual((await receiver.syncReceive()).received, []);

  initiatorVault.lock();
  await initiatorVault.unlock({ passphrase });
  sender = await initiatorVault.openDirectV5Messaging(options);
  const prepared = await sender.retryAttachmentUpload({ messageId: input.messageId });
  assert.deepEqual(prepared, { messageId: input.messageId, counter: 1, status: "prepared",
    attachmentExpiresAt: committed.delivery.attachmentUpload.expiresAt });
  assert.deepEqual(requests[3], requests[4]);
  assert.equal((await sender.snapshot()).attachmentUpload, undefined);
  assert.equal((await sender.snapshot()).pending.attachmentExpiresAt, prepared.attachmentExpiresAt);
  assert.deepEqual(await sender.enqueueAttachment(input), prepared);
  assert.deepEqual(await sender.retryAttachmentUpload({ messageId: input.messageId }), prepared);
  await assert.rejects(() => sender.cancelAttachmentUpload({ messageId: input.messageId }), /no longer current/);
  const competing = await initiatorVault.openDirectV5Messaging(options);
  await assert.rejects(() => competing.resumeSend({ messageId: input.messageId }), /message response lost after append/);
  await competing.resumeSend({ messageId: input.messageId });
  await competing.prepareSend(text);
  const networkCount = events.length;
  assert.deepEqual(await sender.resumeSend({ messageId: prepared.messageId }), { messageId: prepared.messageId, status: "relayAccepted" });
  assert.deepEqual(await sender.resumeSend({ messageId: "00000000-0000-4000-8000-000000000003" }), { status: "idle" });
  assert.equal(events.length, networkCount);
  assert.equal((await sender.snapshot()).pending.messageId, text.messageId);
  assert.deepEqual(await sender.enqueueAttachment(input), { ...prepared, status: "relayAccepted" });
  assert.deepEqual(await sender.retryAttachmentUpload({ messageId: input.messageId }), { ...prepared, status: "relayAccepted" });
  assert.equal(requests.length, 5);
  const { received: [event] } = await receiver.syncReceive();
  assert.equal(event.counter, 1);
  assert.equal(event.kind, "attachment");
  assert.equal(event.attachment.mimeType, input.mimeType);
  const retrieved = await receiver.fetchAttachment({ counter: 1 });
  assert.deepEqual(retrieved.bytes, bytes);
  retrieved.bytes.fill(0);
});

test("browser Direct v5 cancels expired unfinished uploads and publishes a prepared descriptor after media expiry", async (t) => {
  t.mock.timers.enable({ apis: ["Date"] });
  const { initiatorVault, responderVault, options, faults } = await recoverableVaultPair(t);
  const sender = await initiatorVault.openDirectV5Messaging(options);
  const receiver = await responderVault.openDirectV5Messaging(options);
  const input = { messageId: "00000000-0000-4000-8000-000000000001", bytes: new Uint8Array(maximumBrowserDirectV5AttachmentSendBytes),
    mimeType: "application/octet-stream", ttlSeconds: 60 };
  const requests = [];
  faults.mediaUpload = { requests, blobs: new Map(), dropChunk: 0 };
  await assert.rejects(() => sender.enqueueAttachment(input), /upload receipt lost/);
  t.mock.timers.setTime(Date.parse((await sender.snapshot()).attachmentUpload.expiresAt));
  await assert.rejects(() => sender.retryAttachmentUpload({ messageId: input.messageId }), /upload has expired/);
  assert.equal(requests.length, 2);
  assert.equal((await sender.snapshot()).sendCounter, 0);
  await sender.cancelAttachmentUpload({ messageId: input.messageId });
  const text = { messageId: input.messageId, payload: Uint8Array.of(7) };
  assert.equal((await sender.prepareSend(text)).counter, 1);
  await assert.rejects(() => sender.enqueueAttachment(input), /different payload/);
  await assert.rejects(() => sender.resumeSend(), /message response lost after append/);
  await sender.resumeSend();

  const next = { ...input, messageId: "00000000-0000-4000-8000-000000000002", bytes: Uint8Array.of(4, 8) };
  const prepared = await sender.enqueueAttachment(next);
  assert.equal(prepared.counter, 2);
  t.mock.timers.setTime(Date.parse(prepared.attachmentExpiresAt));
  assert.deepEqual(await sender.enqueueAttachment(next), prepared);
  await sender.resumeSend();
  const { received } = await receiver.syncReceive();
  assert.deepEqual(received[0], { counter: 1, payload: text.payload });
  assert.equal(received[1].kind, "attachment");
  assert.equal(received[1].counter, 2);
  await assert.rejects(() => receiver.fetchAttachment({ counter: 2 }), /test media blob expired/);
});

test("browser Direct v5 stale attachment flows cannot adopt a restaged blob", { timeout: 10_000 }, async (t) => {
  t.mock.timers.enable({ apis: ["Date"] });
  const { initiatorVault, responderVault, options, faults } = await recoverableVaultPair(t);
  const sender = await initiatorVault.openDirectV5Messaging(options);
  const competing = await initiatorVault.openDirectV5Messaging(options);
  const receiver = await responderVault.openDirectV5Messaging(options);
  const input = { messageId: "00000000-0000-4000-8000-000000000001", bytes: Uint8Array.of(4, 8),
    mimeType: "application/octet-stream", ttlSeconds: 60 };
  const { messageId } = input;
  const replies = [1, 2].map(() => {
    let start, release;
    const started = new Promise((resolve) => { start = resolve; });
    const hold = new Promise((resolve) => { release = resolve; });
    return { start, started, hold, release };
  });
  const requests = [];
  let createCount = 0;
  faults.mediaUpload = { requests, blobs: new Map(), observe(method, request) {
    if (method !== "create") return;
    const reply = replies[createCount++];
    reply?.start(request.blobID);
    return reply?.hold;
  } };

  const firstStale = assert.rejects(() => sender.enqueueAttachment(input), /attachment upload is no longer current/);
  try {
    const firstBlob = await replies[0].started;
    await competing.cancelAttachmentUpload({ messageId });
    const secondStale = assert.rejects(() => competing.enqueueAttachment(input), /attachment upload is no longer current/);
    const secondBlob = await replies[1].started;
    assert.notEqual(firstBlob, secondBlob);
    replies[0].release();
    await firstStale;
    assert.equal((await sender.snapshot()).sendCounter, 0);
    assert.equal((await sender.snapshot()).attachmentUpload.expiresAt, null);

    await sender.cancelAttachmentUpload({ messageId });
    const prepared = await sender.enqueueAttachment(input);
    replies[1].release();
    await secondStale;
    const [[, upload]] = requests.filter(([method]) => method === "upload");
    assert.deepEqual(requests.map(([method]) => method), ["create", "create", "create", "upload"]);
    assert.notEqual(upload.blobID, firstBlob);
    assert.notEqual(upload.blobID, secondBlob);
    assert.deepEqual(await competing.retryAttachmentUpload({ messageId }), prepared);
    assert.equal(Object.hasOwn(prepared, "attachmentBlobId"), false);
    assert.equal(prepared.counter, 1);
    await assert.rejects(() => sender.resumeSend({ messageId }), /message response lost after append/);
    await sender.resumeSend({ messageId });
    const { received: [event] } = await receiver.syncReceive();
    assert.equal(event.attachment.id.toLowerCase(), upload.blobID);
  } finally {
    for (const reply of replies) reply.release();
  }
});

test("browser Direct v5 recovers a committed retention gap while both predecessor leases are live", async (t) => {
  const { initiatorVault, responderVault, options, faults, events } = await recoverableVaultPair(t);
  const sender = await initiatorVault.openDirectV5Messaging(options);
  let receiver = await responderVault.openDirectV5Messaging(options);
  const [before] = await responderVault.listDirectV5Relationships();
  const messages = [1, 2, 3, 4].map((counter) => ({
    messageId: "00000000-0000-4000-8000-00000000000" + counter,
    payload: new Uint8Array(16).fill(counter)
  }));
  await sender.prepareSend(messages[0]);
  await assert.rejects(() => sender.resumeSend(), /message response lost after append/);
  await sender.resumeSend();
  assert.deepEqual((await receiver.syncReceive()).received, [{ counter: 1, payload: messages[0].payload }]);
  const { id } = faults.syncCalls.at(-1);
  await receiver.acknowledgeReceived(1);
  await receiver.publishPendingReceipt();
  await sender.syncReceive();
  assert.equal((await sender.snapshot()).peerReceivedThrough, 1);
  for (const message of messages.slice(1, 3)) {
    await sender.prepareSend(message);
    await sender.resumeSend();
  }

  faults.nextOpaqueSyncConflict = true;
  await assert.rejects(() => receiver.syncReceive(), { code: "conflict" });
  const committedCursor = faults.syncCalls.at(-2).after;
  const committedSequence = Buffer.from(committedCursor.rawValue, "base64").readUInt32BE();
  const floor = committedSequence + 1;
  await assert.rejects(() => receiver.createRecoveryInvitation(), /expired or a local retention gap/);
  faults.retentionFloors.set(id, floor);
  const firstProbeCall = faults.syncCalls.length;
  const firstRelayEvent = events.length;
  await assert.rejects(() => receiver.syncReceive(), (error) => {
    assert.equal(error.code, "routeGapDetected");
    assert.equal(error.gapState.reason, "retentionExpired");
    assert.equal(error.gapState.expectedSequence, committedSequence);
    assert.equal(error.gapState.retentionFloorSequence, floor);
    return true;
  });
  assert.deepEqual(faults.syncCalls.slice(firstProbeCall), [
    { id, after: committedCursor, limit: 16 }, { id, after: null, limit: 1 }
  ]);
  assert.deepEqual(events.slice(firstRelayEvent), ["sync", "sync"]);
  assert.equal((await receiver.snapshot()).receiveCounter, 1);
  responderVault.lock();
  await responderVault.unlock({ passphrase });
  receiver = await responderVault.openDirectV5Messaging(options);
  const probeEvents = events.length;
  await assert.rejects(() => receiver.syncReceive(), { code: "routeGapDetected" });
  assert.equal(events.length, probeEvents);
  await assert.rejects(() => sender.createRecoveryInvitation(), /expired or a local retention gap/);
  await sender.prepareSend(messages[3]);
  let appended, release;
  const oldAppend = new Promise((resolve) => { appended = resolve; });
  const oldResponse = new Promise((resolve) => { release = resolve; });
  faults.waitAfterNextAppend = async () => { appended(); await oldResponse; };
  t.after(() => release());
  const lateSend = sender.resumeSend();
  void lateSend.catch(() => {});
  await oldAppend;
  const invitation = await receiver.createRecoveryInvitation();
  t.after(() => invitation.fill(0));
  assert.equal(JSON.parse(Buffer.from(invitation).toString("utf8")).body.payload.cause, "retention-loss");
  assert.equal(await sender.acceptRecoveryInvitation(invitation), 1);
  let recoveredSender, recoveredReceiver;
  for (let step = 0; step < 16 && (!recoveredSender || !recoveredReceiver); step++) {
    if (!recoveredSender) recoveredSender = (await sender.advanceRouteRecovery()).status === "recovered";
    if (!recoveredReceiver) recoveredReceiver = (await receiver.advanceRouteRecovery()).status === "recovered";
  }
  assert.ok(recoveredSender && recoveredReceiver);
  assert.ok(Date.now() < Math.min(Date.parse(before.receiveExpiresAt), Date.parse(before.sendExpiresAt)));
  assert.equal((await receiver.snapshot()).receiveCounter, 1);
  assert.equal((await sender.snapshot()).sendCounter, 4);
  const pending = (await sender.snapshot()).pending;
  assert.equal(pending.nextPacketIndex, 0);
  release();
  await assert.rejects(lateSend, /recovery or retained envelope replay is in progress/);
  assert.deepEqual((await sender.snapshot()).pending, pending);
  assert.equal((await sender.replayRecoveredMessages()).status, "complete");
  assert.deepEqual((await receiver.syncReceive()).received, [
    { counter: 2, payload: messages[1].payload }, { counter: 3, payload: messages[2].payload },
    { counter: 4, payload: messages[3].payload }
  ]);
  await receiver.publishPendingReceipt();
  await sender.syncReceive();
  assert.equal((await sender.snapshot()).peerReceivedThrough, 4);
  const [after] = await responderVault.listDirectV5Relationships();
  assert.equal(after.relationshipId, before.relationshipId);
  assert.equal(after.conversationId, before.conversationId);
});

test("browser Direct v5 requires a nil-cursor retention observation to start at its reported floor", async (t) => {
  const { initiatorVault, responderVault, options, faults, events } = await recoverableVaultPair(t);
  const sender = await initiatorVault.openDirectV5Messaging(options);
  const receiver = await responderVault.openDirectV5Messaging(options);
  await sender.prepareSend({ messageId: "00000000-0000-4000-8000-000000000001", payload: Uint8Array.of(1) });
  await assert.rejects(() => sender.resumeSend(), /message response lost after append/);
  await sender.resumeSend();

  faults.nextRetentionPage = { floor: 1, start: 2 };
  await assert.rejects(() => receiver.syncReceive(), /begins beyond its reported retention floor/);
  await assert.rejects(() => receiver.createRecoveryInvitation(), /expired or a local retention gap/);
  faults.nextRetentionPage = { floor: 1, start: 1, paddingBucket: 16_384 };
  await assert.rejects(() => receiver.syncReceive(), /packet padding differs from the installed route policy/);
  await assert.rejects(() => receiver.createRecoveryInvitation(), /expired or a local retention gap/);
  faults.nextRetentionPage = { floor: 1, start: 1 };
  const firstEvent = events.length;
  await assert.rejects(() => receiver.syncReceive(), { code: "routeGapDetected" });
  assert.deepEqual(events.slice(firstEvent), ["sync"]);
  assert.equal(faults.syncCalls.at(-1).after, null);
  assert.equal((await receiver.snapshot()).receiveCounter, 0);
  const invitation = await receiver.createRecoveryInvitation();
  t.after(() => invitation.fill(0));
  assert.equal(JSON.parse(Buffer.from(invitation).toString("utf8")).body.payload.cause, "retention-loss");
});

test("an in-flight browser Direct v5 renewal cannot update its predecessor after recovery is anchored", async (t) => {
  t.mock.timers.enable({ apis: ["Date"] });
  const { initiatorHost, initiatorVault, options, faults, events } = await recoverableVaultPair(t);
  const delivery = await initiatorVault.openDirectV5Messaging(options);
  const [old] = await initiatorVault.listDirectV5Relationships();
  t.mock.timers.setTime(Date.parse(old.receiveExpiresAt) - 1_000);
  let markStarted, release;
  const started = new Promise((resolve) => { markStarted = resolve; });
  const released = new Promise((resolve) => { release = resolve; });
  faults.waitAfterRenewalCommit = async () => {
    markStarted();
    await released;
  };
  t.after(() => release());
  const renewalRejected = assert.rejects(() => delivery.maintainReceiveRoute(), /route recovery is in progress/);
  await Promise.race([started, renewalRejected]);
  assert.equal(faults.renewals.length, 1);
  t.mock.timers.setTime(Math.max(Date.parse(old.receiveExpiresAt), Date.parse(old.sendExpiresAt)) + 1_000);
  const invitation = await delivery.createRecoveryInvitation();
  t.after(() => invitation.fill(0));
  const anchorBeforeReply = structuredClone(initiatorHost.anchor);
  const callsBeforeReply = events.length;
  release();
  await renewalRejected;
  assert.deepEqual(initiatorHost.anchor, anchorBeforeReply);
  assert.deepEqual(await initiatorVault.listDirectV5Relationships(), [old]);
  await assert.rejects(() => delivery.maintainReceiveRoute(), /route recovery is in progress/);
  await assert.rejects(() => delivery.syncReceive(), /route recovery is in progress/);
  assert.equal(events.length, callsBeforeReply);
  assert.deepEqual(await delivery.advanceRouteRecovery(), { status: "advanced" });
});

test("browser Direct v5 continues after carrier expiry from two staged grants without relay traffic", async (t) => {
  t.mock.timers.enable({ apis: ["Date"] });
  const { initiatorHost, responderHost, initiatorVault, responderVault, options, events } = await recoverableVaultPair(t);
  let initiator = await initiatorVault.openDirectV5Messaging(options);
  const responder = await responderVault.openDirectV5Messaging(options);
  const payload = new Uint8Array(5_000).fill(42);
  await initiator.prepareSend({ messageId: "00000000-0000-4000-8000-000000000002", payload });
  const expiresAt = await beginRecoveryForTest(initiatorVault, initiator, responder, t);
  for (let step = 0; step < 2; step++) {
    assert.deepEqual(await initiator.advanceRouteRecovery(), { status: "advanced" });
    assert.deepEqual(await responder.advanceRouteRecovery(), { status: "advanced" });
  }
  await assert.rejects(() => initiator.exportRecoveryContinuation(), /while the invitation can still be used/);
  const relayCalls = events.length;
  t.mock.timers.setTime(expiresAt);
  assert.deepEqual(await initiator.advanceRouteRecovery(), { status: "continuationRequired" });

  const first = await exportContinuationForTest(t, initiator);
  const atInitiator = initiatorHost.anchor.generation;
  await assert.rejects(() => initiator.acceptRecoveryContinuation(first), /authenticated/);
  assert.equal(initiatorHost.anchor.generation, atInitiator);
  const corrupted = Uint8Array.from(first);
  corrupted[corrupted.length - 1] ^= 1;
  const atResponder = responderHost.anchor.generation;
  await assert.rejects(() => responder.acceptRecoveryContinuation(corrupted), /authenticated/);
  assert.equal(responderHost.anchor.generation, atResponder);
  assert.deepEqual(await responder.acceptRecoveryContinuation(first), { status: "continuationRequired" });
  const second = await exportContinuationForTest(t, responder);
  assert.deepEqual(await initiator.acceptRecoveryContinuation(second), { status: "continuationRequired" });
  const third = await exportContinuationForTest(t, initiator);
  assert.deepEqual(await responder.acceptRecoveryContinuation(third), { status: "recovered", generation: 1 });
  const last = await exportContinuationForTest(t, responder);

  initiatorVault.lock();
  await initiatorVault.unlock({ passphrase });
  initiator = await initiatorVault.openDirectV5Messaging(options);
  assert.deepEqual(await initiator.acceptRecoveryContinuation(last), { status: "recovered", generation: 1 });
  const installed = initiatorHost.anchor.generation;
  assert.deepEqual(await initiator.acceptRecoveryContinuation(last), { status: "recovered", generation: 1 });
  assert.equal(initiatorHost.anchor.generation, installed);
  assert.equal(events.length, relayCalls);

  assert.equal((await initiator.snapshot()).sendCounter, 1);
  await assert.rejects(() => initiator.replayRecoveredMessages(), /message response lost after append/);
  assert.equal((await initiator.replayRecoveredMessages()).status, "complete");
  assert.deepEqual((await responder.syncReceive()).received, [{ counter: 1, payload }]);
  const [current] = await initiatorVault.listDirectV5Relationships();
  t.mock.timers.setTime(Date.parse(current.sendExpiresAt));
  await exportContinuationForTest(t, initiator);
});

test("browser Direct v5 retires an expired attempt before exporting and recovers with fresh routes", async (t) => {
  t.mock.timers.enable({ apis: ["Date"] });
  const { initiatorHost, responderHost, initiatorVault, responderVault, options, events, faults } = await recoverableVaultPair(t);
  let initiator = await initiatorVault.openDirectV5Messaging(options);
  const responder = await responderVault.openDirectV5Messaging(options);
  const payload = new Uint8Array(5_000).fill(17);
  await initiator.prepareSend({ messageId: "00000000-0000-4000-8000-000000000002", payload });
  const [oldRelationship] = await initiatorVault.listDirectV5Relationships();
  const start = Math.max(Date.parse(oldRelationship.receiveExpiresAt), Date.parse(oldRelationship.sendExpiresAt)) + 1_000;
  t.mock.timers.setTime(start);
  const invitation = await initiator.createRecoveryInvitation();
  t.after(() => invitation.fill(0));
  assert.equal(await responder.acceptRecoveryInvitation(invitation), 1);
  assert.deepEqual(await initiator.advanceRouteRecovery(), { status: "advanced" });
  for (let step = 0; step < 3; step++) {
    assert.deepEqual(await responder.advanceRouteRecovery(), { status: "advanced" });
  }
  let releaseCreate, createStarted;
  const started = new Promise((resolve) => { createStarted = resolve; });
  const hold = new Promise((resolve) => { releaseCreate = resolve; });
  t.after(releaseCreate);
  faults.waitAfterNextCreate = async () => { createStarted(); await hold; };
  const staleCreate = assert.rejects(() => initiator.advanceRouteRecovery(), /invitation expired/);
  await Promise.race([started, staleCreate]);
  initiator = await initiatorVault.openDirectV5Messaging(options);
  await assert.rejects(() => initiator.abandonExpiredRecovery(), /while the invitation can still be used/);
  await assert.rejects(() => initiator.exportRecoveryAbandonment(), /No locally anchored/);
  const callsBeforeRetirement = events.length;
  t.mock.timers.setTime(start + 300_000);
  assert.deepEqual(await initiator.advanceRouteRecovery(), { status: "abandonmentRequired" });
  assert.deepEqual(await responder.advanceRouteRecovery(), { status: "continuationRequired" });
  await assert.rejects(() => responder.abandonExpiredRecovery(), /local recovery grant has been staged/);
  const originalAnchor = structuredClone(initiatorHost.anchor);
  const failedCommit = t.mock.method(initiatorHost, "commit", async () => { throw new Error("fixture refused abandonment commit"); });
  await assert.rejects(() => initiator.abandonExpiredRecovery(), /fixture refused abandonment commit/);
  failedCommit.mock.restore();
  assert.deepEqual(initiatorHost.anchor, originalAnchor);
  await assert.rejects(() => initiator.exportRecoveryAbandonment(), /No locally anchored/);

  const certificate = await initiator.abandonExpiredRecovery();
  t.after(() => certificate.fill(0));
  assert.equal(initiatorHost.anchor.generation, originalAnchor.generation + 1);
  assert.deepEqual(await initiator.abandonExpiredRecovery(), certificate);
  await assert.rejects(() => initiator.acceptRecoveryAbandonment(certificate), /signature or session binding/);
  assert.deepEqual(await responder.acceptRecoveryAbandonment(certificate), { status: "abandoned" });
  const retiredAnchor = structuredClone(responderHost.anchor);
  assert.deepEqual(await responder.acceptRecoveryAbandonment(certificate), { status: "alreadyAbandoned" });
  assert.deepEqual(responderHost.anchor, retiredAnchor);
  assert.deepEqual(await initiator.advanceRouteRecovery(), { status: "idle" });
  assert.deepEqual(await responder.advanceRouteRecovery(), { status: "idle" });
  assert.equal(events.length, callsBeforeRetirement);
  const localRetiredAnchor = structuredClone(initiatorHost.anchor);
  releaseCreate();
  await staleCreate;
  assert.deepEqual(initiatorHost.anchor, localRetiredAnchor);

  initiatorVault.lock();
  const reopened = await initiatorVault.unlock({ passphrase });
  initiator = await initiatorVault.openDirectV5Messaging(options);
  assert.deepEqual(await initiator.exportRecoveryAbandonment(), certificate);
  const [retired] = (await readInitialMessagingState(initiatorHost.currentRecord(), reopened.encryptedStore)).sessions;
  assert.equal(retired.routeRecoveryAbandonments.length, 1);
  assert.equal(Object.hasOwn(retired, "routeRecovery"), false);
  assert.equal(retired.snapshot.sendCounter, 1);
  assert.equal(retired.delivery.receipts.unconfirmed.length, 1);

  t.mock.timers.setTime(start + 1_000);
  await assert.rejects(() => responder.acceptRecoveryInvitation(invitation), /has been abandoned/);
  assert.deepEqual(responderHost.anchor, retiredAnchor);
  t.mock.timers.setTime(start + 300_000);
  const fresh = await initiator.createRecoveryInvitation();
  t.after(() => fresh.fill(0));
  assert.equal(await responder.acceptRecoveryInvitation(fresh), 1);
  assert.deepEqual(await initiator.exportRecoveryAbandonment(), certificate);
  assert.deepEqual(await responder.acceptRecoveryAbandonment(certificate), { status: "alreadyAbandoned" });
  const [restarting] = (await readInitialMessagingState(initiatorHost.currentRecord(), reopened.encryptedStore)).sessions;
  assert.deepEqual(restarting.delivery.receipts.unconfirmed, retired.delivery.receipts.unconfirmed);
  assert.notEqual(restarting.routeRecovery.invitationDigest, retired.routeRecoveryAbandonments[0].invitationDigest);
  const abandonedHandles = retired.routeRecoveryAbandonments[0].freshRouteIDs.map(({ rawValue }) => rawValue);
  assert.ok(restarting.routeRecovery.freshRouteIDs.every(({ rawValue }) => !abandonedHandles.includes(rawValue)));

  for (let step = 0; step < 5; step++) {
    assert.deepEqual(await initiator.advanceRouteRecovery(), { status: "advanced" });
    assert.deepEqual(await responder.advanceRouteRecovery(), { status: "advanced" });
  }
  assert.deepEqual(await initiator.advanceRouteRecovery(), { status: "recovered", generation: 1 });
  assert.deepEqual(await responder.advanceRouteRecovery(), { status: "recovered", generation: 1 });
  await assert.rejects(() => initiator.replayRecoveredMessages(), /message response lost after append/);
  assert.equal((await initiator.replayRecoveredMessages()).status, "complete");
  assert.deepEqual((await responder.syncReceive()).received, [{ counter: 1, payload }]);
  const [restored] = await initiatorVault.listDirectV5Relationships();
  assert.equal(restored.relationshipId, oldRelationship.relationshipId);
  assert.equal(restored.conversationId, oldRelationship.conversationId);
  await assert.rejects(() => initiator.abandonExpiredRecovery(), /No expired Direct v5 recovery/);
  assert.deepEqual(await initiator.exportRecoveryAbandonment(), certificate);
});

test("browser Direct v5 anchors crossed retirements without canceling a newer attempt or an anchored pair", async (t) => {
  t.mock.timers.enable({ apis: ["Date"] });
  const { initiatorHost, responderHost, initiatorVault, responderVault, options, events } = await recoverableVaultPair(t);
  let initiator = await initiatorVault.openDirectV5Messaging(options);
  const responder = await responderVault.openDirectV5Messaging(options);
  const expiresAt = await beginRecoveryForTest(initiatorVault, initiator, responder, t);
  t.mock.timers.setTime(expiresAt);
  const local = await initiator.abandonExpiredRecovery();
  const peer = await responder.abandonExpiredRecovery();
  t.after(() => { local.fill(0); peer.fill(0); });
  const fresh = await initiator.createRecoveryInvitation();
  t.after(() => fresh.fill(0));
  assert.equal(await responder.acceptRecoveryInvitation(fresh), 1);
  assert.deepEqual(await initiator.acceptRecoveryAbandonment(peer), { status: "alreadyAbandoned" });
  assert.deepEqual(await responder.acceptRecoveryAbandonment(local), { status: "alreadyAbandoned" });
  assert.deepEqual(await initiator.createRecoveryInvitation(), fresh);
  assert.deepEqual(await initiator.exportRecoveryAbandonment(), local);
  assert.deepEqual(await responder.exportRecoveryAbandonment(), peer);

  for (let step = 0; step < 4; step++) {
    assert.deepEqual(await initiator.advanceRouteRecovery(), { status: "advanced" });
    assert.deepEqual(await responder.advanceRouteRecovery(), { status: "advanced" });
  }
  initiatorVault.lock();
  const reopened = await initiatorVault.unlock({ passphrase });
  initiator = await initiatorVault.openDirectV5Messaging(options);
  const [state] = (await readInitialMessagingState(initiatorHost.currentRecord(), reopened.encryptedStore)).sessions;
  assert.ok(state.routeRecovery.candidate);
  const snapshot = unpackDirectV5SessionSnapshot(state.snapshot);
  let session, certificate;
  try {
    session = await restoreDirectV5MessageSessionState({ snapshot, pqc: options.pqc });
    certificate = createDirectV5RecoveryAbandonment({ session, invitationDigest: state.routeRecovery.invitationDigest });
  } finally {
    wipeDirectV5SnapshotSecrets(snapshot);
    if (session) disposeDirectV5MessageSessionState(session);
  }
  t.after(() => certificate.fill(0));
  t.mock.timers.setTime(expiresAt + 300_000);
  const anchorBefore = structuredClone(responderHost.anchor);
  const relayCalls = events.length;
  await assert.rejects(() => responder.acceptRecoveryAbandonment(certificate), /already anchored the peer grant/);
  assert.deepEqual(responderHost.anchor, anchorBefore);
  assert.equal(events.length, relayCalls);
  assert.deepEqual(await responder.advanceRouteRecovery(), { status: "continuationRequired" });
});

test("browser Direct v5 proves abandonment of a missed invitation after the issuer staged a grant", async (t) => {
  t.mock.timers.enable({ apis: ["Date"] });
  const { initiatorVault, responderVault, options, events } = await recoverableVaultPair(t);
  let initiator = await initiatorVault.openDirectV5Messaging(options);
  const responder = await responderVault.openDirectV5Messaging(options);
  const [old] = await initiatorVault.listDirectV5Relationships();
  const start = Math.max(Date.parse(old.receiveExpiresAt), Date.parse(old.sendExpiresAt)) + 1_000;
  t.mock.timers.setTime(start);
  const invitation = await initiator.createRecoveryInvitation();
  t.after(() => invitation.fill(0));
  assert.deepEqual(await initiator.exportReservedRecoveryInvitation(), invitation);
  for (let step = 0; step < 3; step++) {
    assert.deepEqual(await initiator.advanceRouteRecovery(), { status: "advanced" });
  }
  await assert.rejects(() => responder.abandonExpiredRecovery(invitation), /while the invitation can still be used/);
  t.mock.timers.setTime(start + 300_000);

  initiatorVault.lock();
  await initiatorVault.unlock({ passphrase });
  initiator = await initiatorVault.openDirectV5Messaging(options);
  const before = events.length;
  const exact = await initiator.exportReservedRecoveryInvitation();
  t.after(() => exact.fill(0));
  assert.deepEqual(exact, invitation);
  assert.deepEqual(await initiator.advanceRouteRecovery(), { status: "continuationRequired" });
  await assert.rejects(() => responder.exportReservedRecoveryInvitation(), /No locally authored/);
  await assert.rejects(() => responder.abandonExpiredRecovery(), /No expired Direct v5 recovery/);
  const proof = await responder.abandonExpiredRecovery(exact);
  t.after(() => proof.fill(0));
  assert.deepEqual(await responder.abandonExpiredRecovery(exact), proof);
  assert.deepEqual(await initiator.acceptRecoveryAbandonment(proof), { status: "abandoned" });
  await assert.rejects(() => initiator.abandonExpiredRecovery(exact), /abandoned by the peer/);
  await assert.rejects(() => initiator.exportReservedRecoveryInvitation(), /No locally authored/);
  assert.equal(events.length, before);

  const retry = await initiator.createRecoveryInvitation();
  t.after(() => retry.fill(0));
  assert.equal(await responder.acceptRecoveryInvitation(retry), 1);
  await assert.rejects(() => responder.abandonExpiredRecovery(exact), /does not match the reserved/);
  assert.deepEqual(await responder.exportRecoveryAbandonment(), proof);
});

test("a browser already installed over the relay can finish its peer’s recovery after carrier expiry", async (t) => {
  t.mock.timers.enable({ apis: ["Date"] });
  const { initiatorVault, responderVault, responderHost, options, events } = await recoverableVaultPair(t);
  const initiator = await initiatorVault.openDirectV5Messaging(options);
  const responder = await responderVault.openDirectV5Messaging(options);
  const expiresAt = await beginRecoveryForTest(initiatorVault, initiator, responder, t);
  for (let step = 0; step < 5; step++) {
    assert.deepEqual(await initiator.advanceRouteRecovery(), { status: "advanced" });
    assert.deepEqual(await responder.advanceRouteRecovery(), { status: "advanced" });
  }
  assert.deepEqual(await responder.advanceRouteRecovery(), { status: "recovered", generation: 1 });
  t.mock.timers.setTime(expiresAt);
  const beforeExport = responderHost.anchor.generation;
  const relayCalls = events.length;
  const proof = await exportContinuationForTest(t, responder);
  assert.equal(responderHost.anchor.generation, beforeExport + 1);
  await exportContinuationForTest(t, responder);
  assert.equal(responderHost.anchor.generation, beforeExport + 1);
  assert.deepEqual(await initiator.acceptRecoveryContinuation(proof), { status: "recovered", generation: 1 });
  assert.equal(events.length, relayCalls);
});

test("browser Direct v5 exchanges expired staged grants and records an inactive lineage on both endpoints", async (t) => {
  t.mock.timers.enable({ apis: ["Date"] });
  const { initiatorVault, responderVault, options, events } = await recoverableVaultPair(t);
  const initiator = await initiatorVault.openDirectV5Messaging(options);
  const responder = await responderVault.openDirectV5Messaging(options);
  const carrierExpiry = await beginRecoveryForTest(initiatorVault, initiator, responder, t);
  for (let step = 0; step < 2; step++) {
    assert.deepEqual(await initiator.advanceRouteRecovery(), { status: "advanced" });
    assert.deepEqual(await responder.advanceRouteRecovery(), { status: "advanced" });
  }
  t.mock.timers.setTime(Date.now() + 86_400_000);
  const relayCalls = events.length;
  const replaced = { status: "replacementRequired", generation: 1 };
  assert.deepEqual(await responder.acceptRecoveryContinuation(await exportContinuationForTest(t, initiator)),
    { status: "continuationRequired" });
  assert.deepEqual(await initiator.acceptRecoveryContinuation(await exportContinuationForTest(t, responder)),
    { status: "continuationRequired" });
  t.mock.timers.setTime(carrierExpiry);
  assert.deepEqual(await responder.acceptRecoveryContinuation(await exportContinuationForTest(t, initiator)), replaced);
  assert.deepEqual(await initiator.acceptRecoveryContinuation(await exportContinuationForTest(t, responder)), replaced);
  assert.deepEqual(await initiator.advanceRouteRecovery(), replaced);
  assert.deepEqual(await responder.advanceRouteRecovery(), replaced);
  assert.equal(events.length, relayCalls);
});

test("browser Direct v5 converges on expired replacement lineage and replays exact envelopes on fresh routes", async (t) => {
  t.mock.timers.enable({ apis: ["Date"] });
  const { initiatorVault, responderVault, initiatorHost, responderHost, options, events } = await recoverableVaultPair(t);
  let initiator = await initiatorVault.openDirectV5Messaging(options);
  const responder = await responderVault.openDirectV5Messaging(options);
  const queued = { messageId: "00000000-0000-4000-8000-000000000002", payload: new Uint8Array(5_000).fill(53) };
  const sent = { messageId: "00000000-0000-4000-8000-000000000003", payload: new Uint8Array(83).fill(87) };
  await initiator.prepareSend(queued);
  const carrierExpiry = await beginRecoveryForTest(initiatorVault, initiator, responder, t);
  assert.deepEqual(await initiator.advanceRouteRecovery(), { status: "advanced" });
  t.mock.timers.setTime(Date.now() + 1_000);
  assert.deepEqual(await responder.advanceRouteRecovery(), { status: "advanced" });
  for (let step = 1; step < 5; step++) {
    assert.deepEqual(await initiator.advanceRouteRecovery(), { status: "advanced" });
    assert.deepEqual(await responder.advanceRouteRecovery(), { status: "advanced" });
  }
  assert.deepEqual(await responder.advanceRouteRecovery(), { status: "recovered", generation: 1 });
  await responder.prepareSend(sent);
  await assert.rejects(() => responder.resumeSend(), /message response lost after append/);
  await responder.resumeSend();
  const [first] = await responderVault.listDirectV5Relationships();
  const expiresFirst = Math.min(Date.parse(first.receiveExpiresAt), Date.parse(first.sendExpiresAt));
  const expiresLast = Math.max(Date.parse(first.receiveExpiresAt), Date.parse(first.sendExpiresAt));
  assert.ok(expiresFirst < expiresLast);

  initiatorVault.lock();
  let opened = await initiatorVault.unlock({ passphrase });
  initiator = await initiatorVault.openDirectV5Messaging(options);
  const readInitiator = async () => (await readInitialMessagingState(initiatorHost.currentRecord(), opened.encryptedStore)).sessions[0];
  const retained = (await readInitiator()).delivery.receipts.unconfirmed;
  t.mock.timers.setTime(expiresFirst);
  const historical = await exportContinuationForTest(t, responder);
  const untouched = initiatorHost.anchor.generation;
  const beforeContinuation = events.length;
  await assert.rejects(() => initiator.acceptRecoveryContinuation(historical), /both replacement leases/);
  assert.equal(initiatorHost.anchor.generation, untouched);

  t.mock.timers.setTime(expiresLast);
  assert.deepEqual(await initiator.acceptRecoveryContinuation(historical), { status: "replacementRequired", generation: 1 });
  const completed = initiatorHost.anchor.generation;
  assert.deepEqual(await initiator.acceptRecoveryContinuation(historical), { status: "replacementRequired", generation: 1 });
  assert.equal(initiatorHost.anchor.generation, completed);
  const frozen = await readInitiator();
  assert.equal(frozen.installedRouteRecovery.replacementRequired, true);
  assert.equal(frozen.delivery.pending.bundle, null);
  assert.equal(frozen.delivery.routeReplay, undefined);
  assert.deepEqual(frozen.delivery.receipts.unconfirmed, retained);
  const frozenSnapshot = await initiator.snapshot();
  assert.equal(frozenSnapshot.replacementRequired, true);
  assert.equal(frozenSnapshot.pending.packetCount, 0);

  initiatorVault.lock();
  opened = await initiatorVault.unlock({ passphrase });
  initiator = await initiatorVault.openDirectV5Messaging(options);
  t.mock.timers.setTime(carrierExpiry);
  assert.deepEqual(await initiator.advanceRouteRecovery(), { status: "replacementRequired", generation: 1 });
  for (const action of ["resumeSend", "replayRecoveredMessages", "syncReceive", "publishPendingReceipt", "maintainReceiveRoute"]) {
    await assert.rejects(() => initiator[action](), /fresh recovery invitation/);
  }
  await assert.rejects(() => initiator.prepareSend(sent), /fresh recovery invitation/);
  assert.equal(events.length, beforeContinuation);

  t.mock.timers.setTime(expiresLast + 1_000);
  const next = await responder.createRecoveryInvitation();
  t.after(() => next.fill(0));
  assert.deepEqual(await responder.advanceRouteRecovery(), { status: "advanced" });
  assert.deepEqual(await responder.advanceRouteRecovery(), { status: "advanced" });
  const beforeExport = responderHost.anchor.generation;
  await assert.rejects(() => responder.exportRecoveryContinuation(), /while the invitation can still be used/);
  const previous = await responder.exportRecoveryContinuation({ previousAttempt: true });
  t.after(() => previous.fill(0));
  assert.deepEqual(await initiator.acceptRecoveryContinuation(previous), { status: "replacementRequired", generation: 1 });
  const reply = await exportContinuationForTest(t, initiator);
  assert.deepEqual(await responder.acceptRecoveryContinuation(reply), { status: "recovered", generation: 1 });
  assert.equal(responderHost.anchor.generation, beforeExport);
  assert.equal(await initiator.acceptRecoveryInvitation(next), 2);

  const deliveries = [initiator, responder];
  const progress = [];
  for (let step = 0; step < 16 && deliveries.some((_, index) => progress[index]?.status !== "recovered"); step++) {
    for (const [index, delivery] of deliveries.entries()) {
      if (progress[index]?.status !== "recovered") progress[index] = await delivery.advanceRouteRecovery();
    }
  }
  assert.deepEqual(progress, deliveries.map(() => ({ status: "recovered", generation: 2 })));
  const active = await readInitiator();
  assert.equal(active.installedRouteRecovery.replacementRequired, undefined);
  assert.deepEqual(active.delivery.receipts.unconfirmed, retained);
  assert.ok(active.delivery.pending.bundle.packets.length > 0);
  assert.equal((await initiator.replayRecoveredMessages()).status, "complete");
  assert.equal((await responder.replayRecoveredMessages()).status, "complete");
  assert.deepEqual((await responder.syncReceive()).received, [{ counter: 1, payload: queued.payload }]);
  assert.deepEqual((await initiator.syncReceive()).received, [{ counter: 1, payload: sent.payload }]);
});

async function beginRecoveryForTest(vault, initiator, responder, t) {
  const [old] = await vault.listDirectV5Relationships();
  const start = Math.max(Date.parse(old.receiveExpiresAt), Date.parse(old.sendExpiresAt)) + 1_000;
  t.mock.timers.setTime(start);
  const invitation = await initiator.createRecoveryInvitation();
  t.after(() => invitation.fill(0));
  assert.equal(await responder.acceptRecoveryInvitation(invitation), 1);
  return start + 300_000;
}

async function exportContinuationForTest(t, delivery) {
  const packet = await delivery.exportRecoveryContinuation();
  t.after(() => packet.fill(0));
  return packet;
}

async function recoverableVaultPair(t) {
  const initiatorHost = new AtomicApplicationSlotHost();
  const responderHost = new AtomicApplicationSlotHost();
  const initiatorVault = applicationVault(initiatorHost);
  const responderVault = applicationVault(responderHost);
  await initiatorVault.initialize({ passphrase, persona: journalPersona() });
  await responderVault.initialize({ passphrase, persona: journalPersona() });
  t.after(() => { initiatorVault.lock(); responderVault.lock(); });
  const pqc = await NoctweaveOQSWasmAdapter.fromFactoryForProfile(createOQSWasm, "ML-KEM-1024/ML-DSA-87");
  const faults = { renewals: [], retentionFloors: new Map(), syncCalls: [] };
  const events = [];
  const relay = journalEnrollmentRelay(events, async () => {}, faults);
  const initiator = createBrowserDirectV5PairingAttempt({ vault: initiatorVault, pqc, role: "initiator" });
  const responder = createBrowserDirectV5PairingAttempt({ vault: responderVault, pqc, role: "responder" });
  const enrollment = await initiator.createEnrollment(responder.publicKey);
  t.after(() => { enrollment.bytes.fill(0); initiator.close(); responder.close(); });
  const offerer = await initiator.connect({ relay, peerAuthorityKey: responder.publicKey });
  const joiner = await responder.connect({
    relay, peerAuthorityKey: initiator.publicKey, enrollment: enrollment.bytes, expectedDigest: enrollment.digest
  });
  let offered, joined, confirmationLost = false;
  for (let step = 0; step < 32 && (!offered || !joined); step++) {
    offered ??= (await offerer.advance()).result;
    try {
      joined ??= (await joiner.advance()).result;
    } catch (error) {
      assert.equal(confirmationLost, false);
      assert.match(error.message, /confirmation response lost after append/);
      confirmationLost = true;
    }
  }
  assert.ok(offered && joined && confirmationLost);
  const options = { relationshipId: offered.relationshipId, relay, pqc };
  return { initiatorHost, responderHost, initiatorVault, responderVault, options, faults, events };
}

function assertInstalledRoutePair(local, peer) {
  const outbound = local.routes.peerSendRoute;
  const receive = peer.routes.localReceiveRoute;
  assert.deepEqual(outbound.routeID, receive.route.routeID);
  assert.deepEqual(outbound.sendCapability, receive.clientCapabilities.sendCapability);
  assert.deepEqual(outbound.payloadKey, receive.payloadKey);
  for (const field of ["clientCapabilities", "readCredential", "renewCapability", "teardownCapability"]) {
    assert.equal(Object.hasOwn(outbound, field), false);
  }
  assert.notDeepEqual(outbound.routeID, local.routes.localReceiveRoute.route.routeID);
}

async function testMediaUploadResponse(relay, method, request) {
  relay.requests.push([method, request]);
  await relay.observe?.(method, request);
  const { blobID, blobCapability, chunkIndex } = request;
  let blob = relay.blobs.get(blobID);
  if (method === "create") {
    const { chunkCount, ttlSeconds } = request;
    if (blob) assert.deepEqual(request, blob.request);
    else {
      const expiresAt = swiftISODate(new Date(Date.now() + ttlSeconds * 1_000));
      blob = { request, expiresAt, uploaded: new Map() };
      relay.blobs.set(blobID, blob);
    }
    if (relay.dropCreate) {
      relay.dropCreate = false;
      throw new Error("test media create receipt lost");
    }
    return { blob: { blobID, blobCapability, chunkCount, expiresAt: blob.expiresAt } };
  }
  assert.equal(blob.request.blobCapability, blobCapability);
  if (Date.parse(blob.expiresAt) <= Date.now()) throw new Error("test media blob expired");
  if (method === "upload") {
    const previous = blob.uploaded.get(chunkIndex);
    if (previous) assert.deepEqual(request, previous);
    else blob.uploaded.set(chunkIndex, request);
    if (relay.dropChunk === chunkIndex) {
      delete relay.dropChunk;
      throw new Error("test media upload receipt lost");
    }
  } else assert.equal(method, "fetch");
  return { chunk: { blobID, chunkIndex, payload: blob.uploaded.get(chunkIndex).payload } };
}

function journalEnrollmentRelay(events, assertConfirmationCommitted, faults) {
  const framesByLane = new Map();
  const routes = new Map();
  const enqueued = new Map();
  const records = new Map();
  const crypto = new WebCryptoPrimitives();
  let bootstrapResponderLane, confirmationAppend, droppedRendezvousAppend;
  return new NoctweaveRelayClient("https://relay.example", {
    async fetch(_url, request) {
      const { requestID, module, version, method, body } = JSON.parse(request.body);
      if (module === "nw.media-blobs") {
        if (faults.mediaUpload) {
          const responseBody = await testMediaUploadResponse(faults.mediaUpload, method, body.request);
          return Response.json({ requestID, module, version, method, status: "success", body: responseBody, error: null });
        }
        const { blobID, blobCapability, chunkIndex } = body.request;
        const media = faults.media;
        assert.equal(method, "fetch");
        assert.equal(blobID, media.blobID);
        assert.equal(blobCapability, media.blobCapability);
        media.fetched.push(chunkIndex);
        await media.wait?.();
        const payload = new Uint8Array(media.parts[chunkIndex]);
        if (media.corrupt) payload[payload.length - 1] ^= 1;
        return Response.json({ requestID, module, version, method, status: "success",
          body: { chunk: { blobID, chunkIndex, payload: base64(payload) } }, error: null });
      }
      if (module === "nw.opaque-route") {
        events.push(method);
        if (method === "append") {
          const packetId = body.packet.packetID.rawValue;
          const previous = enqueued.get(packetId);
          const routeID = body.packet.routeID.rawValue;
          const routeRecords = records.get(routeID);
          if (previous) {
            assert.deepEqual(body, previous.body);
          } else {
            const sequence = routeRecords.length + 1;
            const previousRecordDigest = routeRecords.at(-1)?.recordDigest ?? base64(new Uint8Array(32));
            const routeRevision = routes.get(routeID).lease.renewalSequence;
            const record = { sequence, previousRecordDigest, routeRevision, packet: body.packet };
            routeRecords.push({ ...record, recordDigest: await opaqueRouteRecordDigestV2({ crypto, ...record }) });
            enqueued.set(packetId, { body, sequence });
            if (enqueued.size === 1 || faults.dropNextAppend || faults.dropAppendAfter === 0) {
              faults.dropNextAppend = false;
              delete faults.dropAppendAfter;
              throw new Error("message response lost after append");
            }
            if (faults.dropAppendAfter !== undefined) faults.dropAppendAfter -= 1;
            if (faults.waitAfterNextAppend) {
              const waitForResponse = faults.waitAfterNextAppend;
              delete faults.waitAfterNextAppend;
              await waitForResponse();
            }
          }
          const receipt = {
            packetID: body.packet.packetID, acceptedCursor: testRouteCursor(enqueued.get(packetId).sequence),
            highWatermark: testRouteCursor(routeRecords.length)
          };
          return Response.json({ requestID, module, version, method, status: "success", body: { receipt }, error: null });
        }
        const id = body.request.routeID.rawValue;
        if (method === "renew") {
          faults.renewals.push(body.request);
          const route = await renewOpaqueReceiveRouteV2({
            crypto, current: routes.get(id), request: body.request, presentedCapability: body.renewCapability,
            confidentialTransport: true, receivedAt: swiftISODate(new Date(Date.now()))
          });
          routes.set(id, route);
          await faults.waitAfterRenewalCommit?.();
          if (faults.dropNextRenew) {
            faults.dropNextRenew = false;
            throw new Error("renew response lost after commit");
          }
          return Response.json({ requestID, module, version, method, status: "success", body: { route }, error: null });
        }
        if (method === "sync") {
          const routeRecords = records.get(id);
          faults.syncCalls?.push({ id, after: body.request.after, limit: body.request.limit });
          const override = faults.nextRetentionPage;
          delete faults.nextRetentionPage;
          const floor = override?.floor ?? faults.retentionFloors?.get(id) ?? 0;
          const startsAfterSequence = body.request.after === null ? override?.start ?? floor
            : Buffer.from(body.request.after.rawValue, "base64").readUInt32BE();
          if (startsAfterSequence < floor || faults.nextOpaqueSyncConflict) {
            faults.nextOpaqueSyncConflict = false;
            return Response.json({ requestID, module, version, method, status: "error", body: null,
              error: { code: "conflict", message: "Invalid route cursor.", retryable: false } });
          }
          const startsAfterRecordDigest = routeRecords[startsAfterSequence - 1]?.recordDigest ?? base64(new Uint8Array(32));
          let selected = routeRecords.slice(startsAfterSequence, startsAfterSequence + body.request.limit);
          if (faults.nextBatchRevision !== undefined || override?.paddingBucket !== undefined) {
            let previousRecordDigest = startsAfterRecordDigest;
            const replaced = [];
            for (const { sequence, packet, routeRevision } of selected) {
              let candidate = packet;
              if (override?.paddingBucket !== undefined) {
                const { sendCapability } = enqueued.get(packet.packetID.rawValue).body;
                const bundle = await sealOpaqueRouteBundleV2({
                  crypto, payload: Uint8Array.of(1), routeRevision: directV5PacketEpoch, paddingBucket: override.paddingBucket,
                  payloadKey: await createOpaqueRoutePayloadKeyV2(crypto), sendAuthority: { routeID: packet.routeID, sendCapability }
                });
                [candidate] = bundle.packets;
              }
              const record = { sequence, packet: candidate, previousRecordDigest, routeRevision: faults.nextBatchRevision ?? routeRevision };
              previousRecordDigest = await opaqueRouteRecordDigestV2({ crypto, ...record });
              replaced.push({ ...record, recordDigest: previousRecordDigest });
            }
            selected = replaced;
            delete faults.nextBatchRevision;
          }
          const nextSequence = startsAfterSequence + selected.length;
          const batch = {
            packets: selected, startsAfterSequence, startsAfterRecordDigest, nextSequence,
            nextRecordDigest: selected.at(-1)?.recordDigest ?? startsAfterRecordDigest,
            highWatermarkSequence: routeRecords.length, retentionFloorSequence: floor,
            nextCursor: testRouteCursor(nextSequence), highWatermark: testRouteCursor(routeRecords.length),
            retentionFloor: testRouteCursor(floor), hasMore: nextSequence < routeRecords.length
          };
          return Response.json({ requestID, module, version, method, status: "success", body: { batch }, error: null });
        }
        if (method === "commit") {
          const commit = {
            committedCursor: body.request.cursor, highWatermark: testRouteCursor(records.get(id).length), retentionFloor: testRouteCursor(0)
          };
          return Response.json({ requestID, module, version, method, status: "success", body: { commit }, error: null });
        }
        assert.equal(method, "create");
        const route = await createOpaqueReceiveRouteV2({
          crypto,
          request: body.request,
          presentedRenewCapability: body.renewCapability,
          receivedAt: swiftISODate(),
          confidentialTransport: true,
          existing: routes.get(id) ?? null
        });
        routes.set(id, route);
        records.set(id, records.get(id) ?? []);
        if (faults.waitAfterNextCreate) {
          const waitForResponse = faults.waitAfterNextCreate;
          delete faults.waitAfterNextCreate;
          await waitForResponse();
        }
        return Response.json({ requestID, module, version, method, status: "success", body: { route }, error: null });
      }
      assert.equal(module, "nw.rendezvous-transport");
      events.push(method);
      let response = {};
      if (method === "register") {
        for (const lane of body.lanes) {
          if (!framesByLane.has(lane.laneId.rawValue)) framesByLane.set(lane.laneId.rawValue, []);
        }
        bootstrapResponderLane ??= body.lanes[1].laneId.rawValue;
      } else {
        const frames = framesByLane.get(body.laneId.rawValue);
        if (!frames) {
          return Response.json({ requestID, module, version, method, status: "error", body: null,
            error: { code: "not-found", message: "Lane unavailable", retryable: false } });
        }
        if (method === "append") {
          if (body.laneId.rawValue === bootstrapResponderLane && body.frame.sequence === 2) {
            await assertConfirmationCommitted();
            if (confirmationAppend === undefined) {
              confirmationAppend = body;
              frames.push(body.frame);
              throw new Error("confirmation response lost after append");
            }
            assert.deepEqual(body, confirmationAppend);
          } else if (droppedRendezvousAppend?.laneId.rawValue === body.laneId.rawValue &&
              droppedRendezvousAppend.frame.sequence === body.frame.sequence) {
            assert.deepEqual(body, droppedRendezvousAppend);
          } else {
            assert.equal(body.frame.sequence, frames.length + 1);
            frames.push(body.frame);
            if (faults.dropNextRendezvousAppend) {
              faults.dropNextRendezvousAppend = false;
              droppedRendezvousAppend = body;
              throw new Error("recovery response lost after append");
            }
          }
        } else {
          assert.equal(method, "sync");
          const selected = frames.slice(body.afterSequence, body.afterSequence + body.maxCount);
          const nextSequence = body.afterSequence + selected.length;
          response = { batch: {
            frames: selected, nextSequence, highWatermark: frames.length, hasMore: nextSequence < frames.length
          } };
        }
      }
      return Response.json({ requestID, module, version, method, status: "success", body: response, error: null });
    }
  });
}

function testRouteCursor(sequence) {
  const bytes = new Uint8Array(68);
  new DataView(bytes.buffer).setUint32(0, sequence);
  return { rawValue: base64(bytes) };
}

function journalPersona(fields = {}) {
  return { displayName: "Test", relationships: [], pendingPairings: [], ...fields };
}

function journalContext(index) {
  const identifier = (value) => `00000000-0000-4000-8000-${value.toString(16).toUpperCase().padStart(12, "0")}`;
  const bytes = (size, value) => {
    const result = new Uint8Array(size);
    new DataView(result.buffer).setUint32(0, value);
    return result;
  };
  return {
    invitationDigest: bytes(48, index),
    relationshipId: identifier(index * 2),
    conversationId: identifier(index * 2 + 1),
    initiatorAuthorityKey: bytes(2_592, index * 2),
    responderAuthorityKey: bytes(2_592, index * 2 + 1)
  };
}

function journalResult(context, role) {
  return {
    role,
    generation: directV5BootstrapGeneration,
    profile: directV5BootstrapProfile,
    invitationDigest: context.invitationDigest,
    relationshipId: context.relationshipId,
    conversationId: context.conversationId,
    transcriptHash: new Uint8Array(48).fill(0xDE),
    sessionRoot: new Uint8Array(48).fill(0xFE)
  };
}

function journalConfirmation(result, tag = 0xAB) {
  return canonicalJsonBytes({
    type: "nw.direct-v5.confirm",
    version: 5,
    transcriptHash: base64(result.transcriptHash),
    tag: base64(new Uint8Array(48).fill(tag))
  });
}

test("unlock-method visibility defaults to visible and requires authenticated persistence", async () => {
  const host = new AtomicApplicationSlotHost();
  const vault = applicationVault(host);
  await vault.initialize({ passphrase, persona: { revision: 1 } });
  assert.deepEqual((await vault.securityKeyProtection()).hiddenMethods, []);
  assert.equal(Object.hasOwn(host.currentRecord(), "hiddenUnlockMethods"), false);
  await assert.rejects(() => vault.setUnlockMethodVisibility({ hiddenMethods: ["passphrase"], passphrase: "wrong passphrase" }));
  for (const hiddenMethods of [null, true, ["pin"], ["passphrase", "passphrase"], ["securityKey"]]) {
    await assert.rejects(() => vault.setUnlockMethodVisibility({ hiddenMethods, passphrase }));
  }
  await vault.setUnlockMethodVisibility({ hiddenMethods: ["passphrase"], passphrase });
  vault.lock();
  const restored = applicationVault(host);
  assert.deepEqual((await restored.securityKeyProtection()).hiddenMethods, ["passphrase"]);
  await assert.rejects(() => restored.setUnlockMethodVisibility({ hiddenMethods: [], passphrase }), /Unlock the vault/);
  await assert.rejects(() => restored.unlock({ passphrase: "wrong passphrase" }));
  assert.deepEqual((await restored.unlock({ passphrase })).persona, { revision: 1 });
  const key = new SecurityKeyFixture();
  await restored.addSecurityKey({ passphrase, name: "Daily", authenticator: key });
  for (const hiddenMethods of [[], ["securityKey"], ["passphrase"], ["passphrase", "securityKey"]]) {
    await restored.setUnlockMethodVisibility({ hiddenMethods, passphrase });
    assert.deepEqual((await applicationVault(host).securityKeyProtection()).hiddenMethods, hiddenMethods);
  }
  await restored.removeSecurityKey({ id: key.id, passphrase });
  assert.deepEqual((await restored.securityKeyProtection()).hiddenMethods, ["passphrase"]);
  await restored.beginBurn();
  await restored.finishBurn();
  assert.deepEqual(host.currentRecord().hiddenUnlockMethods, []);
});

test("hiding a required key never bypasses presence, fresh authentication, cancellation, or removal locking", async () => {
  const host = new AtomicApplicationSlotHost();
  const vault = applicationVault(host);
  const key = new SecurityKeyFixture();
  key.continuousPresence = true;
  let connected = true;
  key.isPresent = async (id) => connected && id === key.id;
  key.releasePresence = () => {};
  await vault.initialize({ passphrase, persona: { revision: 1 } });
  await vault.addSecurityKey({ passphrase, name: "Daily", authenticator: key });
  await vault.setSecurityKeyPresenceRequired({ required: true, passphrase, authenticator: key });
  const calls = key.calls;
  await vault.setUnlockMethodVisibility({ hiddenMethods: ["passphrase", "securityKey"], passphrase, authenticator: key });
  assert.equal(key.calls, calls + 1);
  assert.equal(host.currentRecord().requireSecurityKeyPresence, true);
  const generation = host.anchor.generation;
  key.beforeGet = async () => vault.lock();
  await assert.rejects(() => vault.setUnlockMethodVisibility({ hiddenMethods: [], passphrase, authenticator: key }), /cancelled/);
  assert.equal(host.anchor.generation, generation);
  assert.deepEqual((await vault.securityKeyProtection()).hiddenMethods, ["passphrase", "securityKey"]);
  await assert.rejects(() => vault.unlock({ passphrase }), /registered security key/);
  key.beforeGet = null;
  await vault.unlockWithSecurityKey({ authenticator: key });
  connected = false;
  assert.equal(await vault.checkSecurityKeyPresence(), false);
  assert.equal(vault.innerRepository, null);
  connected = true;
  assert.equal(vault.innerRepository, null);
  await vault.unlockWithSecurityKey({ authenticator: key });
  vault.lock();
});

test("discreet unlock errors never enumerate hidden factors or removal requirements", () => {
  for (const hidden of [["passphrase"], ["securityKey"], ["passphrase", "securityKey"]]) {
    for (const message of ["Connect a security key", "FIDO PIN blocked", "Biometrics unavailable", "USB key disconnected"]) {
      assert.equal(unlockFailureMessage(message, hidden), "Unable to unlock. Try again.");
    }
  }
  assert.equal(unlockFailureMessage("Original error", []), "Unable to unlock. Try again.");
});

test("fixed application vault slot authenticates scope, burn, and fresh reinitialization", async () => {
  const host = new AtomicApplicationSlotHost();
  const requests = [];
  const vault = applicationVault(host, requests);
  const firstPersona = { displayName: "First", relationships: [] };
  const opened = await vault.initialize({ passphrase, persona: firstPersona });
  assert.deepEqual(opened.persona, firstPersona);
  const active = await vault.inspect();
  assert.equal(active.status, "active");
  assert.equal(requests.length, 1);
  assert.deepEqual(Object.keys(requests[0]).sort(), ["anchorKey", "relationshipID", "stateKey"]);
  assert.equal(requests[0].relationshipID, browserApplicationVaultSlotV2.scope);
  assert.equal(JSON.stringify(firstPersona).includes(browserApplicationVaultSlotV2.scope), false);

  await vault.beginBurn();
  assert.equal((await vault.inspect()).status, "burning");
  await assert.rejects(
    () => vault.unlock({ passphrase }),
    (error) => error.code === "vaultUnavailable"
  );
  await assert.rejects(
    () => vault.initialize({ passphrase, persona: { displayName: "Bypass" } }),
    (error) => error.code === "vaultBurnInProgress"
  );
  const recovered = await vault.unlockBurnRecovery({ passphrase });
  assert.deepEqual(recovered.persona, firstPersona);

  await vault.finishBurn();
  const burned = host.currentRecord();
  assert.equal(burned.status, "burned");
  assert.equal(burned.salt, null);
  assert.equal(burned.encryptedRecord, null);
  const generationAfterBurn = host.anchor.generation;

  const secondPersona = { displayName: "Second", relationships: [] };
  await vault.initialize({ passphrase: "a different secure passphrase", persona: secondPersona });
  const second = await vault.inspect();
  assert.equal(second.status, "active");
  assert.notEqual(second.vaultScopeID, active.vaultScopeID);
  assert.equal(host.anchor.generation, generationAfterBurn + 1);
});

test("a locked in-flight save commits before reopening and cannot overwrite a later save", async () => {
  const host = new AtomicApplicationSlotHost();
  const vault = applicationVault(host);
  await vault.initialize({ passphrase, persona: { revision: 1 } });

  let releaseCommit;
  let signalCommitStarted;
  const delayedCommit = new Promise((resolve) => { releaseCommit = resolve; });
  const commitStarted = new Promise((resolve) => { signalCommitStarted = resolve; });
  const originalCommitSlot = vault.commitSlot.bind(vault);
  let delayNextCommit = true;
  vault.commitSlot = async (record) => {
    if (delayNextCommit) {
      delayNextCommit = false;
      signalCommitStarted();
      await delayedCommit;
    }
    return originalCommitSlot(record);
  };

  const olderSave = vault.save({ revision: 2 });
  await commitStarted;
  vault.lock();
  let reopened = false;
  const reopening = vault.unlock({ passphrase }).then((result) => {
    reopened = true;
    return result;
  });
  await Promise.resolve();
  assert.equal(reopened, false, "unlock must wait behind the pending save");
  releaseCommit();
  await olderSave;
  assert.deepEqual((await reopening).persona, { revision: 2 });

  await vault.save({ revision: 3 });
  const finalVault = applicationVault(host);
  assert.deepEqual((await finalVault.unlock({ passphrase })).persona, { revision: 3 });
});

test("application vault rejects ciphertext rollback and scope substitution", async () => {
  const host = new AtomicApplicationSlotHost();
  const vault = applicationVault(host);
  await vault.initialize({ passphrase, persona: { revision: 1 } });
  const firstRecord = structuredClone(host.currentRecord());
  const firstAnchor = structuredClone(host.anchor);
  await vault.save({ revision: 2 });
  const currentRecord = structuredClone(host.currentRecord());
  const currentAnchor = structuredClone(host.anchor);

  host.replaceRecord(firstRecord);
  const rolledBackCiphertext = applicationVault(host);
  await assert.rejects(
    () => rolledBackCiphertext.inspect(),
    (error) => error.code === "vaultRollbackDetected"
  );

  host.replaceRecord({
    ...currentRecord,
    vaultScopeID: "AAAAAAAA-BBBB-4CCC-8DDD-EEEEEEEEEEEE"
  });
  const substitutedScope = applicationVault(host);
  await assert.rejects(
    () => substitutedScope.inspect(),
    (error) => error.code === "vaultRollbackDetected"
  );

  host.replaceRecord(firstRecord);
  host.replaceAnchor(firstAnchor);
  const rolledBackHostGeneration = applicationVault(host);
  await assert.rejects(
    () => rolledBackHostGeneration.inspect(),
    /host monotonic generation rolled back/
  );

  host.replaceRecord(currentRecord);
  host.replaceAnchor(currentAnchor);
  assert.equal((await applicationVault(host).inspect()).status, "active");
});

test("multi-relationship burn remains terminal across every injected crash phase", async () => {
  for (const crash of [
    { phase: "relationshipBlocked", index: 0 },
    { phase: "relationshipBlocked", index: 1 },
    { phase: "relationshipDestroyed", index: 0 },
    { phase: "relationshipDestroyed", index: 1 },
    { phase: "aggregateBurned", index: undefined }
  ]) {
    const host = new AtomicApplicationSlotHost();
    const vault = applicationVault(host);
    const relationships = [
      { relationshipID: "11111111-1111-4111-8111-111111111111" },
      { relationshipID: "22222222-2222-4222-8222-222222222222" }
    ];
    await vault.initialize({ passphrase, persona: { relationships } });
    const fake = new FakeBurnMessaging();
    await assert.rejects(
      () => executeAnchoredBrowserLocalBurnV2({
        vault,
        messaging: fake,
        relationships,
        checkpoint: ({ phase, index }) => {
          if (phase === crash.phase && index === crash.index) throw new Error("injected crash");
        }
      }),
      /injected crash/
    );
    assert.equal(fake.relayCalls, 0, `${crash.phase}:${crash.index ?? "final"}`);

    const status = await applicationVault(host).inspect();
    assert.equal(new Set(["burning", "burned"]).has(status.status), true);
    await assert.rejects(
      () => applicationVault(host).unlock({ passphrase }),
      (error) => error.code === "vaultUnavailable"
    );

    if (status.status === "burning") {
      const recoveryVault = applicationVault(host);
      const recovered = await recoveryVault.unlockBurnRecovery({ passphrase });
      assert.deepEqual(recovered.persona.relationships, relationships);
      const completed = await executeAnchoredBrowserLocalBurnV2({
        vault: recoveryVault,
        messaging: fake,
        relationships: recovered.persona.relationships
      });
      assert.equal(completed.burned, true);
      assert.equal(fake.blocked.size, 2);
      assert.equal(fake.destroyed.size, 2);
      assert.equal(fake.relayCalls, 2);
      assert.equal((await recoveryVault.inspect()).status, "burned");
    } else {
      assert.equal(fake.blocked.size, 2);
      assert.equal(fake.destroyed.size, 2);
    }
    const terminal = host.currentRecord();
    assert.equal(terminal.status, "burned");
    assert.equal(terminal.encryptedRecord, null);
  }
});

function applicationVault(host, requests = []) {
  return new HostAnchoredBrowserApplicationVaultV2({
    crypto: new WebCryptoPrimitives(),
    storageCrypto: globalThis.crypto,
    stateAnchorStoreFactory: async (request) => {
      requests.push(structuredClone(request));
      return host;
    }
  });
}

class FakeBurnMessaging {
  constructor() {
    this.blocked = new Set();
    this.destroyed = new Set();
    this.relayCalls = 0;
  }

  async anchorRelationshipsForBurn(relationships) {
    for (const { relationshipID } of relationships) this.blocked.add(relationshipID);
    return { complete: true, terminal: relationships.length };
  }

  async destroyRollbackAnchors(relationships) {
    for (const { relationshipID } of relationships) {
      assert.equal(this.blocked.has(relationshipID), true);
      this.destroyed.add(relationshipID);
    }
    return { complete: true, destroyed: relationships.length };
  }

  async teardownRelationshipRoutes({ relationshipID }) {
    assert.equal(this.destroyed.has(relationshipID), true);
    this.relayCalls += 1;
    return { complete: true, failures: [] };
  }
}

class AtomicApplicationSlotHost {
  constructor() {
    this.anchor = null;
    this.highWatermark = 0;
    this.records = new Map();
    this.key = new Uint8Array(32).fill(0x91);
    this.encryptedStateStoreBackend = Object.freeze({
      get: async (key) => this.records.has(key) ? structuredClone(this.records.get(key)) : null,
      set: async (key, value) => this.records.set(key, structuredClone(value)),
      delete: async (key) => this.records.delete(key)
    });
  }

  async load({ relationshipID, loadEncryptedState }) {
    if (this.anchor !== null) {
      if (this.anchor.generation < this.highWatermark) {
        throw new Error("host monotonic generation rolled back");
      }
      assert.equal(this.anchor.relationshipID, relationshipID);
      assert.equal(this.anchor.authenticationTag, await this.authenticationTag(this.anchor));
    }
    return {
      anchor: this.anchor === null ? null : structuredClone(this.anchor),
      state: await loadEncryptedState()
    };
  }

  async commit({
    relationshipID,
    expectedAnchor,
    nextGeneration,
    nextStateDigest,
    persistEncryptedState
  }) {
    assert.equal(JSON.stringify(expectedAnchor), JSON.stringify(this.anchor));
    assert.equal(nextGeneration, (this.anchor?.generation ?? 0) + 1);
    const unsigned = {
      version: 2,
      relationshipID,
      generation: nextGeneration,
      stateDigest: nextStateDigest
    };
    await persistEncryptedState();
    this.anchor = {
      ...unsigned,
      authenticationTag: await this.authenticationTag(unsigned)
    };
    this.highWatermark = nextGeneration;
    return structuredClone(this.anchor);
  }

  currentRecord() {
    return structuredClone([...this.records.values()][0]);
  }

  replaceRecord(record) {
    const key = [...this.records.keys()][0];
    this.records.set(key, structuredClone(record));
  }

  replaceAnchor(anchor) {
    this.anchor = structuredClone(anchor);
  }

  async authenticationTag(anchor) {
    const bytes = new TextEncoder().encode(JSON.stringify({
      version: anchor.version,
      relationshipID: anchor.relationshipID,
      generation: anchor.generation,
      stateDigest: anchor.stateDigest
    }));
    const input = new Uint8Array(this.key.byteLength + bytes.byteLength);
    input.set(this.key);
    input.set(bytes, this.key.byteLength);
    return base64(new Uint8Array(await globalThis.crypto.subtle.digest("SHA-256", input)));
  }
}


test("hardware unlock preserves host anchoring, spare keys, passphrase recovery, and terminal burn", async () => {
  const host = new AtomicApplicationSlotHost();
  const vault = applicationVault(host);
  await vault.initialize({ passphrase, persona: { revision: 1 } });
  const primary = new SecurityKeyFixture(), spare = new SecurityKeyFixture();
  await assert.rejects(() => vault.addSecurityKey({ passphrase: "incorrect passphrase", name: "Daily", authenticator: primary }));
  assert.equal(primary.calls, 0);
  const registered = await vault.addSecurityKey({ passphrase, name: "Daily", authenticator: primary });
  await vault.addSecurityKey({ passphrase, name: "Spare", authenticator: spare });
  assert.equal((await vault.securityKeyStatus()).length, 2);
  const before = structuredClone(host.currentRecord());
  vault.lock();
  const opened = await vault.unlockWithSecurityKey({ authenticator: spare });
  assert.deepEqual(opened.persona, { revision: 1 });
  assert.equal(host.currentRecord().securityKeys[1].counter, 2);
  const current = structuredClone(host.currentRecord());
  host.replaceRecord(before);
  await assert.rejects(() => applicationVault(host).inspect(), (error) => error.code === "vaultRollbackDetected");
  host.replaceRecord(current);
  await vault.removeSecurityKey({ id: registered.id, passphrase });
  assert.equal((await vault.securityKeyStatus()).length, 1);
  vault.lock();
  await assert.rejects(() => vault.unlockWithSecurityKey({ authenticator: primary }));
  assert.deepEqual((await vault.unlock({ passphrase })).persona, { revision: 1 });
  await vault.beginBurn();
  await assert.rejects(() => vault.unlockWithSecurityKey({ authenticator: spare }));
  await vault.finishBurn();
  assert.deepEqual(host.currentRecord().securityKeys, []);
});

test("locking during registration or a key assertion prevents late activation and commits", async () => {
  const host = new AtomicApplicationSlotHost();
  const vault = applicationVault(host);
  await vault.initialize({ passphrase, persona: { revision: 1 } });
  const key = new SecurityKeyFixture();
  key.beforeGet = async () => vault.lock();
  await assert.rejects(() => vault.addSecurityKey({ passphrase, name: "Cancelled", authenticator: key }), /cancelled/);
  assert.equal((await vault.securityKeyStatus()).length, 0);
  key.beforeGet = null;
  await vault.unlock({ passphrase });
  await vault.addSecurityKey({ passphrase, name: "Daily", authenticator: key });
  vault.lock();
  const generation = host.anchor.generation;
  key.beforeGet = async () => vault.lock();
  await assert.rejects(() => vault.unlockWithSecurityKey({ authenticator: key }), /cancelled/);
  assert.equal(vault.innerRepository, null);
  assert.equal(host.anchor.generation, generation);
});


test("continuous presence locks on removal, rejects passphrase bypass, and requires a fresh assertion after reinsertion", async () => {
  const host = new AtomicApplicationSlotHost();
  const vault = applicationVault(host);
  const key = new SecurityKeyFixture();
  key.continuousPresence = true;
  let connected = true;
  key.isPresent = async (id) => connected && id === key.id;
  key.releasePresence = () => {};
  await vault.initialize({ passphrase, persona: { revision: 1 } });
  await vault.addSecurityKey({ passphrase, name: "Daily", authenticator: key });
  await vault.setSecurityKeyPresenceRequired({ required: true, passphrase, authenticator: key });
  assert.equal((await vault.securityKeyProtection()).required, true);
  await assert.rejects(() => vault.removeSecurityKey({ id: key.id, passphrase }), /Disable/);
  const removed = new Promise((resolve, reject) => {
    const timeout = setTimeout(() => reject(new Error("Removal did not lock the vault")), 2_000);
    vault.onSecurityKeyDisconnected = () => { clearTimeout(timeout); resolve(); };
  });
  connected = false;
  await removed;
  assert.equal(vault.innerRepository, null);
  await assert.rejects(() => vault.unlock({ passphrase }), /registered security key/);
  const calls = key.calls;
  connected = true;
  assert.equal(vault.innerRepository, null, "Reinsertion alone must never resume access");
  const opened = await vault.unlockWithSecurityKey({ authenticator: key });
  assert.deepEqual(opened.persona, { revision: 1 });
  assert.equal(key.calls, calls + 1);
  await vault.setSecurityKeyPresenceRequired({ required: false, passphrase, authenticator: key });
  vault.lock();
  assert.deepEqual((await vault.unlock({ passphrase })).persona, { revision: 1 });
});

test("continuous presence rejects unsupported transports and fails closed on disconnect during policy persistence", async () => {
  const host = new AtomicApplicationSlotHost();
  const vault = applicationVault(host);
  const key = new SecurityKeyFixture();
  await vault.initialize({ passphrase, persona: { revision: 1 } });
  await vault.addSecurityKey({ passphrase, name: "Daily", authenticator: key });
  await assert.rejects(() => vault.setSecurityKeyPresenceRequired({ required: true, passphrase, authenticator: key }), /macOS/);
  assert.equal((await vault.securityKeyProtection()).required, false);
  key.continuousPresence = true;
  let checks = 0;
  key.isPresent = async () => ++checks === 1;
  await assert.rejects(() => vault.setSecurityKeyPresenceRequired({ required: true, passphrase, authenticator: key }), /connected/);
  assert.equal(vault.innerRepository, null);
  assert.equal((await vault.securityKeyProtection()).required, true);
  await assert.rejects(() => vault.unlock({ passphrase }), /registered security key/);
});
