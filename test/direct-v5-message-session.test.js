import assert from "node:assert/strict";
import { createDecipheriv, hkdfSync } from "node:crypto";
import { existsSync } from "node:fs";
import test from "node:test";
import {
  canonicalJsonBytes, createDirectV5AttachmentDescriptor, DirectV5Bootstrap, DirectV5MessageSession,
  directV5BootstrapGeneration, directV5BootstrapProfile,
  encodeDirectV5AttachmentDescriptor,
  NoctweaveOQSWasmAdapter, WebCryptoPrimitives
} from "../src/index.js";
import { copyDirectV5BootstrapResult, revokeDirectV5MessageActivation } from "../src/crypto/direct-v5-bootstrap.js";
import {
  directV5MessageRouteAccess, disposeDirectV5MessageSessionState, exportDirectV5MessageSessionState,
  restoreDirectV5MessageSessionState
} from "../src/crypto/direct-v5-message-session.js";

const wasmModulePath = new URL("../wasm/dist/noctweave_oqs.js", import.meta.url);
const skip = !existsSync(wasmModulePath);
const decode = (bytes) => JSON.parse(new TextDecoder().decode(bytes));
const encode = (text) => new TextEncoder().encode(text);

async function exchange() {
  const factory = (await import(wasmModulePath)).default;
  const pqc = await NoctweaveOQSWasmAdapter.fromFactoryForProfile(factory, "ML-KEM-1024/ML-DSA-87");
  const initiatorAuthority = pqc.generateSigningKeypair();
  const responderAuthority = pqc.generateSigningKeypair();
  const initiatorEndpoint = pqc.generateSigningKeypair();
  const responderEndpoint = pqc.generateSigningKeypair();
  const context = {
    invitationDigest: new Uint8Array(48).fill(0xa1),
    relationshipId: "8D46E01D-318E-4B3B-9F10-310D4E432F61",
    conversationId: "39D69B4D-902D-4267-AD67-7E52E7C68BBB",
    initiatorAuthorityKey: initiatorAuthority.publicKey,
    responderAuthorityKey: responderAuthority.publicKey
  };
  const initiator = new DirectV5Bootstrap({ pqc });
  const responder = new DirectV5Bootstrap({ pqc });
  const offer = await initiator.createOffer({ context, authority: initiatorAuthority, endpoint: initiatorEndpoint });
  const answer = await responder.answerOffer({ context, authority: responderAuthority, endpoint: responderEndpoint, offer: offer.offer });
  const finish = await initiator.finishOffer({ state: offer.state, answer: answer.answer });
  const confirmation = await responder.confirmFinish({ state: answer.state, finish: finish.finish });
  const initiatorResult = await initiator.acceptConfirmation({ state: finish.state, confirmation: confirmation.confirmation });
  return {
    initiator: { result: initiatorResult, localEndpoint: initiatorEndpoint, pqc },
    responder: { result: confirmation.result, localEndpoint: responderEndpoint, pqc }
  };
}

function signedPayload({ header, nonce, ciphertext }) {
  return canonicalJsonBytes({ purpose: "nw.direct-v5.application.endpoint", header, nonce, ciphertext });
}

function changed(wire, edit) {
  const envelope = decode(wire);
  edit(envelope);
  return canonicalJsonBytes(envelope);
}

test("Direct v5 seals and opens functional directional states using the exact application wire", { skip }, async () => {
  const inputs = await exchange();
  const sender = await DirectV5MessageSession.start(inputs.initiator);
  const receiver = await DirectV5MessageSession.start(inputs.responder);
  const body = encode("First authenticated application message");
  const sent = await sender.seal(body);
  const envelope = decode(sent.wire);
  const { header, nonce, ciphertext, signature } = envelope;
  assert.deepEqual(sent.wire, canonicalJsonBytes(envelope));
  assert.deepEqual(header, {
    type: "nw.direct-v5.application", version: 5, profile: directV5BootstrapProfile, generation: directV5BootstrapGeneration,
    relationshipId: inputs.initiator.result.relationshipId, conversationId: inputs.initiator.result.conversationId,
    transcriptHash: Buffer.from(inputs.initiator.result.transcriptHash).toString("base64"), sender: "initiator", counter: 0
  });
  assert.equal(Buffer.from(nonce, "base64").byteLength, 12);
  assert.equal(inputs.initiator.pqc.verify(signedPayload(envelope), Buffer.from(signature, "base64"),
    inputs.initiator.localEndpoint.publicKey), true);

  const { type: _type, counter: _counter, ...scope } = header;
  const { sessionRoot, transcriptHash } = inputs.initiator.result;
  const chain = new Uint8Array(hkdfSync("sha384", sessionRoot, transcriptHash,
    canonicalJsonBytes({ purpose: "nw.direct-v5.application.chain", ...scope }), 48));
  const step = new Uint8Array(hkdfSync("sha384", chain, transcriptHash,
    canonicalJsonBytes({ purpose: "nw.direct-v5.application.step", header }), 80));
  const combined = Buffer.from(ciphertext, "base64");
  const decipher = createDecipheriv("aes-256-gcm", step.subarray(0, 32), Buffer.from(nonce, "base64"));
  decipher.setAAD(canonicalJsonBytes(header));
  decipher.setAuthTag(combined.subarray(-16));
  assert.deepEqual(Buffer.concat([decipher.update(combined.subarray(0, -16)), decipher.final()]), Buffer.from(body));
  assert.deepEqual(exportDirectV5MessageSessionState(sender).sendChain, chain);
  assert.deepEqual(exportDirectV5MessageSessionState(sent.state).sendChain, step.slice(32));
  assert.equal(exportDirectV5MessageSessionState(sender).sendCounter, 0);
  assert.equal(exportDirectV5MessageSessionState(sent.state).sendCounter, 1);

  const received = await receiver.open(sent.wire);
  assert.deepEqual(received.plaintext, body);
  const reply = await received.state.seal(encode("Acknowledged"));
  const decodedReply = decode(reply.wire);
  assert.equal(decodedReply.header.sender, "responder");
  assert.equal(decodedReply.header.counter, 0);
  assert.deepEqual((await sent.state.open(reply.wire)).plaintext, encode("Acknowledged"));
  assert.equal(exportDirectV5MessageSessionState(received.state).receiveCounter, 1);
  assert.equal(exportDirectV5MessageSessionState(received.state).sendCounter, 0);
});

test("Direct v5 verifies attribution, exact bounds, sequencing, and authenticated ciphertext", { skip }, async () => {
  const inputs = await exchange();
  const sender = await DirectV5MessageSession.start(inputs.initiator);
  const receiver = await DirectV5MessageSession.start(inputs.responder);
  const first = await sender.seal(Uint8Array.of(1));
  const second = await first.state.seal(Uint8Array.of(2));

  await assert.rejects(receiver.open(second.wire), { code: "receiveGap" });
  await assert.rejects(receiver.open(changed(first.wire, ({ header }) => { header.counter += 1; })), { code: "invalidSignature" });
  await assert.rejects(sender.open(first.wire), { code: "bindingMismatch" });
  for (const change of [
    { version: 4 }, { generation: 1 }, { profile: "nw.direct-v5.ml-kem-1024.ml-dsa-87.sha384.aes-256-gcm" }, { sender: "responder" },
    { transcriptHash: Buffer.alloc(48).toString("base64") }, { conversationId: inputs.initiator.result.relationshipId }
  ]) {
    await assert.rejects(receiver.open(changed(first.wire, ({ header }) => Object.assign(header, change))), { code: "bindingMismatch" });
  }
  await assert.rejects(receiver.open(changed(first.wire, ({ header }) => { header.counter = Number.MAX_SAFE_INTEGER; })));
  for (const wire of [
    encode(` ${new TextDecoder().decode(first.wire)}`), new Uint8Array(32_769),
    changed(first.wire, (envelope) => { envelope.nonce += " "; }),
    changed(first.wire, (envelope) => { envelope.signature = "AA=="; }),
    changed(first.wire, (envelope) => { envelope.additional = null; })
  ]) await assert.rejects(receiver.open(wire));

  const corrupted = changed(first.wire, (envelope) => {
    const ciphertext = Buffer.from(envelope.ciphertext, "base64");
    ciphertext[0] ^= 1;
    envelope.ciphertext = ciphertext.toString("base64");
    envelope.signature = Buffer.from(inputs.initiator.pqc.sign(signedPayload(envelope), inputs.initiator.localEndpoint.secretKey))
      .toString("base64");
  });
  await assert.rejects(receiver.open(corrupted));

  const received = await receiver.open(first.wire);
  assert.deepEqual(received.plaintext, Uint8Array.of(1));
  await assert.rejects(received.state.open(first.wire), { code: "replay" });
  const receivedSecond = await received.state.open(second.wire);
  assert.deepEqual(receivedSecond.plaintext, Uint8Array.of(2));
  await assert.rejects(sender.seal(new Uint8Array()));
  await assert.rejects(sender.seal(new Uint8Array(16_385)));
  const largest = new Uint8Array(16_384).fill(0x5a);
  const last = await second.state.seal(largest);
  assert.ok(last.wire.byteLength <= 32_768);
  assert.deepEqual((await receivedSecond.state.open(last.wire)).plaintext, largest);
});

test("Direct v5 attachment envelopes have an authenticated subtype and share the directional counter", { skip }, async () => {
  const inputs = await exchange();
  const sender = await DirectV5MessageSession.start(inputs.initiator);
  const receiver = await DirectV5MessageSession.start(inputs.responder);
  const descriptor = await createDirectV5AttachmentDescriptor({ crypto: new WebCryptoPrimitives(),
    bytes: Uint8Array.of(7), mimeType: "application/octet-stream" });
  const bytes = encodeDirectV5AttachmentDescriptor(descriptor);
  await assert.rejects(sender.sealAttachment(Uint8Array.of(9)));

  const raw = await sender.seal(bytes);
  const receivedRaw = await receiver.openTyped(raw.wire);
  assert.equal(receivedRaw.kind, "application");
  assert.deepEqual(receivedRaw.plaintext, bytes);
  const sent = await raw.state.sealAttachment(bytes);
  const { header, nonce, ciphertext, signature } = decode(sent.wire);
  assert.equal(header.type, "nw.direct-v5.attachment");
  assert.equal(header.counter, 1);
  assert.equal(inputs.initiator.pqc.verify(canonicalJsonBytes({ purpose: "nw.direct-v5.attachment.endpoint", header, nonce, ciphertext }),
    Buffer.from(signature, "base64"), inputs.initiator.localEndpoint.publicKey), true);
  const chain = exportDirectV5MessageSessionState(raw.state).sendChain;
  const step = new Uint8Array(hkdfSync("sha384", chain, inputs.initiator.result.transcriptHash,
    canonicalJsonBytes({ purpose: "nw.direct-v5.attachment.step", header }), 80));
  assert.deepEqual(exportDirectV5MessageSessionState(sent.state).sendChain, step.slice(32));

  await assert.rejects(receivedRaw.state.open(sent.wire), { code: "payloadTypeMismatch" });
  await assert.rejects(receivedRaw.state.openTyped(changed(sent.wire, ({ header }) => {
    header.type = "nw.direct-v5.application";
  })), { code: "invalidSignature" });
  const received = await receivedRaw.state.openTyped(sent.wire);
  assert.equal(received.kind, "attachment");
  assert.deepEqual(received.plaintext, bytes);
  await assert.rejects(received.state.openTyped(sent.wire), { code: "replay" });
  const last = await sent.state.seal(Uint8Array.of(23));
  assert.deepEqual((await received.state.open(last.wire)).plaintext, Uint8Array.of(23));
});

test("Direct v5 message activation needs privately authenticated provenance and the pinned endpoint signer", { skip }, async () => {
  const inputs = await exchange();
  const { result, localEndpoint } = inputs.initiator;
  const trustedCopy = copyDirectV5BootstrapResult(result);
  await assert.rejects(DirectV5MessageSession.start({ ...inputs.initiator, result: structuredClone(result) }), /authenticated bootstrap result/);
  await assert.rejects(DirectV5MessageSession.start({ ...inputs.initiator, localEndpoint: inputs.responder.localEndpoint }), { code: "endpointMismatch" });
  await assert.rejects(DirectV5MessageSession.start({ ...inputs.initiator, localEndpoint: {
    publicKey: localEndpoint.publicKey, secretKey: inputs.responder.localEndpoint.secretKey
  } }), { code: "endpointMismatch" });
  const webcrypto = { async hkdfSha384() { throw new Error("temporary provider failure"); } };
  await assert.rejects(DirectV5MessageSession.start({ ...inputs.initiator, webcrypto }), /temporary provider failure/);

  trustedCopy.sessionRoot.fill(0);
  trustedCopy.transcriptHash.fill(0);
  trustedCopy.role = "responder";
  const sender = await DirectV5MessageSession.start({ ...inputs.initiator, result: trustedCopy });
  await assert.rejects(DirectV5MessageSession.start(inputs.initiator), /consumed or revoked/);
  const receiver = await DirectV5MessageSession.start(inputs.responder);
  const sent = await sender.seal(Uint8Array.of(4));
  assert.deepEqual((await receiver.open(sent.wire)).plaintext, Uint8Array.of(4));
});

test("Direct v5 vault snapshots copy chain state and disposal closes the session family", { skip }, async () => {
  const inputs = await exchange();
  const webcrypto = new WebCryptoPrimitives();
  let unblock;
  const gate = new Promise((resolve) => { unblock = resolve; });
  const activation = DirectV5MessageSession.start({ ...inputs.initiator, webcrypto: {
    async hkdfSha384(input) {
      await gate;
      return webcrypto.hkdfSha384(input);
    },
    randomBytes: webcrypto.randomBytes.bind(webcrypto), aesGcmEncrypt: webcrypto.aesGcmEncrypt.bind(webcrypto)
  } });
  await assert.rejects(DirectV5MessageSession.start(inputs.initiator), /already in progress/);
  unblock();
  const initial = await activation;
  const snapshot = exportDirectV5MessageSessionState(initial);
  assert.equal(Object.hasOwn(snapshot, "sessionRoot"), false);
  assert.equal(snapshot.localEndpointSecretKey.byteLength, 4896);
  assert.equal(snapshot.sendCounter, 0);
  assert.equal(snapshot.receiveCounter, 0);
  for (const value of [snapshot.localEndpointSecretKey, snapshot.sendChain, snapshot.receiveChain]) value.fill(0);

  const sent = await initial.seal(Uint8Array.of(5));
  const peer = await DirectV5MessageSession.start(inputs.responder);
  assert.deepEqual((await peer.open(sent.wire)).plaintext, Uint8Array.of(5));
  disposeDirectV5MessageSessionState(initial);
  assert.throws(() => exportDirectV5MessageSessionState(initial), { code: "stateDisposed" });
  await assert.rejects(sent.state.seal(Uint8Array.of(6)), { code: "stateDisposed" });
  disposeDirectV5MessageSessionState(sent.state);
});

test("Direct v5 restores both advanced directions from detached snapshots", { skip }, async (t) => {
  const inputs = await exchange();
  const initiator = await DirectV5MessageSession.start(inputs.initiator);
  const responder = await DirectV5MessageSession.start(inputs.responder);
  const sent = await initiator.seal(Uint8Array.of(7));
  const received = await responder.open(sent.wire);
  const reply = await received.state.seal(Uint8Array.of(8));
  const acknowledged = await sent.state.open(reply.wire);
  const leftSnapshot = exportDirectV5MessageSessionState(acknowledged.state);
  const rightSnapshot = exportDirectV5MessageSessionState(reply.state);
  for (const snapshot of [leftSnapshot, rightSnapshot]) {
    assert.equal(snapshot.sendCounter, 1);
    assert.equal(snapshot.receiveCounter, 1);
    assert.equal(Object.hasOwn(snapshot, "sessionRoot"), false);
    assert.equal(Object.hasOwn(snapshot, "invitationDigest"), false);
  }
  for (const past of [initiator, responder, sent.state, received.state, reply.state, acknowledged.state]) {
    disposeDirectV5MessageSessionState(past);
  }

  const left = await restoreDirectV5MessageSessionState({ snapshot: leftSnapshot, pqc: inputs.initiator.pqc });
  const right = await restoreDirectV5MessageSessionState({ snapshot: rightSnapshot, pqc: inputs.responder.pqc });
  t.after(() => [left, right].forEach(disposeDirectV5MessageSessionState));
  for (const snapshot of [leftSnapshot, rightSnapshot]) {
    for (const value of Object.values(snapshot)) {
      if (value instanceof Uint8Array) value.fill(0);
    }
  }
  await assert.rejects(right.open(sent.wire), { code: "replay" });
  await assert.rejects(left.open(reply.wire), { code: "replay" });
  const resumed = await left.seal(Uint8Array.of(9));
  const opened = await right.open(resumed.wire);
  const resumedReply = await opened.state.seal(Uint8Array.of(10));
  const openedReply = await resumed.state.open(resumedReply.wire);
  t.after(() => [resumed.state, opened.state, resumedReply.state, openedReply.state].forEach(disposeDirectV5MessageSessionState));
  assert.equal(decode(resumed.wire).header.counter, 1);
  assert.equal(decode(resumedReply.wire).header.counter, 1);
  assert.deepEqual(opened.plaintext, Uint8Array.of(9));
  assert.deepEqual(openedReply.plaintext, Uint8Array.of(10));
  const next = exportDirectV5MessageSessionState(openedReply.state);
  assert.equal(next.sendCounter, 2);
  assert.equal(next.receiveCounter, 2);
});

test("Direct v5 restores only exact role-bound snapshots and never grants route exchange", { skip }, async (t) => {
  const inputs = await exchange();
  const state = await DirectV5MessageSession.start(inputs.initiator);
  t.after(() => disposeDirectV5MessageSessionState(state));
  const snapshot = exportDirectV5MessageSessionState(state);
  const pqc = inputs.initiator.pqc;
  const restore = (changedFields, webcrypto) => restoreDirectV5MessageSessionState({
    snapshot: { ...snapshot, ...changedFields }, pqc, webcrypto
  });
  for (const changedFields of [
    { version: 4 }, { generation: 1 }, { profile: "nw.direct-v5.ml-kem-1024.ml-dsa-87.sha384.aes-256-gcm" }, { role: "other" },
    { relationshipId: snapshot.relationshipId.toLowerCase() }, { conversationId: snapshot.relationshipId },
    { sendCounter: -0 }, { sendCounter: 1.5 }, { receiveCounter: -1 }, { receiveCounter: Number.MAX_SAFE_INTEGER + 1 },
    { transcriptHash: new Uint8Array(47) }, { initiatorEndpointKey: new Uint8Array(2593) },
    { sendChain: new Uint8Array(48) }, { receiveChain: snapshot.sendChain },
    { responderEndpointKey: snapshot.initiatorEndpointKey }, { sessionRoot: new Uint8Array(48) }
  ]) await assert.rejects(restore(changedFields), TypeError);
  await assert.rejects(restore({ role: "responder" }), { code: "endpointMismatch" });
  await assert.rejects(restore({ localEndpointSecretKey: inputs.responder.localEndpoint.secretKey }), { code: "endpointMismatch" });
  assert.equal(Object.hasOwn(await import("../src/index.js"), "restoreDirectV5MessageSessionState"), false);

  const webcrypto = new WebCryptoPrimitives();
  let release;
  const suspended = new Promise((resolve) => { release = resolve; });
  const restored = await restore({}, {
    async hkdfSha384(input) {
      await suspended;
      return webcrypto.hkdfSha384(input);
    }
  });
  await assert.rejects(directV5MessageRouteAccess(restored), /fresh bootstrap session/);
  const held = restored.seal(Uint8Array.of(12));
  const discarded = assert.rejects(held, { code: "stateDisposed" });
  disposeDirectV5MessageSessionState(restored);
  release();
  await discarded;
  assert.throws(() => exportDirectV5MessageSessionState(restored), { code: "stateDisposed" });

  const final = await restore({ sendCounter: Number.MAX_SAFE_INTEGER - 1 });
  const last = await final.seal(Uint8Array.of(13));
  t.after(() => [final, last.state].forEach(disposeDirectV5MessageSessionState));
  assert.equal(decode(last.wire).header.counter, Number.MAX_SAFE_INTEGER - 1);
  const finalSnapshot = exportDirectV5MessageSessionState(last.state);
  assert.equal(finalSnapshot.sendCounter, Number.MAX_SAFE_INTEGER);
  const exhausted = await restoreDirectV5MessageSessionState({ snapshot: finalSnapshot, pqc });
  t.after(() => disposeDirectV5MessageSessionState(exhausted));
  await assert.rejects(exhausted.seal(Uint8Array.of(14)), { code: "counterExhausted" });
});

test("Direct v5 revocation discards a pending activation and blocks all authenticated result copies", { skip }, async () => {
  const { initiator } = await exchange();
  const alias = copyDirectV5BootstrapResult(initiator.result);
  const webcrypto = new WebCryptoPrimitives();
  let unblock;
  const gate = new Promise((resolve) => { unblock = resolve; });
  const activation = DirectV5MessageSession.start({ ...initiator, result: alias, webcrypto: {
    async hkdfSha384(input) {
      await gate;
      return webcrypto.hkdfSha384(input);
    }
  } });
  const rejected = assert.rejects(activation, { code: "activationRevoked" });
  revokeDirectV5MessageActivation(initiator.result);
  unblock();
  await rejected;
  await assert.rejects(DirectV5MessageSession.start({ ...initiator, result: alias }), /consumed or revoked/);
});
