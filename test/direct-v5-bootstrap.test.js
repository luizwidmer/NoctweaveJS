import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { existsSync } from "node:fs";
import test from "node:test";
import {
  canonicalJsonBytes, DirectV5Bootstrap, directV5BootstrapGeneration, directV5BootstrapProfile, NoctweaveOQSWasmAdapter, WebCryptoPrimitives
} from "../src/index.js";

const wasmModulePath = new URL("../wasm/dist/noctweave_oqs.js", import.meta.url);
const skip = !existsSync(wasmModulePath);
const decode = (bytes) => JSON.parse(new TextDecoder().decode(bytes));

function alter(bytes, change) {
  const frame = decode(bytes);
  change(frame);
  return canonicalJsonBytes(frame);
}

function flipped(value) {
  const bytes = Buffer.from(value, "base64");
  bytes[0] ^= 1;
  return bytes.toString("base64");
}

async function invitation({ webcrypto } = {}) {
  const factory = (await import(wasmModulePath)).default;
  const pqc = await NoctweaveOQSWasmAdapter.fromFactoryForProfile(factory, "ML-KEM-1024/ML-DSA-87");
  const initiatorAuthority = pqc.generateSigningKeypair();
  const initiatorEndpoint = pqc.generateSigningKeypair();
  const responderAuthority = pqc.generateSigningKeypair();
  const responderEndpoint = pqc.generateSigningKeypair();
  const context = {
    invitationDigest: new Uint8Array(48).fill(19),
    relationshipId: "8D46E01D-318E-4B3B-9F10-310D4E432F61",
    conversationId: "39D69B4D-902D-4267-AD67-7E52E7C68BBB",
    initiatorAuthorityKey: initiatorAuthority.publicKey,
    responderAuthorityKey: responderAuthority.publicKey
  };
  const initiator = new DirectV5Bootstrap({ pqc, webcrypto });
  const responder = await DirectV5Bootstrap.fromOQSWasmFactory(factory);
  const start = { context, authority: initiatorAuthority, endpoint: initiatorEndpoint };
  const reply = { context, authority: responderAuthority, endpoint: responderEndpoint };
  return { initiator, responder, start, reply };
}

test("Direct v5 binds a fresh invitation, the ordered endpoints, and the exact transcript", { skip }, async () => {
  const { initiator, responder, start, reply } = await invitation();
  const m1 = await initiator.createOffer(start);
  const m2 = await responder.answerOffer({ ...reply, offer: m1.offer });
  const m3 = await initiator.finishOffer({ state: m1.state, answer: m2.answer });
  const m4 = await responder.confirmFinish({ state: m2.state, finish: m3.finish });
  const initiatorResult = await initiator.acceptConfirmation({ state: m3.state, confirmation: m4.confirmation });

  assert.deepEqual(Object.keys(m1).sort(), ["offer", "state"]);
  assert.deepEqual(Object.keys(m2).sort(), ["answer", "state"]);
  assert.deepEqual(Object.keys(m3).sort(), ["finish", "state"]);
  assert.deepEqual(Object.keys(m3.state), []);
  const offer = decode(m1.offer);
  const answer = decode(m2.answer);
  const finish = decode(m3.finish);
  const confirmation = decode(m4.confirmation);
  assert.deepEqual(offer.body.profiles, [directV5BootstrapProfile]);
  assert.equal(answer.body.offerDigest, createHash("sha384").update(m1.offer).digest("base64"));
  const transcript = canonicalJsonBytes({
    purpose: "nw.direct-v5.transcript", version: 5, offer, answer, ciphertext: finish.body.ciphertext
  });
  assert.equal(finish.body.transcriptHash, createHash("sha384").update(transcript).digest("base64"));
  assert.equal(confirmation.transcriptHash, finish.body.transcriptHash);
  assert.equal(initiatorResult.role, "initiator");
  assert.deepEqual(m4.result, { ...initiatorResult, role: "responder" });
  assert.equal(initiatorResult.profile, directV5BootstrapProfile);
  assert.equal(initiatorResult.generation, directV5BootstrapGeneration);
  assert.equal(initiatorResult.relationshipId, start.context.relationshipId);
  assert.equal(initiatorResult.conversationId, start.context.conversationId);
  assert.deepEqual(initiatorResult.invitationDigest, start.context.invitationDigest);
  assert.deepEqual(initiatorResult.initiatorEndpointKey, start.endpoint.publicKey);
  assert.deepEqual(initiatorResult.responderEndpointKey, reply.endpoint.publicKey);
  assert.deepEqual(initiatorResult.transcriptHash, Uint8Array.from(Buffer.from(finish.body.transcriptHash, "base64")));
  assert.equal(initiatorResult.sessionRoot.length, 48);
});

test("Direct v5 rejects a mismatched invitation, role swap, and malformed offer frames", { skip }, async () => {
  const { initiator, responder, start, reply } = await invitation();
  await assert.rejects(initiator.createOffer({
    ...start, context: { ...start.context, conversationId: start.context.relationshipId }
  }), /relationship and conversation IDs must be distinct/);
  const { offer } = await initiator.createOffer(start);
  await assert.rejects(responder.answerOffer({ ...reply, offer, authority: start.authority }), /role pin/);
  await assert.rejects(responder.answerOffer({ ...reply, offer, endpoint: start.endpoint }), /endpoints and nonces/);
  await assert.rejects(initiator.createOffer({ ...start, endpoint: reply.authority }), /reuses an authority key/);
  await assert.rejects(responder.answerOffer({
    ...reply, offer, context: { ...reply.context, invitationDigest: new Uint8Array(48).fill(20) }
  }), /does not match the authenticated invitation/);

  const text = new TextDecoder().decode(offer);
  const utf8 = new TextEncoder();
  for (const frame of [
    offer.slice(0, 30),
    utf8.encode(` ${text}`),
    utf8.encode(`{"body":null,${text.slice(1)}`),
    utf8.encode(`\uFEFF${text}`),
    utf8.encode(`${text}\n`),
    new Uint8Array(64 * 1024 + 1),
    text,
    alter(offer, ({ body }) => { body.profiles = ["nw.direct-v4"]; }),
    alter(offer, ({ body }) => { body.generation = 1; }),
    alter(offer, ({ body }) => { body.profiles = ["nw.direct-v5.ml-kem-1024.ml-dsa-87.sha384.aes-256-gcm"]; }),
    alter(offer, ({ body }) => { body.nonce = body.nonce.slice(0, -1); }),
    alter(offer, ({ body }) => { body.relationshipId = body.relationshipId.toLowerCase(); }),
    alter(offer, (frame) => { frame.authoritySignature = flipped(frame.authoritySignature); }),
    alter(offer, (frame) => { frame.endpointSignature = flipped(frame.endpointSignature); })
  ]) {
    await assert.rejects(responder.answerOffer({ ...reply, offer: frame }));
  }
});

test("Direct v5 allows retries after bad frames and rejects concurrent use or discard", { skip }, async () => {
  const { initiator, responder, start, reply } = await invitation();
  const m1 = await initiator.createOffer(start);
  const m2 = await responder.answerOffer({ ...reply, offer: m1.offer });
  const invalidAnswer = alter(m2.answer, (frame) => { frame.endpointSignature = flipped(frame.endpointSignature); });
  await assert.rejects(initiator.finishOffer({ state: m1.state, answer: invalidAnswer }), /endpoint signature verification/);
  const finishing = initiator.finishOffer({ state: m1.state, answer: m2.answer });
  await assert.rejects(initiator.finishOffer({ state: m1.state, answer: m2.answer }), /already in use/);
  assert.throws(() => initiator.discard(m1.state), /already in use/);
  const m3 = await finishing;
  await assert.rejects(initiator.finishOffer({ state: m1.state, answer: m2.answer }), /already been used/);

  const invalidFinish = alter(m3.finish, (frame) => { frame.tag = flipped(frame.tag); });
  await assert.rejects(responder.confirmFinish({ state: m2.state, finish: invalidFinish }), /initiator key confirmation/);
  const confirming = responder.confirmFinish({ state: m2.state, finish: m3.finish });
  await assert.rejects(responder.confirmFinish({ state: m2.state, finish: m3.finish }), /already in use/);
  const m4 = await confirming;
  await assert.rejects(responder.confirmFinish({ state: m2.state, finish: m3.finish }), /already been used/);

  const invalidConfirmation = alter(m4.confirmation, (frame) => { frame.tag = flipped(frame.tag); });
  await assert.rejects(initiator.acceptConfirmation({ state: m3.state, confirmation: invalidConfirmation }), /responder key confirmation/);
  const accepting = initiator.acceptConfirmation({ state: m3.state, confirmation: m4.confirmation });
  await assert.rejects(initiator.acceptConfirmation({ state: m3.state, confirmation: m4.confirmation }), /already in use/);
  const result = await accepting;
  assert.deepEqual(result.sessionRoot, m4.result.sessionRoot);
  await assert.rejects(initiator.acceptConfirmation({ state: m3.state, confirmation: m4.confirmation }), /already been used/);
});

test("Direct v5 retains pending state after a provider failure and clears it on explicit discard", { skip }, async () => {
  class IntermittentWebCrypto extends WebCryptoPrimitives {
    calls = 0;

    async hkdfSha384(input) {
      this.calls += 1;
      if (this.calls === 2) throw new Error("temporary HKDF failure");
      return super.hkdfSha384(input);
    }
  }
  const { initiator, responder, start, reply } = await invitation({ webcrypto: new IntermittentWebCrypto() });
  const m1 = await initiator.createOffer(start);
  const m2 = await responder.answerOffer({ ...reply, offer: m1.offer });
  await assert.rejects(initiator.finishOffer({ state: m1.state, answer: m2.answer }), /temporary HKDF failure/);
  const m3 = await initiator.finishOffer({ state: m1.state, answer: m2.answer });
  const m4 = await responder.confirmFinish({ state: m2.state, finish: m3.finish });
  initiator.discard(m3.state);
  await assert.rejects(initiator.acceptConfirmation({ state: m3.state, confirmation: m4.confirmation }), /already been used/);
});

test("Direct v5 requires the explicit ML-KEM-1024 and ML-DSA-87 provider", { skip }, async () => {
  const factory = (await import(wasmModulePath)).default;
  const pqc = await NoctweaveOQSWasmAdapter.fromFactory(factory);
  assert.throws(() => new DirectV5Bootstrap({ pqc }), /requires the explicit ML-KEM-1024 and ML-DSA-87 provider/);
});
