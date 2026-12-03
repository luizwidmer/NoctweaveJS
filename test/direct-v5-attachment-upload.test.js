import assert from "node:assert/strict";
import test from "node:test";
import {
  acceptDirectV5AttachmentChunkReceipt, acceptDirectV5AttachmentCreateReceipt, createDirectV5AttachmentUpload,
  directV5AttachmentCreateRequest, directV5AttachmentUploadIsReady, matchesDirectV5AttachmentUpload,
  nextDirectV5AttachmentUploadRequest, validateDirectV5AttachmentUpload
} from "../client/direct-v5-attachment-upload.js";
import { base64, canonicalJson, directV5AttachmentLimits, openDirectV5AttachmentChunk, swiftISODate, WebCryptoPrimitives } from "../src/index.js";

const crypto = new WebCryptoPrimitives();
const binding = {
  relationshipId: "8D46E01D-318E-4B3B-9F10-310D4E432F61",
  conversationId: "39D69B4D-902D-4267-AD67-7E52E7C68BBB",
  transcriptHash: Buffer.alloc(48, 0x55).toString("base64"), sender: "initiator"
};
const transactionId = "00000000-0000-4000-8000-000000000002";
const mimeType = "application/octet-stream";
const ttlSeconds = 90;
const now = Date.parse("2026-12-01T08:00:00Z") + 250;
const chunkSize = directV5AttachmentLimits.chunkSize;
const restore = (intent) => JSON.parse(canonicalJson(intent));

async function stageUpload() {
  const bytes = Uint8Array.from({ length: chunkSize + 3 }, (_, index) => index % 17);
  const input = { crypto, binding, transactionId, bytes, mimeType, ttlSeconds };
  const intent = restore(await createDirectV5AttachmentUpload(input));
  return { input, intent };
}

test("Direct v5 attachment upload stages exact ciphertext and advances a durable sequential receipt prefix", async () => {
  const { input, intent } = await stageUpload();
  const context = { crypto, intent, binding, now };
  const descriptor = validateDirectV5AttachmentUpload(intent, binding);
  assert.equal(descriptor.metadata.byteCount, input.bytes.length);
  assert.equal(descriptor.metadata.ttlSeconds, ttlSeconds);
  assert.equal(Object.hasOwn(intent, "plaintext"), false);
  assert.equal(directV5AttachmentUploadIsReady(context), false);
  assert.equal(await matchesDirectV5AttachmentUpload({ ...input, intent }), true);
  assert.equal(await matchesDirectV5AttachmentUpload({ ...input, intent, ttlSeconds: 91 }), false);
  assert.equal(await matchesDirectV5AttachmentUpload({ ...input, intent, mimeType: "image/png" }), false);
  assert.equal(await matchesDirectV5AttachmentUpload({ ...input, intent, bytes: input.bytes.slice(1) }), false);
  const changedBytes = new Uint8Array(input.bytes);
  changedBytes[0] ^= 1;
  assert.equal(await matchesDirectV5AttachmentUpload({ ...input, intent, bytes: changedBytes }), false);
  assert.equal(await matchesDirectV5AttachmentUpload({ ...input, intent, transactionId: binding.relationshipId }), false);

  await assert.rejects(nextDirectV5AttachmentUploadRequest(context), /anchored create receipt/);
  const createRequest = await directV5AttachmentCreateRequest(context);
  assert.deepEqual(await directV5AttachmentCreateRequest({ ...context, intent: restore(intent) }), createRequest);
  const receipt = { blobID: createRequest.blobID.toUpperCase(), blobCapability: createRequest.blobCapability,
    chunkCount: 2, expiresAt: swiftISODate(new Date(now + 50_000)) };
  const created = await acceptDirectV5AttachmentCreateReceipt({ ...context, receipt });
  assert.equal(intent.expiresAt, null);
  assert.equal(created.expiresAt, receipt.expiresAt);
  assert.equal(await acceptDirectV5AttachmentCreateReceipt({ ...context, intent: created, receipt }), created);

  let current = restore(created);
  for (const chunkIndex of [0, 1]) {
    const request = await nextDirectV5AttachmentUploadRequest({ ...context, intent: current });
    assert.deepEqual(await nextDirectV5AttachmentUploadRequest({ ...context, intent: restore(current) }), request);
    assert.equal(request.chunkIndex, chunkIndex);
    assert.equal(request.blobCapability, createRequest.blobCapability);
    assert.equal(Buffer.from(request.idempotencyKey, "base64").length, 32);
    const wire = Buffer.from(request.payload, "base64");
    const plaintext = await openDirectV5AttachmentChunk({ crypto, descriptor, binding, chunkIndex, wire });
    assert.deepEqual(plaintext, input.bytes.subarray(chunkIndex * chunkSize, (chunkIndex + 1) * chunkSize));
    plaintext.fill(0);
    const acknowledged = { blobID: request.blobID, chunkIndex, payload: request.payload };
    const advanced = acceptDirectV5AttachmentChunkReceipt({ ...context, intent: current, receipt: acknowledged });
    assert.equal(current.uploadedChunks, chunkIndex);
    assert.equal(advanced.uploadedChunks, chunkIndex + 1);
    assert.equal(acceptDirectV5AttachmentChunkReceipt({ ...context, intent: advanced, receipt: acknowledged }), advanced);
    current = restore(advanced);
  }
  assert.equal(directV5AttachmentUploadIsReady({ ...context, intent: current }), true);
  assert.equal(await nextDirectV5AttachmentUploadRequest({ ...context, intent: current }), null);
  const expired = { ...context, intent: current, now: Date.parse(receipt.expiresAt) };
  assert.equal(directV5AttachmentUploadIsReady(expired), false);
  await assert.rejects(nextDirectV5AttachmentUploadRequest(expired), /expired/);
  await assert.rejects(acceptDirectV5AttachmentCreateReceipt({ ...expired, receipt }), /expired/);
});

test("Direct v5 attachment upload rejects mismatched receipt identity, substituted data and invalid durable state", async () => {
  const { input, intent } = await stageUpload();
  const context = { crypto, intent, binding, now };
  const request = await directV5AttachmentCreateRequest(context);
  const { blobID, blobCapability, chunkCount } = request;
  const receipt = { blobID, blobCapability, chunkCount, expiresAt: swiftISODate(new Date(now + 60_000)) };
  for (const changes of [
    { blobID: binding.relationshipId }, { blobCapability: base64(new Uint8Array(32)) }, { chunkCount: 3 },
    { expiresAt: swiftISODate(new Date(now - 500)) }, { expiresAt: swiftISODate(new Date(now + 91_000)) },
    { expiresAt: "2026-12-01T08:01:00.000Z" }, { ttlSeconds }
  ]) await assert.rejects(acceptDirectV5AttachmentCreateReceipt({ ...context, receipt: { ...receipt, ...changes } }));
  const created = await acceptDirectV5AttachmentCreateReceipt({ ...context, receipt });
  await assert.rejects(acceptDirectV5AttachmentCreateReceipt({ ...context, intent: created,
    receipt: { ...receipt, expiresAt: swiftISODate(new Date(now + 61_000)) } }), /changed the anchored expiry/);
  const first = await nextDirectV5AttachmentUploadRequest({ ...context, intent: created });
  for (const invalid of [
    { blobID, chunkIndex: 1, payload: intent.chunks[1].payload },
    { blobID, chunkIndex: 0, payload: base64(new Uint8Array(chunkSize + 28)) },
    { blobID: binding.relationshipId, chunkIndex: 0, payload: first.payload },
    { blobID, chunkIndex: 0, payload: first.payload, blobCapability }
  ]) assert.throws(() => acceptDirectV5AttachmentChunkReceipt({ ...context, intent: created, receipt: invalid }));
  assert.equal(created.uploadedChunks, 0);
  assert.throws(() => validateDirectV5AttachmentUpload(intent, { ...binding, sender: "responder" }), /expected session and direction/);
  await assert.rejects(directV5AttachmentCreateRequest({ ...context, binding: { ...binding, conversationId: binding.relationshipId } }),
    /expected session and direction/);
  assert.throws(() => validateDirectV5AttachmentUpload({ ...intent, uploadedChunks: 1 }, binding), /requires a create receipt/);
  assert.throws(() => validateDirectV5AttachmentUpload({ ...intent, descriptorWire: "AA==" }, binding));
  assert.throws(() => validateDirectV5AttachmentUpload({ ...intent, chunks: intent.chunks.slice(0, 1) }, binding));
  const [left, right] = intent.chunks;
  assert.throws(() => validateDirectV5AttachmentUpload({ ...intent, chunks: [left, { ...right, idempotencyKey: left.idempotencyKey }] }, binding),
    /Duplicate/);
  assert.throws(() => validateDirectV5AttachmentUpload({ ...intent, chunks: [left, { ...right, payload: left.payload }] }, binding),
    /ciphertext.*invalid length/);
  const unpaddedBits = `${base64(new Uint8Array(chunkSize + 28)).slice(0, -2)}B=`;
  assert.throws(() => validateDirectV5AttachmentUpload({ ...intent, chunks: [{ ...left, payload: unpaddedBits }, right] }, binding),
    /canonical base64/);
  const invalidCharacter = `${left.payload.slice(0, -2)}\n=`;
  assert.throws(() => validateDirectV5AttachmentUpload({ ...intent, chunks: [{ ...left, payload: invalidCharacter }, right] }, binding),
    /canonical base64/);
  await assert.rejects(createDirectV5AttachmentUpload({ ...input, transactionId: binding.relationshipId.toLowerCase() }), /uppercase UUID/);
});
