import assert from "node:assert/strict";
import { createDecipheriv, createHash, hkdfSync } from "node:crypto";
import test from "node:test";
import {
  canonicalJsonBytes, createDirectV5AttachmentDescriptor, decodeDirectV5AttachmentDescriptor,
  deriveDirectV5AttachmentBlobCapability, directV5AttachmentLimits, encodeDirectV5AttachmentDescriptor,
  openDirectV5AttachmentChunk, sealDirectV5AttachmentChunk, verifyDirectV5AttachmentBytes, WebCryptoPrimitives
} from "../src/index.js";

class FixtureCrypto extends WebCryptoPrimitives {
  randomBytes(length) {
    return new Uint8Array(length).fill(length);
  }
}

const crypto = new FixtureCrypto();
const binding = {
  relationshipId: "8D46E01D-318E-4B3B-9F10-310D4E432F61",
  conversationId: "39D69B4D-902D-4267-AD67-7E52E7C68BBB",
  transcriptHash: Buffer.alloc(48, 0x55).toString("base64"), sender: "initiator"
};
const id = "00000000-0000-4000-8000-000000000002";

test("Direct v5 attachments bind the fixed chunk geometry and capability to the canonical descriptor", async () => {
  const bytes = Uint8Array.from({ length: directV5AttachmentLimits.chunkSize + 3 }, (_, index) => index % 17);
  const descriptor = await createDirectV5AttachmentDescriptor({ crypto, bytes, mimeType: "application/octet-stream", id });
  assert.deepEqual(descriptor, { type: "nw.direct-v5.attachment", version: 1, metadata: {
    id, mimeType: "application/octet-stream", byteCount: bytes.length, sha384: createHash("sha384").update(bytes).digest("base64"),
    ttlSeconds: 86_400
  }, secret: Buffer.alloc(32, 32).toString("base64") });
  const wire = encodeDirectV5AttachmentDescriptor(descriptor);
  assert.deepEqual(wire, canonicalJsonBytes(descriptor));
  assert.deepEqual(decodeDirectV5AttachmentDescriptor(wire), descriptor);

  const { metadata } = descriptor;
  const salt = Buffer.from(binding.transcriptHash, "base64");
  const secret = Buffer.from(descriptor.secret, "base64");
  const referenceKey = (purpose, tail = {}) => new Uint8Array(hkdfSync("sha384", secret, salt,
    canonicalJsonBytes({ purpose, version: 1, binding, metadata, ...tail }), 32));
  const context = { crypto, descriptor, binding };
  const capability = await deriveDirectV5AttachmentBlobCapability(context);
  assert.deepEqual(capability, referenceKey("nw.direct-v5.attachment.blob-capability"));
  assert.notDeepEqual(await deriveDirectV5AttachmentBlobCapability({ ...context, binding: { ...binding, sender: "responder" } }), capability);

  for (const chunkIndex of [0, 1]) {
    const plaintext = bytes.subarray(chunkIndex * directV5AttachmentLimits.chunkSize,
      (chunkIndex + 1) * directV5AttachmentLimits.chunkSize);
    const chunk = await sealDirectV5AttachmentChunk({ ...context, chunkIndex, plaintext });
    assert.equal(chunk.length, plaintext.length + 28);
    assert.deepEqual(await openDirectV5AttachmentChunk({ ...context, chunkIndex, wire: chunk }), plaintext);
    const chunkKey = referenceKey("nw.direct-v5.attachment.chunk-key", { chunkIndex });
    assert.notDeepEqual(chunkKey, capability);
    const decipher = createDecipheriv("aes-256-gcm", chunkKey, chunk.subarray(0, 12));
    decipher.setAAD(canonicalJsonBytes({ purpose: "nw.direct-v5.attachment.chunk", version: 1, binding, metadata, chunkIndex }));
    decipher.setAuthTag(chunk.subarray(-16));
    assert.deepEqual(Buffer.concat([decipher.update(chunk.subarray(12, -16)), decipher.final()]), Buffer.from(plaintext));

    const changedDescriptor = { ...descriptor, metadata: { ...metadata, ttlSeconds: 61 } };
    await assert.rejects(openDirectV5AttachmentChunk({ ...context, chunkIndex, wire: chunk, descriptor: changedDescriptor }));
    await assert.rejects(openDirectV5AttachmentChunk({ ...context, chunkIndex, wire: chunk,
      binding: { ...binding, sender: "responder" } }));
    await assert.rejects(openDirectV5AttachmentChunk({ ...context, chunkIndex: 1 - chunkIndex, wire: chunk }));
    chunk[chunk.length - 1] ^= 1;
    await assert.rejects(openDirectV5AttachmentChunk({ ...context, chunkIndex, wire: chunk }));
  }
  await verifyDirectV5AttachmentBytes({ crypto, descriptor, bytes });
  bytes[0] ^= 1;
  await assert.rejects(verifyDirectV5AttachmentBytes({ crypto, descriptor, bytes }), /SHA-384 digest/);
});

test("Direct v5 attachment descriptors reject noncanonical fields and ambiguous media types", async () => {
  const descriptor = await createDirectV5AttachmentDescriptor({ crypto, bytes: Uint8Array.of(9), mimeType: "image/png", id });
  const metadata = (changes) => ({ ...descriptor, metadata: { ...descriptor.metadata, ...changes } });
  for (const invalid of [
    metadata({ mimeType: "image/png\n" }), metadata({ mimeType: "image/png; charset=utf-8" }), metadata({ mimeType: "Image/png" }),
    metadata({ mimeType: "text/a/b" }), metadata({ mimeType: `text/${"a".repeat(124)}` }), metadata({ ttlSeconds: 59 }),
    metadata({ ttlSeconds: 604_801 }), metadata({ byteCount: 8 * 1_024 * 1_024 + 1 }), metadata({ sha384: "AA==" }),
    metadata({ id: binding.relationshipId.toLowerCase() }), { ...descriptor, secret: Buffer.alloc(32).toString("base64") },
    { ...descriptor, secret: descriptor.secret.slice(0, -1) }, { ...descriptor, extra: false }
  ]) assert.throws(() => decodeDirectV5AttachmentDescriptor(canonicalJsonBytes(invalid)));
  const valid = new TextDecoder().decode(encodeDirectV5AttachmentDescriptor(descriptor));
  assert.throws(() => decodeDirectV5AttachmentDescriptor(new TextEncoder().encode(` ${valid}`)), /NCJ-1/);
});
