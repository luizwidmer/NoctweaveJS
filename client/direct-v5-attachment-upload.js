import {
  createDirectV5AttachmentDescriptor, decodeDirectV5AttachmentDescriptor, deriveDirectV5AttachmentBlobCapability,
  directV5AttachmentLimits, encodeDirectV5AttachmentDescriptor, sealDirectV5AttachmentChunk, validateDirectV5AttachmentBinding
} from "../src/crypto/direct-v5-attachment.js";
import { base64 } from "../src/crypto/swift-canonical.js";
import { requireBase64, requireExactRecord, requireInteger, timestampMilliseconds } from "../src/private-v2.js";

const upperUUID = /^[0-9A-F]{8}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{12}$/u;
const base64Alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const invalidBase64Character = /[^A-Za-z0-9+/]/u;
const latestRelayTimestampMs = 4_102_444_800_000;
const sealedChunkOverhead = 12 + 16;
const uploadFields = ["version", "transactionId", "binding", "descriptorWire", "chunks", "expiresAt", "uploadedChunks"];
const { chunkSize, defaultTTLSeconds, maximumBytes, maximumDescriptorBytes } = directV5AttachmentLimits;

export async function createDirectV5AttachmentUpload({ crypto, transactionId, binding, bytes, mimeType, ttlSeconds = defaultTTLSeconds }) {
  requireTransactionId(transactionId);
  const bound = validateDirectV5AttachmentBinding(binding);
  if (!(bytes instanceof Uint8Array) || bytes.byteLength < 1 || bytes.byteLength > maximumBytes) {
    throw new TypeError("Invalid Direct v5 attachment upload byte count.");
  }
  const plaintext = new Uint8Array(bytes);
  let descriptorWire;
  try {
    const descriptor = await createDirectV5AttachmentDescriptor({ crypto, bytes: plaintext, mimeType, ttlSeconds });
    descriptorWire = encodeDirectV5AttachmentDescriptor(descriptor);
    const chunks = [];
    const idempotencyKeys = new Set();
    const chunkCount = Math.ceil(plaintext.byteLength / chunkSize);
    for (let chunkIndex = 0; chunkIndex < chunkCount; chunkIndex++) {
      const wire = await sealDirectV5AttachmentChunk({ crypto, binding: bound, descriptor, chunkIndex,
        plaintext: plaintext.subarray(chunkIndex * chunkSize, (chunkIndex + 1) * chunkSize) });
      try {
        const idempotencyKey = createIdempotencyKey(crypto);
        if (idempotencyKeys.has(idempotencyKey)) throw new Error("Direct v5 attachment upload idempotency key collision.");
        idempotencyKeys.add(idempotencyKey);
        chunks.push(Object.freeze({ payload: base64(wire), idempotencyKey }));
      } finally {
        wire.fill(0);
      }
    }
    return Object.freeze({
      version: 1, transactionId, binding: bound, descriptorWire: base64(descriptorWire),
      chunks: Object.freeze(chunks), expiresAt: null, uploadedChunks: 0
    });
  } finally {
    descriptorWire?.fill(0);
    plaintext.fill(0);
  }
}

export function validateDirectV5AttachmentUpload(intent, binding) {
  const { descriptor, chunkCount } = inspectUpload(intent, binding);
  const uniqueKeys = new Set();
  for (let chunkIndex = 0; chunkIndex < chunkCount; chunkIndex++) {
    const { idempotencyKey } = validateChunk(intent.chunks[chunkIndex], descriptor, chunkIndex);
    if (uniqueKeys.has(idempotencyKey)) throw new TypeError("Duplicate Direct v5 attachment upload idempotency key.");
    uniqueKeys.add(idempotencyKey);
  }
  return descriptor;
}

export async function matchesDirectV5AttachmentUpload({ crypto, intent, binding, transactionId, bytes, mimeType,
  ttlSeconds = defaultTTLSeconds }) {
  const { descriptor: { metadata } } = inspectUpload(intent, binding);
  if (transactionId !== intent.transactionId || mimeType !== metadata.mimeType || ttlSeconds !== metadata.ttlSeconds ||
      !(bytes instanceof Uint8Array) || bytes.byteLength !== metadata.byteCount) return false;
  const plaintext = new Uint8Array(bytes);
  try {
    const digest = await crypto.sha384(plaintext);
    return base64(digest) === metadata.sha384;
  } finally {
    plaintext.fill(0);
  }
}

export async function directV5AttachmentCreateRequest({ crypto, intent, binding }) {
  const { descriptor, chunkCount, bound } = inspectUpload(intent, binding);
  return Object.freeze({
    ...await blobAddress({ crypto, descriptor, binding: bound }), chunkCount, ttlSeconds: descriptor.metadata.ttlSeconds
  });
}

export async function nextDirectV5AttachmentUploadRequest({ crypto, intent, binding, now = Date.now() }) {
  const { descriptor, chunkCount, bound, expiresAt } = inspectUpload(intent, binding);
  requireLiveCreateReceipt(expiresAt, now);
  const chunkIndex = intent.uploadedChunks;
  if (chunkIndex === chunkCount) return null;
  const chunk = validateChunk(intent.chunks[chunkIndex], descriptor, chunkIndex);
  return Object.freeze({ ...await blobAddress({ crypto, descriptor, binding: bound }), chunkIndex, ...chunk });
}

export async function acceptDirectV5AttachmentCreateReceipt({ crypto, intent, binding, receipt, now = Date.now() }) {
  const request = await directV5AttachmentCreateRequest({ crypto, intent, binding });
  requireExactRecord(receipt, ["blobID", "blobCapability", "chunkCount", "expiresAt"], [], "Direct v5 attachment create receipt");
  const expiresAt = requireRelayExpiry(receipt.expiresAt);
  const latestExpiry = Math.floor(requireClock(now) / 1_000) * 1_000 + request.ttlSeconds * 1_000;
  if (!matchesBlobID(receipt.blobID, request.blobID) || receipt.blobCapability !== request.blobCapability ||
      receipt.chunkCount !== request.chunkCount || expiresAt > latestExpiry) {
    throw new Error("Direct v5 attachment create receipt does not match the staged upload.");
  }
  requireLiveCreateReceipt(expiresAt, now);
  if (intent.expiresAt !== null) {
    if (intent.expiresAt !== receipt.expiresAt) throw new Error("Direct v5 attachment create receipt changed the anchored expiry.");
    return intent;
  }
  return Object.freeze({ ...intent, expiresAt: receipt.expiresAt });
}

export function acceptDirectV5AttachmentChunkReceipt({ intent, binding, receipt, now = Date.now() }) {
  const { descriptor, chunkCount, expiresAt } = inspectUpload(intent, binding);
  requireLiveCreateReceipt(expiresAt, now);
  requireExactRecord(receipt, ["blobID", "chunkIndex", "payload"], [], "Direct v5 attachment chunk receipt");
  const chunkIndex = requireInteger(receipt.chunkIndex, "Direct v5 attachment receipt index", 0, chunkCount - 1);
  if (Object.is(chunkIndex, -0) || chunkIndex > intent.uploadedChunks ||
      !matchesBlobID(receipt.blobID, descriptor.metadata.id.toLowerCase()) ||
      validateChunk(intent.chunks[chunkIndex], descriptor, chunkIndex).payload !== receipt.payload) {
    throw new Error("Direct v5 attachment chunk receipt does not match the staged upload.");
  }
  if (chunkIndex < intent.uploadedChunks) return intent;
  return Object.freeze({ ...intent, uploadedChunks: intent.uploadedChunks + 1 });
}

export function directV5AttachmentUploadIsReady({ intent, binding, now = Date.now() }) {
  const { chunkCount, expiresAt } = inspectUpload(intent, binding);
  return intent.uploadedChunks === chunkCount && expiresAt !== null && expiresAt > requireClock(now);
}

function inspectUpload(intent, expectedBinding) {
  requireExactRecord(intent, uploadFields, [], "Direct v5 attachment upload");
  if (intent.version !== 1) throw new TypeError("Invalid Direct v5 attachment upload version.");
  requireTransactionId(intent.transactionId);
  const bound = validateDirectV5AttachmentBinding(intent.binding);
  const expected = validateDirectV5AttachmentBinding(expectedBinding);
  if (Object.keys(bound).some((field) => bound[field] !== expected[field])) {
    throw new TypeError("Direct v5 attachment upload does not match the expected session and direction.");
  }
  const descriptor = decodeUploadDescriptor(intent.descriptorWire);
  const chunkCount = Math.ceil(descriptor.metadata.byteCount / chunkSize);
  if (!Array.isArray(intent.chunks) || intent.chunks.length !== chunkCount || Object.is(intent.uploadedChunks, -0)) {
    throw new TypeError("Invalid Direct v5 attachment upload chunk state.");
  }
  requireInteger(intent.uploadedChunks, "Direct v5 attachment uploaded chunk count", 0, chunkCount);
  const expiresAt = intent.expiresAt === null ? null : requireRelayExpiry(intent.expiresAt);
  if (expiresAt === null && intent.uploadedChunks !== 0) throw new TypeError("Direct v5 attachment upload prefix requires a create receipt.");
  return { descriptor, chunkCount, expiresAt, bound };
}

function decodeUploadDescriptor(encoded) {
  if (typeof encoded !== "string" || encoded.length > 4 * Math.ceil(maximumDescriptorBytes / 3)) {
    throw new TypeError("Invalid Direct v5 attachment upload descriptor size.");
  }
  const wire = requireBase64(encoded, undefined, "Direct v5 attachment upload descriptor");
  try {
    return decodeDirectV5AttachmentDescriptor(wire);
  } finally {
    wire.fill(0);
  }
}

function validateChunk(chunk, descriptor, chunkIndex) {
  requireExactRecord(chunk, ["payload", "idempotencyKey"], [], "Direct v5 attachment upload chunk");
  const length = Math.min(chunkSize, descriptor.metadata.byteCount - chunkIndex * chunkSize) + sealedChunkOverhead;
  requireEncodedLength(chunk.payload, length, "Direct v5 attachment upload ciphertext");
  requireEncodedLength(chunk.idempotencyKey, 32, "Direct v5 attachment upload idempotency key");
  return { payload: chunk.payload, idempotencyKey: chunk.idempotencyKey };
}

function requireEncodedLength(value, length, label) {
  if (typeof value !== "string" || value.length !== 4 * Math.ceil(length / 3)) throw new TypeError(`${label} has an invalid length.`);
  const padding = (3 - (length % 3)) % 3;
  const end = value.length - padding;
  if (invalidBase64Character.test(value.slice(0, end)) || (padding !== 0 &&
      (value.slice(end) !== "=".repeat(padding) || base64Alphabet.indexOf(value[end - 1]) % (2 ** (padding * 2)) !== 0))) {
    throw new TypeError(`${label} must use canonical base64.`);
  }
}

function requireTransactionId(value) {
  if (typeof value !== "string" || value.length !== 36 || !upperUUID.test(value)) {
    throw new TypeError("Direct v5 attachment transaction requires a canonical uppercase UUID.");
  }
}

function matchesBlobID(value, expected) {
  return typeof value === "string" && value.length === 36 && value.toLowerCase() === expected;
}

function requireClock(now) {
  return requireInteger(now, "Direct v5 attachment retry clock", 0, Number.MAX_SAFE_INTEGER);
}

function requireRelayExpiry(value) {
  if (typeof value !== "string") throw new TypeError("Direct v5 attachment create expiry must be a canonical timestamp.");
  const expiry = timestampMilliseconds(value, "Direct v5 attachment create expiry");
  if (expiry <= 0 || expiry > latestRelayTimestampMs) throw new TypeError("Direct v5 attachment create expiry is out of range.");
  return expiry;
}

function requireLiveCreateReceipt(expiresAt, now) {
  if (expiresAt === null) throw new Error("Direct v5 attachment upload requires an anchored create receipt.");
  if (expiresAt <= requireClock(now)) throw new Error("Direct v5 attachment upload has expired.");
}

function createIdempotencyKey(crypto) {
  const random = crypto.randomBytes(32);
  if (!(random instanceof Uint8Array) || random.byteLength !== 32) throw new TypeError("Invalid Direct v5 attachment idempotency key.");
  try {
    return base64(random);
  } finally {
    random.fill(0);
  }
}

async function blobAddress({ crypto, descriptor, binding }) {
  const capability = await deriveDirectV5AttachmentBlobCapability({ crypto, binding, descriptor });
  try {
    return { blobID: descriptor.metadata.id.toLowerCase(), blobCapability: base64(capability) };
  } finally {
    capability.fill(0);
  }
}
