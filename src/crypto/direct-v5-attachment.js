import { concatBytes, equalBytes, requireBase64, requireExactRecord, requireInteger, requireNonzeroFixedBase64 } from "../private-v2.js";
import { parseExactJSON } from "../strict-json.js";
import { base64, canonicalJsonBytes, swiftUUID } from "./swift-canonical.js";

export const directV5AttachmentType = "nw.direct-v5.attachment";
export const directV5AttachmentLimits = Object.freeze({
  maximumBytes: 8 * 1_024 * 1_024, chunkSize: 65_536, maximumDescriptorBytes: 1_024,
  minimumTTLSeconds: 60, maximumTTLSeconds: 604_800, defaultTTLSeconds: 86_400
});

const version = 1;
const nonceBytes = 12;
const tagBytes = 16;
const keyBytes = 32;
const digestBytes = 48;
const uuidPattern = /^[0-9A-F]{8}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{12}$/u;
const invalidMIMECharacter = /[^a-z0-9!#$&^_.+-]/u;
const decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

export async function createDirectV5AttachmentDescriptor({ crypto, bytes, mimeType, id = swiftUUID(),
  ttlSeconds = directV5AttachmentLimits.defaultTTLSeconds }) {
  requireBytes(bytes, 1, directV5AttachmentLimits.maximumBytes, "Direct v5 attachment plaintext");
  const plaintext = new Uint8Array(bytes);
  let secret;
  try {
    const sha384 = base64(requireBytes(await crypto.sha384(plaintext), digestBytes, digestBytes, "Attachment SHA-384"));
    secret = new Uint8Array(requireBytes(crypto.randomBytes(keyBytes), keyBytes, keyBytes, "Direct v5 attachment secret"));
    return validateDescriptor({ type: directV5AttachmentType, version, metadata: {
      id, mimeType, byteCount: plaintext.byteLength, sha384, ttlSeconds
    }, secret: base64(secret) });
  } finally {
    plaintext.fill(0);
    secret?.fill(0);
  }
}

export function encodeDirectV5AttachmentDescriptor(descriptor) {
  return canonicalJsonBytes(validateDescriptor(descriptor));
}

export function decodeDirectV5AttachmentDescriptor(wire) {
  requireBytes(wire, 1, directV5AttachmentLimits.maximumDescriptorBytes, "Direct v5 attachment descriptor");
  const descriptor = validateDescriptor(parseExactJSON(decoder.decode(wire), { maximumDepth: 2, canonicalNumbers: true }));
  const canonical = canonicalJsonBytes(descriptor);
  try {
    if (!equalBytes(canonical, wire)) throw new TypeError("Direct v5 attachment descriptor must use exact NCJ-1 encoding.");
    return descriptor;
  } finally {
    canonical.fill(0);
  }
}

export function validateDirectV5AttachmentBinding(binding) {
  requireExactRecord(binding, ["relationshipId", "conversationId", "transcriptHash", "sender"], [], "Direct v5 attachment binding");
  const { relationshipId, conversationId, transcriptHash, sender } = binding;
  requireUUID(relationshipId, "Direct v5 attachment relationship ID");
  requireUUID(conversationId, "Direct v5 attachment conversation ID");
  requireEncodedBytes(transcriptHash, digestBytes, "Direct v5 attachment transcript hash");
  if (sender !== "initiator" && sender !== "responder") throw new TypeError("Invalid Direct v5 attachment sender.");
  return Object.freeze({ relationshipId, conversationId, transcriptHash, sender });
}

export async function deriveDirectV5AttachmentBlobCapability({ crypto, binding, descriptor }) {
  const { metadata, secret } = validateDescriptor(descriptor);
  const scope = { version, binding: validateDirectV5AttachmentBinding(binding), metadata };
  return derive(crypto, secret, scope, `${directV5AttachmentType}.blob-capability`);
}

export async function sealDirectV5AttachmentChunk({ crypto, binding, descriptor, chunkIndex, plaintext }) {
  const context = chunkContext(descriptor, binding, chunkIndex);
  requireBytes(plaintext, context.length, context.length, "Direct v5 attachment chunk plaintext");
  const clear = new Uint8Array(plaintext);
  let key, nonce, ciphertext;
  try {
    key = await derive(crypto, context.secret, context.scope, `${directV5AttachmentType}.chunk-key`);
    nonce = new Uint8Array(requireBytes(crypto.randomBytes(nonceBytes), nonceBytes, nonceBytes, "Direct v5 attachment nonce"));
    ciphertext = await crypto.aesGcmEncrypt({ key, nonce, plaintext: clear, additionalData: chunkAAD(context.scope) });
    requireBytes(ciphertext, clear.byteLength + tagBytes, clear.byteLength + tagBytes, "Direct v5 attachment chunk ciphertext");
    return concatBytes(nonce, ciphertext);
  } finally {
    clear.fill(0);
    key?.fill(0);
    nonce?.fill(0);
    if (ciphertext instanceof Uint8Array) ciphertext.fill(0);
  }
}

export async function openDirectV5AttachmentChunk({ crypto, binding, descriptor, chunkIndex, wire }) {
  const context = chunkContext(descriptor, binding, chunkIndex);
  const length = context.length + nonceBytes + tagBytes;
  requireBytes(wire, length, length, "Direct v5 encrypted attachment chunk");
  const sealed = new Uint8Array(wire);
  let key, clear;
  try {
    key = await derive(crypto, context.secret, context.scope, `${directV5AttachmentType}.chunk-key`);
    clear = await crypto.aesGcmDecrypt({ key, nonce: sealed.subarray(0, nonceBytes), ciphertext: sealed.subarray(nonceBytes),
      additionalData: chunkAAD(context.scope) });
    return requireBytes(clear, context.length, context.length, "Direct v5 attachment chunk plaintext");
  } catch (error) {
    if (clear instanceof Uint8Array) clear.fill(0);
    throw error;
  } finally {
    key?.fill(0);
    sealed.fill(0);
  }
}

export async function verifyDirectV5AttachmentBytes({ crypto, descriptor, bytes }) {
  const { metadata } = validateDescriptor(descriptor);
  requireBytes(bytes, metadata.byteCount, metadata.byteCount, "Direct v5 attachment plaintext");
  const digest = requireBytes(await crypto.sha384(bytes), digestBytes, digestBytes, "Attachment SHA-384");
  if (!equalBytes(digest, requireBase64(metadata.sha384, digestBytes, "Direct v5 attachment SHA-384"))) {
    throw new Error("Direct v5 attachment does not match its authenticated SHA-384 digest.");
  }
}

function validateDescriptor(descriptor) {
  requireExactRecord(descriptor, ["type", "version", "metadata", "secret"], [], "Direct v5 attachment descriptor");
  if (descriptor.type !== directV5AttachmentType || descriptor.version !== version) {
    throw new TypeError("Invalid Direct v5 attachment descriptor type or version.");
  }
  requireExactRecord(descriptor.metadata, ["id", "mimeType", "byteCount", "sha384", "ttlSeconds"], [], "Direct v5 attachment metadata");
  const { id, mimeType, byteCount, sha384, ttlSeconds } = descriptor.metadata;
  requireUUID(id, "Direct v5 attachment ID");
  requireMIME(mimeType);
  requireInteger(byteCount, "Direct v5 attachment byte count", 1, directV5AttachmentLimits.maximumBytes);
  requireEncodedBytes(sha384, digestBytes, "Direct v5 attachment SHA-384");
  requireInteger(ttlSeconds, "Direct v5 attachment TTL", directV5AttachmentLimits.minimumTTLSeconds, directV5AttachmentLimits.maximumTTLSeconds);
  if (typeof descriptor.secret !== "string" || descriptor.secret.length !== 44) throw new TypeError("Invalid Direct v5 attachment secret.");
  requireNonzeroFixedBase64(descriptor.secret, keyBytes, "Direct v5 attachment secret").fill(0);
  return Object.freeze({ type: directV5AttachmentType, version, metadata: Object.freeze({ id, mimeType, byteCount, sha384, ttlSeconds }),
    secret: descriptor.secret });
}

function requireMIME(value) {
  if (typeof value !== "string" || value.length > 128) throw new TypeError("Invalid Direct v5 attachment MIME type.");
  const components = value.split("/");
  if (components.length !== 2 || components.some((part) => part === "" || invalidMIMECharacter.test(part))) {
    throw new TypeError("Invalid Direct v5 attachment MIME type.");
  }
}

function requireUUID(value, label) {
  if (typeof value !== "string" || value.length !== 36 || !uuidPattern.test(value)) {
    throw new TypeError(`${label} must be a canonical uppercase UUID.`);
  }
}

function requireEncodedBytes(value, length, label) {
  if (typeof value !== "string" || value.length !== 4 * Math.ceil(length / 3)) throw new TypeError(`${label} has an invalid length.`);
  requireBase64(value, length, label).fill(0);
}

function requireBytes(value, minimum, maximum, label) {
  if (!(value instanceof Uint8Array) || value.byteLength < minimum || value.byteLength > maximum) {
    throw new TypeError(`${label} has an invalid byte count.`);
  }
  return value;
}

function chunkContext(descriptor, binding, chunkIndex) {
  const { metadata, secret } = validateDescriptor(descriptor);
  const { chunkSize } = directV5AttachmentLimits;
  const count = Math.ceil(metadata.byteCount / chunkSize);
  requireInteger(chunkIndex, "Direct v5 attachment chunk index", 0, count - 1);
  return {
    secret, scope: { version, binding: validateDirectV5AttachmentBinding(binding), metadata, chunkIndex },
    length: Math.min(chunkSize, metadata.byteCount - chunkIndex * chunkSize)
  };
}

function chunkAAD(scope) {
  return canonicalJsonBytes({ purpose: `${directV5AttachmentType}.chunk`, ...scope });
}

async function derive(crypto, secret, scope, purpose) {
  const ikm = requireBase64(secret, keyBytes, "Direct v5 attachment secret");
  let derived;
  try {
    derived = await crypto.hkdfSha384({ ikm, salt: requireBase64(scope.binding.transcriptHash, digestBytes, "Direct v5 transcript hash"),
      info: canonicalJsonBytes({ purpose, ...scope }), length: keyBytes });
    return requireBytes(derived, keyBytes, keyBytes, "Direct v5 attachment derived key");
  } catch (error) {
    if (derived instanceof Uint8Array) derived.fill(0);
    throw error;
  } finally {
    ikm.fill(0);
  }
}
