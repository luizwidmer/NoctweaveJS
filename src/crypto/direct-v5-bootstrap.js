import { parseExactJSON } from "../strict-json.js";
import { NoctweaveOQSWasmAdapter } from "./oqs-wasm-adapter.js";
import { base64, canonicalJsonBytes } from "./swift-canonical.js";
import { WebCryptoPrimitives } from "./webcrypto.js";

export const directV5BootstrapProfile = "nw.direct-v5.ml-kem-1024.ml-dsa-87.sha384.aes-256-gcm.attachments-v1";
export const directV5BootstrapGeneration = 2;

const VERSION = 5;
const MAX_FRAME_BYTES = 64 * 1024;
const NONCE_BYTES = 32;
const DIGEST_BYTES = 48;
const KEM_PUBLIC_BYTES = 1568;
const KEM_PRIVATE_BYTES = 3168;
const KEM_CIPHERTEXT_BYTES = 1568;
const KEM_SECRET_BYTES = 32;
const DSA_PUBLIC_BYTES = 2592;
const DSA_PRIVATE_BYTES = 4896;
const DSA_SIGNATURE_BYTES = 4627;
const OFFER = "nw.direct-v5.offer";
const ANSWER = "nw.direct-v5.answer";
const FINISH = "nw.direct-v5.finish";
const CONFIRM = "nw.direct-v5.confirm";
const decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });
const UUID = /^[0-9A-F]{8}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{12}$/;
const CONTEXT_FIELDS = ["invitationDigest", "relationshipId", "conversationId", "initiatorAuthorityKey", "responderAuthorityKey"];
const SIGNED_FIELDS = ["body", "authoritySignature", "endpointSignature"];
const PARTY_FIELDS = ["type", "version", "nonce", "authorityKey", "endpointKey"];
const messageActivations = new WeakMap();

/** A fresh-relationship exchange over an already authenticated invitation. */
export class DirectV5Bootstrap {
  #pqc;
  #webcrypto;
  #states = new WeakMap();

  static async fromOQSWasmFactory(factory, { wasmOptions, webcrypto } = {}) {
    const pqc = await NoctweaveOQSWasmAdapter.fromFactoryForProfile(factory, "ML-KEM-1024/ML-DSA-87", wasmOptions);
    return new DirectV5Bootstrap({ pqc, webcrypto });
  }

  constructor({ pqc, webcrypto = new WebCryptoPrimitives() }) {
    const profile = pqc?.profile?.();
    if (profile?.kem?.algorithm !== "ML-KEM-1024" || profile.kem.publicKeyLength !== KEM_PUBLIC_BYTES ||
        profile.kem.secretKeyLength !== KEM_PRIVATE_BYTES || profile.kem.ciphertextLength !== KEM_CIPHERTEXT_BYTES ||
        profile.kem.sharedSecretLength !== KEM_SECRET_BYTES || profile.signature?.algorithm !== "ML-DSA-87" ||
        profile.signature.publicKeyLength !== DSA_PUBLIC_BYTES || profile.signature.secretKeyLength !== DSA_PRIVATE_BYTES ||
        profile.signature.signatureLength !== DSA_SIGNATURE_BYTES) {
      throw new TypeError("Direct v5 requires the explicit ML-KEM-1024 and ML-DSA-87 provider.");
    }
    this.#pqc = pqc;
    this.#webcrypto = webcrypto;
  }

  async createOffer({ context, authority, endpoint }) {
    const invitation = validateContext(context);
    const party = this.#localParty(invitation, invitation.initiatorAuthorityKey, authority, endpoint);
    const body = {
      type: OFFER, version: VERSION,
      invitationDigest: invitation.invitationDigest,
      relationshipId: invitation.relationshipId,
      conversationId: invitation.conversationId,
      generation: directV5BootstrapGeneration,
      profiles: [directV5BootstrapProfile],
      ...party
    };
    const envelope = this.#signParty(body, authority.secretKey, endpoint.secretKey);
    const offer = encodeFrame(envelope);
    const state = this.#store("initiator-awaiting-answer", {
      invitation, offer: envelope, endpointSecretKey: new Uint8Array(endpoint.secretKey)
    });
    return { offer, state };
  }

  async answerOffer({ context, offer, authority, endpoint }) {
    const invitation = validateContext(context);
    const envelope = decodeFrame(offer, OFFER);
    const offerBody = envelope.body;
    if (offerBody.invitationDigest !== invitation.invitationDigest ||
        offerBody.relationshipId !== invitation.relationshipId || offerBody.conversationId !== invitation.conversationId) {
      throw new TypeError("Direct v5 offer does not match the authenticated invitation.");
    }
    this.#verifyParty(envelope, invitation, invitation.initiatorAuthorityKey);

    const offerDigest = await this.#offerDigest(envelope);
    const party = this.#localParty(invitation, invitation.responderAuthorityKey, authority, endpoint);
    requireIndependentParties(offerBody, party);
    const prekey = this.#pqc.generateKemKeypair();
    try {
      const body = {
        type: ANSWER, version: VERSION, offerDigest, profile: directV5BootstrapProfile,
        ...party, prekey: base64(requireBytes(prekey.publicKey, KEM_PUBLIC_BYTES, "prekey"))
      };
      requireBytes(prekey.secretKey, KEM_PRIVATE_BYTES, "prekey private key");
      const answer = this.#signParty(body, authority.secretKey, endpoint.secretKey);
      const frame = encodeFrame(answer);
      const state = this.#store("responder-awaiting-finish", {
        invitation, offer: envelope, answer, prekeySecretKey: prekey.secretKey
      });
      return { answer: frame, state };
    } catch (error) {
      wipeBytes(prekey.secretKey);
      throw error;
    }
  }

  async finishOffer({ state, answer }) {
    const pending = this.#begin(state, "initiator-awaiting-answer");
    let sharedSecret;
    let keys;
    let completed = false;
    try {
      const envelope = decodeFrame(answer, ANSWER);
      const offerDigest = await this.#offerDigest(pending.offer);
      if (envelope.body.offerDigest !== offerDigest) {
        throw new TypeError("Direct v5 answer does not commit to the signed offer.");
      }
      this.#verifyParty(envelope, pending.invitation, pending.invitation.responderAuthorityKey);
      requireIndependentParties(pending.offer.body, envelope.body);

      const encapsulated = this.#pqc.encapsulate(decodeBase64(envelope.body.prekey));
      sharedSecret = encapsulated.sharedSecret;
      const ciphertext = base64(requireBytes(encapsulated.ciphertext, KEM_CIPHERTEXT_BYTES, "ciphertext"));
      const transcriptHash = await this.#transcriptHash(pending.offer, envelope, ciphertext);
      keys = await this.#deriveKeys(sharedSecret, transcriptHash);
      const body = { type: FINISH, version: VERSION, transcriptHash: base64(transcriptHash), ciphertext };
      const endpointSignature = checkedSignature(this.#pqc.sign(signableBytes(body, "endpoint"), pending.endpointSecretKey));
      this.#verifySignature(body, "endpoint", endpointSignature, pending.offer.body.endpointKey);
      const tag = base64(await this.#tag(keys.initiator, "initiator", body.transcriptHash));
      const finish = encodeFrame({ body, endpointSignature, tag });
      const next = this.#store("initiator-awaiting-confirmation", {
        invitation: pending.invitation, transcriptHash, initiatorTag: tag,
        initiatorEndpointKey: pending.offer.body.endpointKey, responderEndpointKey: envelope.body.endpointKey,
        responderKey: new Uint8Array(keys.responder), sessionRoot: new Uint8Array(keys.root)
      });
      completed = true;
      return { finish, state: next };
    } finally {
      wipeBytes(sharedSecret);
      wipeKeys(keys);
      this.#end(state, pending, completed);
    }
  }

  async confirmFinish({ state, finish }) {
    const pending = this.#begin(state, "responder-awaiting-finish");
    let sharedSecret;
    let keys;
    let completed = false;
    try {
      const envelope = decodeFrame(finish, FINISH);
      const body = envelope.body;
      const transcriptHash = await this.#transcriptHash(pending.offer, pending.answer, body.ciphertext);
      if (body.transcriptHash !== base64(transcriptHash)) {
        throw new TypeError("Direct v5 finish transcript hash does not match.");
      }
      this.#verifySignature(body, "endpoint", envelope.endpointSignature, pending.offer.body.endpointKey);

      sharedSecret = this.#pqc.decapsulate(decodeBase64(body.ciphertext), pending.prekeySecretKey);
      keys = await this.#deriveKeys(sharedSecret, transcriptHash);
      await this.#verifyTag(keys.initiator, "initiator", body.transcriptHash, envelope.tag);
      const tag = base64(await this.#tag(keys.responder, "responder", body.transcriptHash, envelope.tag));
      const confirmation = encodeFrame({ type: CONFIRM, version: VERSION, transcriptHash: body.transcriptHash, tag });
      const result = authenticatedResult({
        invitation: pending.invitation, transcriptHash, sessionRoot: keys.root, role: "responder",
        initiatorEndpointKey: pending.offer.body.endpointKey, responderEndpointKey: pending.answer.body.endpointKey
      });
      completed = true;
      return { confirmation, result };
    } finally {
      wipeBytes(sharedSecret);
      wipeKeys(keys);
      this.#end(state, pending, completed);
    }
  }

  async acceptConfirmation({ state, confirmation }) {
    const pending = this.#begin(state, "initiator-awaiting-confirmation");
    let completed = false;
    try {
      const envelope = decodeFrame(confirmation, CONFIRM);
      if (envelope.transcriptHash !== base64(pending.transcriptHash)) {
        throw new TypeError("Direct v5 responder confirmation transcript hash does not match.");
      }
      await this.#verifyTag(pending.responderKey, "responder", envelope.transcriptHash, envelope.tag, pending.initiatorTag);
      const result = authenticatedResult({ ...pending, role: "initiator" });
      completed = true;
      return result;
    } finally {
      this.#end(state, pending, completed);
    }
  }

  discard(state) {
    const pending = this.#states.get(state);
    if (!pending) return;
    if (pending.inFlight) throw new TypeError("Direct v5 state is already in use.");
    this.#states.delete(state);
    wipePendingState(pending);
  }

  #localParty(invitation, authorityPin, authority, endpoint) {
    const authorityKey = base64(requireBytes(authority?.publicKey, DSA_PUBLIC_BYTES, "authority public key"));
    const endpointKey = base64(requireBytes(endpoint?.publicKey, DSA_PUBLIC_BYTES, "endpoint public key"));
    requireBytes(authority.secretKey, DSA_PRIVATE_BYTES, "authority private key");
    requireBytes(endpoint.secretKey, DSA_PRIVATE_BYTES, "endpoint private key");
    requirePartyKeys({ authorityKey, endpointKey }, invitation, authorityPin);
    const nonce = base64(requireBytes(this.#webcrypto.randomBytes(NONCE_BYTES), NONCE_BYTES, "nonce"));
    return { nonce, authorityKey, endpointKey };
  }

  #signParty(body, authoritySecretKey, endpointSecretKey) {
    const authoritySignature = checkedSignature(this.#pqc.sign(signableBytes(body, "authority"), authoritySecretKey));
    const endpointSignature = checkedSignature(this.#pqc.sign(signableBytes(body, "endpoint"), endpointSecretKey));
    this.#verifySignature(body, "authority", authoritySignature, body.authorityKey);
    this.#verifySignature(body, "endpoint", endpointSignature, body.endpointKey);
    return { body, authoritySignature, endpointSignature };
  }

  #verifyParty(envelope, invitation, authorityPin) {
    requirePartyKeys(envelope.body, invitation, authorityPin);
    this.#verifySignature(envelope.body, "authority", envelope.authoritySignature, envelope.body.authorityKey);
    this.#verifySignature(envelope.body, "endpoint", envelope.endpointSignature, envelope.body.endpointKey);
  }

  #verifySignature(body, role, signature, publicKey) {
    if (this.#pqc.verify(signableBytes(body, role), decodeBase64(signature), decodeBase64(publicKey)) !== true) {
      throw new TypeError(`Direct v5 ${role} signature verification failed.`);
    }
  }

  async #offerDigest(offer) {
    const digest = await this.#webcrypto.sha384(canonicalJsonBytes(offer));
    return base64(requireBytes(digest, DIGEST_BYTES, "offer digest"));
  }

  async #transcriptHash(offer, answer, ciphertext) {
    const digest = await this.#webcrypto.sha384(canonicalJsonBytes({
      purpose: "nw.direct-v5.transcript", version: VERSION, offer, answer, ciphertext
    }));
    return requireBytes(digest, DIGEST_BYTES, "transcript hash");
  }

  async #deriveKeys(sharedSecret, transcriptHash) {
    requireBytes(sharedSecret, KEM_SECRET_BYTES, "shared secret");
    requireBytes(transcriptHash, DIGEST_BYTES, "transcript hash");
    const derive = async (label) => requireBytes(await this.#webcrypto.hkdfSha384({
      ikm: sharedSecret, salt: transcriptHash, length: DIGEST_BYTES,
      info: canonicalJsonBytes({
        purpose: "nw.direct-v5.key", version: VERSION, label, transcriptHash: base64(transcriptHash)
      })
    }), DIGEST_BYTES, "derived key");
    const keys = {};
    try {
      keys.initiator = await derive("initiator-confirmation");
      keys.responder = await derive("responder-confirmation");
      keys.root = await derive("session-root");
      return keys;
    } catch (error) {
      wipeKeys(keys);
      throw error;
    }
  }

  async #tag(key, role, transcriptHash, initiatorTag) {
    const tag = await this.#webcrypto.hmacSha384({ key, data: confirmationBytes(role, transcriptHash, initiatorTag) });
    return requireBytes(tag, DIGEST_BYTES, "confirmation tag");
  }

  async #verifyTag(key, role, transcriptHash, tag, initiatorTag) {
    const valid = await this.#webcrypto.verifyHmacSha384({
      key, tag: decodeBase64(tag), data: confirmationBytes(role, transcriptHash, initiatorTag)
    });
    if (valid !== true) throw new TypeError(`Direct v5 ${role} key confirmation failed.`);
  }

  #store(phase, values) {
    const state = Object.freeze({});
    this.#states.set(state, { phase, ...values });
    return state;
  }

  #begin(state, phase) {
    const pending = this.#states.get(state);
    if (pending?.phase !== phase) throw new TypeError("Direct v5 state is invalid or has already been used.");
    if (pending.inFlight) throw new TypeError("Direct v5 state is already in use.");
    pending.inFlight = true;
    return pending;
  }

  #end(state, pending, completed) {
    if (completed) {
      this.#states.delete(state);
      wipePendingState(pending);
    } else {
      pending.inFlight = false;
    }
  }
}

function validateContext(value) {
  requireFields(value, CONTEXT_FIELDS);
  requireUUID(value.relationshipId);
  requireUUID(value.conversationId);
  if (value.relationshipId === value.conversationId) {
    throw new TypeError("Direct v5 relationship and conversation IDs must be distinct.");
  }
  const invitation = {
    invitationDigest: base64(requireBytes(value.invitationDigest, DIGEST_BYTES, "invitation digest")),
    relationshipId: value.relationshipId,
    conversationId: value.conversationId,
    initiatorAuthorityKey: base64(requireBytes(value.initiatorAuthorityKey, DSA_PUBLIC_BYTES, "initiator authority key")),
    responderAuthorityKey: base64(requireBytes(value.responderAuthorityKey, DSA_PUBLIC_BYTES, "responder authority key"))
  };
  if (invitation.initiatorAuthorityKey === invitation.responderAuthorityKey) {
    throw new TypeError("Direct v5 authority keys must be distinct.");
  }
  return invitation;
}

function requirePartyKeys(body, invitation, authorityPin) {
  if (body.authorityKey !== authorityPin) {
    throw new TypeError("Direct v5 authority key does not match the authenticated role pin.");
  }
  if (body.endpointKey === invitation.initiatorAuthorityKey || body.endpointKey === invitation.responderAuthorityKey) {
    throw new TypeError("Direct v5 endpoint key reuses an authority key.");
  }
}

function requireIndependentParties(offer, answer) {
  if (offer.endpointKey === answer.endpointKey || offer.nonce === answer.nonce) {
    throw new TypeError("Direct v5 endpoints and nonces must be distinct.");
  }
}

function encodeFrame(value) {
  const encoded = canonicalJsonBytes(value);
  if (encoded.byteLength > MAX_FRAME_BYTES) throw new TypeError("Direct v5 frame exceeds its byte limit.");
  return encoded;
}

function decodeFrame(value, type) {
  if (!(value instanceof Uint8Array) || value.byteLength === 0 || value.byteLength > MAX_FRAME_BYTES) {
    throw new TypeError("Direct v5 frame has an invalid encoding or size.");
  }
  const text = decoder.decode(value);
  const envelope = parseExactJSON(text, { maximumDepth: 8, canonicalNumbers: true });
  if (decoder.decode(canonicalJsonBytes(envelope)) !== text) {
    throw new TypeError("Direct v5 frame must use exact NCJ-1 encoding.");
  }
  if (type === CONFIRM) {
    requireFields(envelope, ["type", "version", "transcriptHash", "tag"]);
    requireVersion(envelope, type);
    requireBase64(envelope.transcriptHash, DIGEST_BYTES, "transcript hash");
    requireBase64(envelope.tag, DIGEST_BYTES, "confirmation tag");
    return envelope;
  }
  if (type === FINISH) {
    requireFields(envelope, ["body", "endpointSignature", "tag"]);
    requireFields(envelope.body, ["type", "version", "transcriptHash", "ciphertext"]);
    requireVersion(envelope.body, type);
    requireBase64(envelope.body.transcriptHash, DIGEST_BYTES, "transcript hash");
    requireBase64(envelope.body.ciphertext, KEM_CIPHERTEXT_BYTES, "ciphertext");
    requireBase64(envelope.endpointSignature, DSA_SIGNATURE_BYTES, "endpoint signature");
    requireBase64(envelope.tag, DIGEST_BYTES, "confirmation tag");
    return envelope;
  }

  requireFields(envelope, SIGNED_FIELDS);
  const body = envelope.body;
  if (type === OFFER) {
    requireFields(body, [...PARTY_FIELDS, "invitationDigest", "relationshipId", "conversationId", "generation", "profiles"]);
    requireBase64(body.invitationDigest, DIGEST_BYTES, "invitation digest");
    requireUUID(body.relationshipId);
    requireUUID(body.conversationId);
    if (body.generation !== directV5BootstrapGeneration || !Array.isArray(body.profiles) ||
        body.profiles.length !== 1 || body.profiles[0] !== directV5BootstrapProfile) {
      throw new TypeError("Direct v5 offer has an invalid generation or profile list.");
    }
  } else {
    requireFields(body, [...PARTY_FIELDS, "offerDigest", "profile", "prekey"]);
    requireBase64(body.offerDigest, DIGEST_BYTES, "offer digest");
    requireBase64(body.prekey, KEM_PUBLIC_BYTES, "prekey");
    if (body.profile !== directV5BootstrapProfile) throw new TypeError("Direct v5 answer has an invalid profile.");
  }
  requireVersion(body, type);
  requireBase64(body.nonce, NONCE_BYTES, "nonce");
  requireBase64(body.authorityKey, DSA_PUBLIC_BYTES, "authority public key");
  requireBase64(body.endpointKey, DSA_PUBLIC_BYTES, "endpoint public key");
  requireBase64(envelope.authoritySignature, DSA_SIGNATURE_BYTES, "authority signature");
  requireBase64(envelope.endpointSignature, DSA_SIGNATURE_BYTES, "endpoint signature");
  return envelope;
}

function requireVersion(body, type) {
  if (body.type !== type || body.version !== VERSION) throw new TypeError("Direct v5 frame type or version is invalid.");
}

function requireFields(value, fields) {
  if (!value || typeof value !== "object" || Array.isArray(value) ||
      Object.keys(value).length !== fields.length || fields.some((field) => !Object.hasOwn(value, field))) {
    throw new TypeError("Direct v5 field set is invalid.");
  }
}

function requireUUID(value) {
  if (typeof value !== "string" || value.length !== 36 || !UUID.test(value)) {
    throw new TypeError("Direct v5 ID must be an uppercase UUID.");
  }
}

function requireBytes(value, length, label) {
  if (!(value instanceof Uint8Array) || value.byteLength !== length) {
    throw new TypeError(`Direct v5 ${label} must be ${length} bytes.`);
  }
  return value;
}

function requireBase64(value, length, label) {
  if (typeof value !== "string" || value.length !== 4 * Math.ceil(length / 3) ||
      base64(requireBytes(decodeBase64(value), length, label)) !== value) {
    throw new TypeError(`Direct v5 ${label} must be canonical padded Base64.`);
  }
}

function decodeBase64(value) {
  return Uint8Array.from(atob(value), (character) => character.charCodeAt(0));
}

function checkedSignature(signature) {
  return base64(requireBytes(signature, DSA_SIGNATURE_BYTES, "signature"));
}

function signableBytes(body, role) {
  return canonicalJsonBytes({ purpose: `${body.type}.${role}`, body });
}

function confirmationBytes(role, transcriptHash, initiatorTag) {
  return canonicalJsonBytes({
    purpose: `nw.direct-v5.${role}-confirmation`, version: VERSION, transcriptHash,
    ...(initiatorTag === undefined ? {} : { initiatorTag })
  });
}

function authenticatedResult({ invitation, transcriptHash, sessionRoot, role, initiatorEndpointKey, responderEndpointKey }) {
  const result = {
    role,
    profile: directV5BootstrapProfile,
    generation: directV5BootstrapGeneration,
    invitationDigest: decodeBase64(invitation.invitationDigest),
    relationshipId: invitation.relationshipId,
    conversationId: invitation.conversationId,
    initiatorEndpointKey: decodeBase64(initiatorEndpointKey),
    responderEndpointKey: decodeBase64(responderEndpointKey),
    transcriptHash: new Uint8Array(transcriptHash),
    sessionRoot: new Uint8Array(sessionRoot)
  };
  messageActivations.set(result, { binding: structuredClone(result), inUse: false });
  return result;
}

// Relay-issued copies preserve result values and share the same activation.
export function copyDirectV5BootstrapResult(result) {
  const copy = structuredClone(result);
  const activation = messageActivations.get(result);
  if (activation !== undefined) messageActivations.set(copy, activation);
  return copy;
}

export function beginDirectV5MessageActivation(result) {
  const activation = messageActivations.get(result);
  if (activation === undefined) throw new TypeError("Direct v5 messages require an authenticated bootstrap result.");
  if (activation.binding === null) throw new TypeError("Direct v5 message activation was consumed or revoked.");
  if (activation.inUse) throw new TypeError("Direct v5 message activation is already in progress.");
  activation.inUse = true;
  let active = true;
  return {
    binding: activation.binding,
    finish(commit) {
      if (!active) return false;
      active = false;
      activation.inUse = false;
      if (activation.binding === null) return false;
      if (commit) revokeDirectV5MessageActivation(result);
      return true;
    }
  };
}

export function revokeDirectV5MessageActivation(result) {
  const activation = messageActivations.get(result);
  if (activation?.binding) {
    activation.binding.sessionRoot.fill(0);
    activation.binding = null;
  }
}

function wipePendingState(pending) {
  pending.endpointSecretKey?.fill(0);
  pending.prekeySecretKey?.fill(0);
  pending.responderKey?.fill(0);
  pending.sessionRoot?.fill(0);
}

function wipeKeys(keys) {
  if (!keys) return;
  for (const key of Object.values(keys)) key.fill(0);
}

function wipeBytes(value) {
  if (value instanceof Uint8Array) value.fill(0);
}
