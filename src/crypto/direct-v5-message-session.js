import {
  CallV2Error, decodeCallSignalWireV2, deriveCallRelationshipBindingV2, validateCallSignalV2
} from "../call-v2.js";
import { concatBytes, equalBytes, requireBase64, requireExactRecord, requireInteger } from "../private-v2.js";
import { parseExactJSON } from "../strict-json.js";
import { decodeDirectV5AttachmentDescriptor, directV5AttachmentType } from "./direct-v5-attachment.js";
import { beginDirectV5MessageActivation, directV5BootstrapGeneration, directV5BootstrapProfile } from "./direct-v5-bootstrap.js";
import { base64, canonicalJson, canonicalJsonBytes } from "./swift-canonical.js";
import { WebCryptoPrimitives } from "./webcrypto.js";

const TYPE = "nw.direct-v5.application";
const CALL_SIGNAL_TYPE = "nw.direct-v5.call-signal";
export const directV5RouteLeaseControlType = "nw.direct-v5.route-lease";
export const directV5DeliveryReceiptType = "nw.direct-v5.delivery-receipt";
export const directV5RecoveryArtifactTypes = Object.freeze({
  invitation: "nw.direct-v5.route-recovery-invitation",
  grant: "nw.direct-v5.route-recovery-grant",
  ready: "nw.direct-v5.route-recovery-ready",
  readyReceipt: "nw.direct-v5.route-recovery-ready-receipt",
  abandonment: "nw.direct-v5.route-recovery-abandonment"
});
const VERSION = 5;
const CHAIN_BYTES = 48;
const MESSAGE_KEY_BYTES = 32;
const NONCE_BYTES = 12;
const GCM_TAG_BYTES = 16;
const SIGNING_PUBLIC_BYTES = 2592;
const SIGNING_SECRET_BYTES = 4896;
const SIGNATURE_BYTES = 4627;
const MAX_PAYLOAD_BYTES = 16_384;
const MAX_WIRE_BYTES = 32_768;
const MAX_COUNTER = Number.MAX_SAFE_INTEGER - 1;
const WIRE_FIELDS = ["header", "nonce", "ciphertext", "signature"];
const HEADER_FIELDS = [
  "type", "version", "profile", "generation", "relationshipId", "conversationId", "transcriptHash", "sender", "counter"
];
const SNAPSHOT_FIELDS = [
  "version", "profile", "generation", "relationshipId", "conversationId", "role", "transcriptHash",
  "initiatorEndpointKey", "responderEndpointKey", "localEndpointSecretKey",
  "sendChain", "sendCounter", "receiveChain", "receiveCounter"
];
const UUID = /^[0-9A-F]{8}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{12}$/;
const decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });
const encoder = new TextEncoder();
const stateConstruction = Symbol("DirectV5MessageState");

export class DirectV5MessageSessionError extends Error {
  constructor(code, message) {
    super(message);
    this.name = "DirectV5MessageSessionError";
    this.code = code;
  }
}

const authenticatedReplayCounters = new WeakMap();

/** Internal delivery boundary. Only a verified old envelope carries a replay counter. */
export function directV5AuthenticatedReplayCounter(error) {
  return authenticatedReplayCounters.get(error) ?? null;
}

/** Derives a message session from a fresh, authenticated Direct v5 bootstrap. */
export class DirectV5MessageSession {
  static async start({ result, localEndpoint, pqc, webcrypto = new WebCryptoPrimitives() }) {
    requireSigningProvider(pqc);
    const activation = beginDirectV5MessageActivation(result);
    const verified = activation.binding;
    const {
      role, profile, generation, invitationDigest, relationshipId, conversationId, transcriptHash,
      initiatorEndpointKey, responderEndpointKey
    } = verified;
    const fields = { version: VERSION, profile, generation, relationshipId, conversationId, transcriptHash: base64(transcriptHash) };
    const localEndpointKey = role === "initiator" ? initiatorEndpointKey : responderEndpointKey;
    const peerEndpointKey = role === "initiator" ? responderEndpointKey : initiatorEndpointKey;
    let localEndpointSecretKey;
    let sendChain;
    let receiveChain;
    let committed = false;
    try {
      const publicKey = new Uint8Array(requireBytes(localEndpoint?.publicKey, SIGNING_PUBLIC_BYTES, "endpoint public key"));
      localEndpointSecretKey = new Uint8Array(requireBytes(localEndpoint?.secretKey, SIGNING_SECRET_BYTES, "endpoint secret key"));
      if (!equalBytes(publicKey, localEndpointKey)) {
        throw new DirectV5MessageSessionError("endpointMismatch", "Direct v5 local endpoint does not match the authenticated bootstrap.");
      }
      proveLocalSigner({ pqc, fields, role, localEndpointKey, localEndpointSecretKey });

      const peerRole = role === "initiator" ? "responder" : "initiator";
      const initialChain = async (sender) => requireBytes(await webcrypto.hkdfSha384({
        ikm: verified.sessionRoot, salt: transcriptHash,
        info: canonicalJsonBytes({ purpose: `${TYPE}.chain`, ...fields, sender }), length: CHAIN_BYTES
      }), CHAIN_BYTES, "initial chain");
      sendChain = await initialChain(role);
      receiveChain = await initialChain(peerRole);
      if (!activation.finish(true)) {
        throw new DirectV5MessageSessionError("activationRevoked", "Direct v5 message activation was revoked.");
      }
      committed = true;
      const binding = {
        fields, role, peerRole, invitationDigest, transcriptHash, initiatorEndpointKey, responderEndpointKey,
        localEndpointSecretKey, peerEndpointKey, pqc, webcrypto, allowsRouteExchange: true, disposed: false
      };
      return new MessageSessionState(stateConstruction, binding, { chain: sendChain, counter: 0 }, { chain: receiveChain, counter: 0 });
    } finally {
      if (!committed) {
        activation.finish(false);
        localEndpointSecretKey?.fill(0);
        sendChain?.fill(0);
        receiveChain?.fill(0);
      }
    }
  }
}

class MessageSessionState {
  #binding;
  #send;
  #receive;

  constructor(token, binding, send, receive) {
    if (token !== stateConstruction) throw new TypeError("Direct v5 message state requires authenticated activation.");
    this.#binding = binding;
    this.#send = send;
    this.#receive = receive;
  }

  /** Persist the returned state and exact wire together before publication. */
  async seal(plaintext) {
    return this.#seal(plaintext, TYPE);
  }

  async sealAttachment(plaintext) {
    return this.#seal(plaintext, directV5AttachmentType);
  }

  async callRelationshipBinding(initiatorRole) {
    this.#requireActive();
    const { transcriptHash, webcrypto } = this.#binding;
    const binding = await deriveCallRelationshipBindingV2(webcrypto, transcriptHash, initiatorRole);
    this.#requireActive();
    return binding;
  }

  /** Persist the returned state and exact wire together before publishing the call signal. */
  async sealCallSignal(signalValue, initiatorRole) {
    const signal = validateCallSignalV2(signalValue);
    await this.#validateCallSignal(signal, initiatorRole, this.#binding.role);
    const payload = canonicalJsonBytes(signal);
    try {
      return await this.#seal(payload, CALL_SIGNAL_TYPE);
    } finally {
      payload.fill(0);
    }
  }

  /** Authenticate the call signal and its sending role before committing the returned state. */
  async openCallSignal(wire, initiatorRole) {
    const { plaintext, state } = await this.#open(wire, [CALL_SIGNAL_TYPE]);
    try {
      const signal = decodeCallSignalWireV2(plaintext);
      await this.#validateCallSignal(signal, initiatorRole, this.#binding.peerRole);
      return { signal, state };
    } finally {
      plaintext.fill(0);
    }
  }

  async #validateCallSignal(signal, initiatorRole, sender) {
    const expectedRole = sender === initiatorRole ? "initiator" : "responder";
    if (signal?.senderRole !== expectedRole ||
        signal.relationshipBinding !== await this.callRelationshipBinding(initiatorRole)) {
      throw new CallV2Error("relationshipBindingMismatch", "The call signal does not belong to this sender and relationship.");
    }
  }

  async #seal(plaintext, type) {
    this.#requireActive();
    if (this.#send.counter > MAX_COUNTER) throw counterExhausted();
    const payload = new Uint8Array(requireBoundedBytes(plaintext, 1, MAX_PAYLOAD_BYTES, "plaintext"));
    const { fields, role, localEndpointSecretKey, pqc, webcrypto } = this.#binding;
    const header = { type, ...fields, sender: role, counter: this.#send.counter };
    let material;
    try {
      if (type === directV5AttachmentType) decodeDirectV5AttachmentDescriptor(payload);
      material = await this.#step(this.#send, header);
      this.#requireActive();
      const nonce = new Uint8Array(requireBytes(webcrypto.randomBytes(NONCE_BYTES), NONCE_BYTES, "nonce"));
      const ciphertext = requireBytes(await webcrypto.aesGcmEncrypt({
        key: material.subarray(0, MESSAGE_KEY_BYTES), nonce, plaintext: payload, additionalData: canonicalJsonBytes(header)
      }), payload.byteLength + GCM_TAG_BYTES, "ciphertext");
      this.#requireActive();
      const envelope = { header, nonce: base64(nonce), ciphertext: base64(ciphertext) };
      const signature = requireBytes(pqc.sign(signable(envelope), localEndpointSecretKey), SIGNATURE_BYTES, "signature");
      this.#requireActive();
      const wire = requireBoundedBytes(canonicalJsonBytes({ ...envelope, signature: base64(signature) }), 1, MAX_WIRE_BYTES, "wire");
      const send = advance(this.#send, material);
      return { wire, state: new MessageSessionState(stateConstruction, this.#binding, send, this.#receive) };
    } finally {
      material?.fill(0);
      payload.fill(0);
    }
  }

  /** Persist the returned state with the inbound event and replay evidence. */
  async open(wire) {
    const { plaintext, state } = await this.#open(wire, [TYPE]);
    return { plaintext, state };
  }

  async openTyped(wire) {
    return this.#open(wire, [TYPE, directV5AttachmentType]);
  }

  async #open(wire, allowedTypes) {
    this.#requireActive();
    const { fields, peerRole, peerEndpointKey, pqc, webcrypto } = this.#binding;
    const envelope = decodeEnvelope(wire, fields, peerRole);
    const nonce = requireBase64(envelope.nonce, NONCE_BYTES, "Direct v5 message nonce");
    const ciphertext = requireBoundedBytes(requireBase64(envelope.ciphertext, undefined, "Direct v5 message ciphertext"),
      1 + GCM_TAG_BYTES, MAX_PAYLOAD_BYTES + GCM_TAG_BYTES, "ciphertext");
    const signature = requireBase64(envelope.signature, SIGNATURE_BYTES, "Direct v5 message signature");
    if (pqc.verify(signable(envelope), signature, peerEndpointKey) !== true) {
      throw new DirectV5MessageSessionError("invalidSignature", "Direct v5 message endpoint signature failed verification.");
    }
    const { header } = envelope;
    const isAttachment = header.type === directV5AttachmentType;
    if (!allowedTypes.includes(header.type)) {
      throw new DirectV5MessageSessionError("payloadTypeMismatch", "Direct v5 message does not match the expected payload type.");
    }
    const expected = this.#receive.counter;
    if (header.counter < expected) {
      const replay = new DirectV5MessageSessionError("replay", "Direct v5 message counter was already consumed.");
      authenticatedReplayCounters.set(replay, header.counter);
      throw replay;
    }
    if (expected > MAX_COUNTER) throw counterExhausted();
    if (header.counter > expected) throw new DirectV5MessageSessionError("receiveGap", "Direct v5 message counter is ahead of the receive cursor.");

    const material = await this.#step(this.#receive, header);
    let plaintext;
    try {
      this.#requireActive();
      plaintext = requireBytes(await webcrypto.aesGcmDecrypt({
        key: material.subarray(0, MESSAGE_KEY_BYTES), nonce, ciphertext, additionalData: canonicalJsonBytes(header)
      }), ciphertext.byteLength - GCM_TAG_BYTES, "plaintext");
      if (this.#binding.disposed) {
        this.#requireActive();
      }
      if (isAttachment) decodeDirectV5AttachmentDescriptor(plaintext);
      const receive = advance(this.#receive, material);
      return { plaintext, kind: isAttachment ? "attachment" : "application",
        state: new MessageSessionState(stateConstruction, this.#binding, this.#send, receive) };
    } catch (error) {
      plaintext?.fill(0);
      throw error;
    } finally {
      material.fill(0);
    }
  }

  async #step({ chain }, header) {
    return requireBytes(await this.#binding.webcrypto.hkdfSha384({
      ikm: chain, salt: this.#binding.transcriptHash, info: canonicalJsonBytes({ purpose: `${header.type}.step`, header }),
      length: MESSAGE_KEY_BYTES + CHAIN_BYTES
    }), MESSAGE_KEY_BYTES + CHAIN_BYTES, "message step");
  }

  #requireActive() {
    if (this.#binding.disposed) throw new DirectV5MessageSessionError("stateDisposed", "Direct v5 message state was disposed.");
  }

  static snapshot(state) {
    if (!(state instanceof MessageSessionState)) throw new TypeError("Direct v5 message state is required.");
    state.#requireActive();
    const { fields, role, transcriptHash, initiatorEndpointKey, responderEndpointKey, localEndpointSecretKey } = state.#binding;
    return {
      ...fields, role, transcriptHash: new Uint8Array(transcriptHash),
      initiatorEndpointKey: new Uint8Array(initiatorEndpointKey), responderEndpointKey: new Uint8Array(responderEndpointKey),
      localEndpointSecretKey: new Uint8Array(localEndpointSecretKey),
      sendChain: new Uint8Array(state.#send.chain), sendCounter: state.#send.counter,
      receiveChain: new Uint8Array(state.#receive.chain), receiveCounter: state.#receive.counter
    };
  }

  static dispose(state) {
    if (!(state instanceof MessageSessionState)) throw new TypeError("Direct v5 message state is required.");
    state.#binding.disposed = true;
    state.#binding.localEndpointSecretKey.fill(0);
    state.#send.chain.fill(0);
    state.#receive.chain.fill(0);
  }

  static async routeAccess(state) {
    if (!(state instanceof MessageSessionState)) throw new TypeError("Direct v5 route exchange requires an authenticated message session.");
    state.#requireActive();
    if (!state.#binding.allowsRouteExchange) {
      throw new TypeError("Direct v5 route exchange requires a fresh bootstrap session.");
    }
    if (state.#send.counter !== 0 || state.#receive.counter !== 0) {
      throw new TypeError("Direct v5 route exchange requires initial application counters.");
    }
    const { fields, role, peerRole, invitationDigest, transcriptHash, localEndpointSecretKey, peerEndpointKey, pqc, webcrypto } = state.#binding;
    const orderedChains = role === "initiator"
      ? concatBytes(state.#send.chain, state.#receive.chain)
      : concatBytes(state.#receive.chain, state.#send.chain);
    const derive = async (ikm, info) => requireBytes(await webcrypto.hkdfSha384({
      ikm, salt: transcriptHash, info: encoder.encode(info), length: 32
    }), 32, "route material");
    let routingSeed;
    let transferred = false;
    try {
      routingSeed = await derive(orderedChains, "nw.direct-v5.relay-route/key");
      const localRouteID = base64(await derive(routingSeed, `nw.direct-v5.application-route/${role}`));
      const peerRouteID = base64(await derive(routingSeed, `nw.direct-v5.application-route/${peerRole}`));
      state.#requireActive();
      transferred = true;
      return {
        fields: { ...fields }, invitationDigest: new Uint8Array(invitationDigest), transcriptHash: new Uint8Array(transcriptHash),
        role, peerRole, routingSeed, localRouteID, peerRouteID,
        assertActive: () => state.#requireActive(),
        sign(body) {
          state.#requireActive();
          return requireBytes(pqc.sign(routeGrantSignable(body), localEndpointSecretKey), SIGNATURE_BYTES, "route grant signature");
        },
        verify(body, signature) {
          state.#requireActive();
          return pqc.verify(routeGrantSignable(body), signature, peerEndpointKey) === true;
        }
      };
    } finally {
      orderedChains.fill(0);
      if (!transferred) routingSeed?.fill(0);
    }
  }

  static endpointControlAccess(state, type) {
    if (!(state instanceof MessageSessionState)) throw new TypeError("Direct v5 control requires an authenticated message session.");
    state.#requireActive();
    const { fields, role, peerRole, pqc, webcrypto, initiatorEndpointKey, responderEndpointKey,
      localEndpointSecretKey, peerEndpointKey } = state.#binding;
    const localEndpointKey = role === "initiator" ? initiatorEndpointKey : responderEndpointKey;
    const matches = (body, sender) => body.type === type && body.sender === sender &&
      Object.entries(fields).every(([key, value]) => body[key] === value);
    const withSignable = (body, operation) => {
      const bytes = canonicalJsonBytes({ purpose: `${type}.endpoint`, body });
      try {
        return operation(bytes);
      } finally {
        bytes.fill(0);
      }
    };
    return {
      fields: { ...fields }, role, crypto: webcrypto,
      assertActive: () => state.#requireActive(),
      sign(body) {
        state.#requireActive();
        if (!matches(body, role) || (type === directV5DeliveryReceiptType && body.counter >= state.#receive.counter) ||
            (type === directV5RecoveryArtifactTypes.grant && (state.#receive.counter === 0
              ? body.payload?.checkpoint !== null
              : body.payload?.checkpoint?.counter !== state.#receive.counter - 1))) {
          throw new TypeError("Direct v5 control does not match the local endpoint or its committed receive counter.");
        }
        const signature = withSignable(body, (bytes) => pqc.sign(bytes, localEndpointSecretKey));
        return requireBytes(signature, SIGNATURE_BYTES, "endpoint control signature");
      },
      verify(body, signature) {
        state.#requireActive();
        return matches(body, peerRole) && withSignable(body, (bytes) => pqc.verify(bytes, signature, peerEndpointKey)) === true;
      },
      verifyLocal(body, signature) {
        state.#requireActive();
        return matches(body, role) && withSignable(body, (bytes) => pqc.verify(bytes, signature, localEndpointKey)) === true;
      }
    };
  }

  static recoveryArtifactAccess(state, type) {
    const access = MessageSessionState.endpointControlAccess(state, type);
    const { initiatorEndpointKey, responderEndpointKey } = state.#binding;
    return {
      ...access,
      recoveryBinding: canonicalJson({
        ...access.fields, initiatorEndpointKey: base64(initiatorEndpointKey), responderEndpointKey: base64(responderEndpointKey)
      })
    };
  }
}

/** Internal vault boundary. The caller owns the copied state and its secret buffers. */
export function exportDirectV5MessageSessionState(state) {
  return MessageSessionState.snapshot(state);
}

/** The vault must validate the snapshot against its anchored relationship and receipt before calling. */
export async function restoreDirectV5MessageSessionState({ snapshot, pqc, webcrypto = new WebCryptoPrimitives() }) {
  requireSigningProvider(pqc);
  requireExactRecord(snapshot, SNAPSHOT_FIELDS, [], "Direct v5 message snapshot");
  if (Reflect.ownKeys(snapshot).length !== SNAPSHOT_FIELDS.length) {
    throw new TypeError("Direct v5 message snapshot must contain exactly its current protocol fields.");
  }
  const { version, profile, generation, role, relationshipId, conversationId, sendCounter, receiveCounter } = snapshot;
  if (version !== VERSION || profile !== directV5BootstrapProfile || generation !== directV5BootstrapGeneration ||
      (role !== "initiator" && role !== "responder") || relationshipId === conversationId ||
      [relationshipId, conversationId].some((id) => typeof id !== "string" || id.length !== 36 || !UUID.test(id))) {
    throw new TypeError("Direct v5 message snapshot has an invalid profile or relationship binding.");
  }
  for (const counter of [sendCounter, receiveCounter]) {
    if (Object.is(counter, -0)) throw new TypeError("Direct v5 message snapshot has a noncanonical counter.");
    requireInteger(counter, "Direct v5 message snapshot counter", 0, Number.MAX_SAFE_INTEGER);
  }

  const transcriptHash = new Uint8Array(requireBytes(snapshot.transcriptHash, CHAIN_BYTES, "snapshot transcript hash"));
  const initiatorEndpointKey = new Uint8Array(requireBytes(snapshot.initiatorEndpointKey, SIGNING_PUBLIC_BYTES, "snapshot initiator endpoint key"));
  const responderEndpointKey = new Uint8Array(requireBytes(snapshot.responderEndpointKey, SIGNING_PUBLIC_BYTES, "snapshot responder endpoint key"));
  const storedSendChain = requireBytes(snapshot.sendChain, CHAIN_BYTES, "snapshot send chain");
  const storedReceiveChain = requireBytes(snapshot.receiveChain, CHAIN_BYTES, "snapshot receive chain");
  const storedSecret = requireBytes(snapshot.localEndpointSecretKey, SIGNING_SECRET_BYTES, "snapshot endpoint secret key");
  if (equalBytes(initiatorEndpointKey, responderEndpointKey) || equalBytes(storedSendChain, storedReceiveChain) ||
      [transcriptHash, initiatorEndpointKey, responderEndpointKey, storedSendChain, storedReceiveChain, storedSecret]
        .some((bytes) => !bytes.some((octet) => octet !== 0))) {
    throw new TypeError("Direct v5 message snapshot has invalid key or transcript material.");
  }

  const localEndpointSecretKey = new Uint8Array(storedSecret);
  const sendChain = new Uint8Array(storedSendChain);
  const receiveChain = new Uint8Array(storedReceiveChain);
  const fields = { version, profile, generation, relationshipId, conversationId, transcriptHash: base64(transcriptHash) };
  const localEndpointKey = role === "initiator" ? initiatorEndpointKey : responderEndpointKey;
  const peerEndpointKey = role === "initiator" ? responderEndpointKey : initiatorEndpointKey;
  const peerRole = role === "initiator" ? "responder" : "initiator";
  let restored = false;
  try {
    proveLocalSigner({ pqc, fields, role, localEndpointKey, localEndpointSecretKey });
    const binding = {
      fields, role, peerRole, transcriptHash, initiatorEndpointKey, responderEndpointKey,
      localEndpointSecretKey, peerEndpointKey, pqc, webcrypto, allowsRouteExchange: false, disposed: false
    };
    const state = new MessageSessionState(stateConstruction, binding,
      { chain: sendChain, counter: sendCounter }, { chain: receiveChain, counter: receiveCounter });
    restored = true;
    return state;
  } finally {
    if (!restored) {
      localEndpointSecretKey.fill(0);
      sendChain.fill(0);
      receiveChain.fill(0);
    }
  }
}

/** Internal cleanup. All candidates become unusable. Dispose each held state to wipe its chain copies. */
export function disposeDirectV5MessageSessionState(state) {
  MessageSessionState.dispose(state);
}

/** Internal access to a separate, transcript-bound route channel. */
export async function directV5MessageRouteAccess(state) {
  return MessageSessionState.routeAccess(state);
}

/** Internal endpoint signing for the established relationship's lease control only. */
export function directV5LeaseControlAccess(state) {
  return MessageSessionState.endpointControlAccess(state, directV5RouteLeaseControlType);
}

export function directV5DeliveryReceiptAccess(state) {
  return MessageSessionState.endpointControlAccess(state, directV5DeliveryReceiptType);
}

export function directV5RecoveryArtifactAccess(state, kind) {
  if (!Object.hasOwn(directV5RecoveryArtifactTypes, kind)) throw new TypeError("Invalid Direct v5 recovery artifact type.");
  return MessageSessionState.recoveryArtifactAccess(state, directV5RecoveryArtifactTypes[kind]);
}

function requireSigningProvider(pqc) {
  const signature = pqc?.profile?.()?.signature;
  if (signature?.algorithm !== "ML-DSA-87" || signature.publicKeyLength !== SIGNING_PUBLIC_BYTES ||
      signature.secretKeyLength !== SIGNING_SECRET_BYTES || signature.signatureLength !== SIGNATURE_BYTES ||
      typeof pqc.sign !== "function" || typeof pqc.verify !== "function") {
    throw new TypeError("Direct v5 messages require the explicit ML-DSA-87 provider.");
  }
}

function proveLocalSigner({ pqc, fields, role, localEndpointKey, localEndpointSecretKey }) {
  const challenge = canonicalJsonBytes({ purpose: `${TYPE}.signer`, ...fields, sender: role });
  const proof = requireBytes(pqc.sign(challenge, localEndpointSecretKey), SIGNATURE_BYTES, "endpoint proof");
  if (pqc.verify(challenge, proof, localEndpointKey) !== true) {
    throw new DirectV5MessageSessionError("endpointMismatch", "Direct v5 local endpoint signing proof failed.");
  }
}

function decodeEnvelope(bytes, fields, sender) {
  const wire = new Uint8Array(requireBoundedBytes(bytes, 1, MAX_WIRE_BYTES, "wire"));
  let envelope;
  try {
    envelope = parseExactJSON(decoder.decode(wire), { maximumDepth: 2, canonicalNumbers: true });
  } catch {
    throw new TypeError("Direct v5 message must use exact NCJ-1 encoding.");
  }
  requireExactRecord(envelope, WIRE_FIELDS, [], "Direct v5 message envelope");
  requireExactRecord(envelope.header, HEADER_FIELDS, [], "Direct v5 message header");
  if (!equalBytes(wire, canonicalJsonBytes(envelope))) {
    throw new TypeError("Direct v5 message must use exact NCJ-1 encoding.");
  }
  const { header } = envelope;
  requireInteger(header.counter, "Direct v5 message counter", 0, MAX_COUNTER);
  if ((header.type !== TYPE && header.type !== directV5AttachmentType && header.type !== CALL_SIGNAL_TYPE) ||
      header.sender !== sender || Object.entries(fields).some(([key, value]) => header[key] !== value)) {
    throw new DirectV5MessageSessionError("bindingMismatch", "Direct v5 message header does not match the authenticated session.");
  }
  return envelope;
}

function signable({ header, nonce, ciphertext }) {
  return canonicalJsonBytes({ purpose: `${header.type}.endpoint`, header, nonce, ciphertext });
}

function routeGrantSignable(body) {
  return canonicalJsonBytes({ purpose: "nw.direct-v5.route-grant.endpoint", body });
}

function advance({ counter }, material) {
  return { counter: counter + 1, chain: new Uint8Array(material.subarray(MESSAGE_KEY_BYTES)) };
}

function counterExhausted() {
  return new DirectV5MessageSessionError("counterExhausted", "Direct v5 message counter is exhausted.");
}

function requireBytes(value, length, label) {
  return requireBoundedBytes(value, length, length, label);
}

function requireBoundedBytes(value, minimum, maximum, label) {
  if (!(value instanceof Uint8Array) || value.byteLength < minimum || value.byteLength > maximum) {
    throw new TypeError(`Direct v5 message ${label} has an invalid encoding or size.`);
  }
  return value;
}
