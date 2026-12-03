import { concatBytes, equalBytes, freezeWire, requireBase64, requireInteger } from "../private-v2.js";
import {
  rendezvousRelayTransportV2,
  validateAppendRendezvousTransportV2Request,
  validateDeleteRendezvousTransportV2Request,
  validateRegisterRendezvousTransportV2Request,
  validateRendezvousRelayCiphertextFrameV2,
  validateSyncRendezvousTransportV2Request
} from "../rendezvous-relay-v2.js";
import { parseExactJSON } from "../strict-json.js";
import { base64, canonicalJsonBytes, swiftISODate } from "./swift-canonical.js";
import { WebCryptoPrimitives } from "./webcrypto.js";

const VERSION = 5;
const DIGEST_BYTES = 48;
const KEY_BYTES = 32;
const FRAME_ID_BYTES = 16;
const NONCE_BYTES = 12;
const TAG_BYTES = 16;
const FRAME_BYTES = 65_536;
const FRAME_BASE64_LENGTH = 4 * Math.ceil(FRAME_BYTES / 3);
const PLAINTEXT_BYTES = FRAME_BYTES - NONCE_BYTES - TAG_BYTES;
const LENGTH_BYTES = 4;
const MAX_EXPIRY_SECOND = 253_402_300_799;
const ROLES = ["initiator", "responder"];
const BOOTSTRAP_STAGES = {
  offer: { sender: "initiator", sequence: 1, type: "nw.direct-v5.offer" },
  answer: { sender: "responder", sequence: 1, type: "nw.direct-v5.answer" },
  finish: { sender: "initiator", sequence: 2, type: "nw.direct-v5.finish" },
  confirmation: { sender: "responder", sequence: 2, type: "nw.direct-v5.confirm" }
};
const ROUTING_STAGES = {
  "initiator-route": { sender: "initiator", sequence: 1, type: "nw.direct-v5.route-grant" },
  "responder-route": { sender: "responder", sequence: 1, type: "nw.direct-v5.route-grant" }
};
const RECOVERY_STAGES = {
  "initiator-recovery-grant": { sender: "initiator", sequence: 1, type: "nw.direct-v5.route-recovery-grant" },
  "responder-recovery-grant": { sender: "responder", sequence: 1, type: "nw.direct-v5.route-recovery-grant" },
  "initiator-recovery-ready": { sender: "initiator", sequence: 2, type: "nw.direct-v5.route-recovery-ready" },
  "responder-recovery-ready": { sender: "responder", sequence: 2, type: "nw.direct-v5.route-recovery-ready" }
};
const MODES = {
  bootstrap: { scope: "nw.direct-v5.relay", stageDefinitions: BOOTSTRAP_STAGES },
  routing: { scope: "nw.direct-v5.relay-route", stageDefinitions: ROUTING_STAGES },
  recovery: { scope: "nw.direct-v5.relay-recovery", stageDefinitions: RECOVERY_STAGES }
};
const ENCODER = new TextEncoder();
const DECODER = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });
const constructionToken = Symbol("DirectV5RelayCarrier");

/** Carries v5 bootstrap, route exchange, or recovery bytes over opaque rendezvous lanes. */
export class DirectV5RelayCarrier {
  #crypto;
  #role;
  #digest;
  #purpose;
  #registration;
  #stages;

  constructor(token, { webcrypto, role, digest, purpose, registration, stages } = {}) {
    if (token !== constructionToken) throw new TypeError("Use DirectV5RelayCarrier.create().");
    this.#crypto = webcrypto;
    this.#role = role;
    this.#digest = digest;
    this.#purpose = purpose;
    this.#registration = registration;
    this.#stages = stages;
  }

  static async create({
    invitationDigest, expiresAt, secret, role, now = Math.floor(Date.now() / 1_000), webcrypto = new WebCryptoPrimitives(),
    mode = "bootstrap"
  }) {
    if (!ROLES.includes(role)) throw new TypeError("Direct v5 relay role is invalid.");
    if (typeof mode !== "string" || !Object.hasOwn(MODES, mode)) {
      throw new TypeError("Direct v5 relay carrier mode is invalid.");
    }
    const { scope, stageDefinitions } = MODES[mode];
    requireInteger(expiresAt, "Direct v5 relay expiry", 0, MAX_EXPIRY_SECOND);
    requireInteger(now, "Direct v5 relay creation time", 0, MAX_EXPIRY_SECOND);
    const expiry = swiftISODate(new Date(expiresAt * 1_000));
    const at = swiftISODate(new Date(now * 1_000));
    const digest = new Uint8Array(requireBytes(invitationDigest, DIGEST_BYTES, "invitation digest"));
    const ikm = new Uint8Array(requireBytes(secret, KEY_BYTES, "shared secret"));
    const stages = {};
    try {
      if (!ikm.some((byte) => byte !== 0)) throw new TypeError("Direct v5 relay shared secret must be nonzero.");
      const derive = async (label, length = KEY_BYTES) => requireBytes(await webcrypto.hkdfSha384({
        ikm, salt: digest, info: ENCODER.encode(`${scope}/${label}`), length
      }), length, "derived material");
      const opaque = async (label) => ({ rawValue: base64(await derive(label)) });
      const routeCapability = await opaque("route");
      const lanes = [];
      for (const sender of ROLES) {
        lanes.push({
          laneId: await opaque(`${sender}/lane`),
          publishCapability: await opaque(`${sender}/publish`),
          readCapability: await opaque(`${sender}/read`),
          deleteCapability: await opaque(`${sender}/delete`)
        });
      }
      const registration = validateRegisterRendezvousTransportV2Request({
        version: rendezvousRelayTransportV2.version, routeCapability, expiresAt: expiry, lanes
      }, { at });
      const frameIDs = new Set();
      for (const [stage, { sender, sequence, type }] of Object.entries(stageDefinitions)) {
        const id = await derive(`${stage}/id`, FRAME_ID_BYTES);
        const rawValue = base64(id);
        if (id.every((byte) => byte === 0) || frameIDs.has(rawValue)) {
          throw new TypeError("Direct v5 relay frame IDs must be nonzero and distinct.");
        }
        frameIDs.add(rawValue);
        const frameId = freezeWire({ rawValue });
        const key = await derive(`${stage}/key`);
        stages[stage] = { sender, sequence, type, key, frameId, lane: registration.lanes[ROLES.indexOf(sender)] };
      }
      return new DirectV5RelayCarrier(constructionToken, {
        webcrypto, role, digest: base64(digest), purpose: `${scope}.frame`, registration, stages
      });
    } catch (error) {
      for (const stage of Object.values(stages)) stage.key.fill(0);
      throw error;
    } finally {
      ikm.fill(0);
    }
  }

  get registrationRequest() {
    this.#requireActive();
    return this.#registration;
  }

  /** Persist the returned append record verbatim before publishing. */
  async seal(frame, stage) {
    const coordinates = this.#coordinates(stage, true);
    if (!(frame instanceof Uint8Array) || frame.byteLength === 0 || frame.byteLength > PLAINTEXT_BYTES - LENGTH_BYTES) {
      throw new TypeError("Direct v5 relay payload has an invalid encoding or size.");
    }
    const plaintext = new Uint8Array(PLAINTEXT_BYTES);
    let ciphertext;
    try {
      new DataView(plaintext.buffer).setUint32(0, frame.byteLength, false);
      plaintext.set(frame, LENGTH_BYTES);
      requireStageFrame(plaintext.subarray(LENGTH_BYTES, LENGTH_BYTES + frame.byteLength), stage, coordinates.type);
      const nonce = requireBytes(this.#crypto.randomBytes(NONCE_BYTES), NONCE_BYTES, "relay AES-GCM nonce");
      ciphertext = requireBytes(await this.#crypto.aesGcmEncrypt({
        key: coordinates.key, nonce, plaintext, additionalData: this.#authenticatedData(stage, coordinates)
      }), PLAINTEXT_BYTES + TAG_BYTES, "relay AES-GCM output");
      this.#requireActive();
      return validateAppendRendezvousTransportV2Request({
        routeCapability: this.#registration.routeCapability,
        laneId: coordinates.lane.laneId,
        publishCapability: coordinates.lane.publishCapability,
        frame: { frameId: coordinates.frameId, sequence: coordinates.sequence, ciphertext: base64(concatBytes(nonce, ciphertext)) }
      });
    } finally {
      plaintext.fill(0);
      ciphertext?.fill(0);
    }
  }

  async open(relayFrame, stage) {
    const coordinates = this.#coordinates(stage, false);
    return this.#openAuthenticated(relayFrame, stage, coordinates);
  }

  /** Authenticates the exact saved local recovery append before a retry. */
  async validateRecoveryAppend(append, wire, stage) {
    if (!Object.hasOwn(RECOVERY_STAGES, stage)) throw new TypeError("Direct v5 recovery relay stage is invalid.");
    const coordinates = this.#coordinates(stage, true);
    const request = validateAppendRendezvousTransportV2Request(append);
    if (request.routeCapability.rawValue !== this.#registration.routeCapability.rawValue ||
        request.laneId.rawValue !== coordinates.lane.laneId.rawValue ||
        request.publishCapability.rawValue !== coordinates.lane.publishCapability.rawValue) {
      throw new TypeError("Direct v5 recovery append does not match the local carrier lane.");
    }
    const opened = await this.#openAuthenticated(request.frame, stage, coordinates);
    try {
      if (!(wire instanceof Uint8Array) || !equalBytes(opened, wire)) {
        throw new TypeError("Direct v5 recovery append does not match its anchored wire.");
      }
    } finally {
      opened.fill(0);
    }
  }

  async #openAuthenticated(relayFrame, stage, coordinates) {
    if (typeof relayFrame?.ciphertext !== "string" || relayFrame.ciphertext.length !== FRAME_BASE64_LENGTH) {
      throw new TypeError("Direct v5 relay frame must occupy its fixed ciphertext bucket.");
    }
    const frame = validateRendezvousRelayCiphertextFrameV2(relayFrame);
    if (frame.sequence !== coordinates.sequence || frame.frameId.rawValue !== coordinates.frameId.rawValue) {
      throw new TypeError("Direct v5 relay frame ID or sequence does not match the expected stage.");
    }
    const combined = requireBase64(frame.ciphertext, FRAME_BYTES, "Direct v5 relay frame ciphertext");
    let plaintext;
    try {
      plaintext = await this.#crypto.aesGcmDecrypt({
        key: coordinates.key,
        nonce: combined.subarray(0, NONCE_BYTES),
        ciphertext: combined.subarray(NONCE_BYTES),
        additionalData: this.#authenticatedData(stage, coordinates)
      });
    } catch (error) {
      throw new TypeError("Direct v5 relay frame authentication failed.", { cause: error });
    }
    try {
      this.#requireActive();
      requireBytes(plaintext, PLAINTEXT_BYTES, "relay plaintext");
      const length = new DataView(plaintext.buffer, plaintext.byteOffset, LENGTH_BYTES).getUint32(0, false);
      if (length === 0 || length > PLAINTEXT_BYTES - LENGTH_BYTES) {
        throw new TypeError("Direct v5 relay payload has an invalid length.");
      }
      const end = LENGTH_BYTES + length;
      if (plaintext.subarray(end).some((byte) => byte !== 0)) {
        throw new TypeError("Direct v5 relay plaintext has invalid padding.");
      }
      const payload = plaintext.subarray(LENGTH_BYTES, end);
      requireStageFrame(payload, stage, coordinates.type);
      return new Uint8Array(payload);
    } finally {
      if (plaintext instanceof Uint8Array) plaintext.fill(0);
    }
  }

  syncRequest(stage) {
    const coordinates = this.#coordinates(stage, false);
    return validateSyncRendezvousTransportV2Request({
      routeCapability: this.#registration.routeCapability,
      laneId: coordinates.lane.laneId,
      readCapability: coordinates.lane.readCapability,
      afterSequence: coordinates.sequence - 1,
      maxCount: 1
    });
  }

  deletionRequests() {
    this.#requireActive();
    return freezeWire(this.#registration.lanes.map(({ laneId, deleteCapability }) =>
      validateDeleteRendezvousTransportV2Request({ routeCapability: this.#registration.routeCapability, laneId, deleteCapability })));
  }

  discard() {
    for (const stage of Object.values(this.#stages)) stage.key.fill(0);
    this.#stages = {};
    this.#registration = null;
  }

  #requireActive() {
    if (this.#registration === null) throw new TypeError("Direct v5 relay carrier was discarded.");
  }

  #coordinates(stage, outbound) {
    this.#requireActive();
    if (typeof stage !== "string" || !Object.hasOwn(this.#stages, stage)) {
      throw new TypeError("Direct v5 relay stage is invalid.");
    }
    const coordinates = this.#stages[stage];
    if ((coordinates.sender === this.#role) !== outbound) {
      throw new TypeError("Direct v5 relay stage is invalid for this role and direction.");
    }
    return coordinates;
  }

  #authenticatedData(stage, { lane, frameId, sequence }) {
    return canonicalJsonBytes({
      purpose: this.#purpose, version: VERSION, stage, invitationDigest: this.#digest,
      routeCapability: this.#registration.routeCapability.rawValue, laneId: lane.laneId.rawValue,
      frameId: frameId.rawValue, sequence
    });
  }
}

function requireStageFrame(frame, stage, type) {
  let envelope;
  try {
    envelope = parseExactJSON(DECODER.decode(frame), { maximumDepth: 8, canonicalNumbers: true });
  } catch {
    throw new TypeError("Direct v5 relay payload must use exact NCJ-1 encoding.");
  }
  const body = stage === "confirmation" ? envelope : envelope?.body;
  if (body?.type !== type || body.version !== VERSION) {
    const kind = type.startsWith("nw.direct-v5.route-recovery-") ? "recovery"
      : type === "nw.direct-v5.route-grant" ? "routing" : "bootstrap";
    throw new TypeError(`Direct v5 relay payload does not match the expected ${kind} stage.`);
  }
  if (!equalBytes(frame, canonicalJsonBytes(envelope))) {
    throw new TypeError("Direct v5 relay payload must use exact NCJ-1 encoding.");
  }
}

function requireBytes(value, length, label) {
  if (!(value instanceof Uint8Array) || value.byteLength !== length) {
    throw new TypeError(`Direct v5 ${label} must be ${length} bytes.`);
  }
  return value;
}
