import { normalizeRelayEndpoint } from "../endpoint.js";
import { createOpaqueRoutePolicyV2 } from "../opaque-route-v2.js";
import { validateOpaqueSendRouteV2 } from "../pairwise-opaque-route-v2.js";
import { concatBytes, equalBytes, freezeWire, requireBase64, requireExactRecord, requireInteger } from "../private-v2.js";
import { parseExactJSON } from "../strict-json.js";
import { directV5RecoveryArtifactAccess, directV5RecoveryArtifactTypes } from "./direct-v5-message-session.js";
import { base64, canonicalJson, canonicalJsonBytes } from "./swift-canonical.js";

const encoder = new TextEncoder();
const decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });
const maximumEpochSecond = 253_402_300_799;
const maximumWireBytes = 8_192;
export const maximumDirectV5RecoveryAbandonmentBytes = maximumWireBytes;
export const maximumDirectV5RecoveryContinuationBytes = 32_768;
const continuationPurpose = "nw.direct-v5.route-recovery-continuation";
const continuationNonceBytes = 12;
const continuationTagBytes = 16;
const maximumLifetimeSeconds = 300;
const leaseSeconds = 86_400;
const routePolicy = createOpaqueRoutePolicyV2({ paddingBucket: 4096, retentionBucket: leaseSeconds, quotaBucket: 256 });
const roles = ["initiator", "responder"];
const invitations = new WeakMap();
const grants = new WeakMap();
const pairs = new WeakMap();
const bodyFields = ["type", "version", "profile", "generation", "relationshipId", "conversationId", "transcriptHash",
  "sender", "payload"];
const invitationBindingFields = ["recoveryGeneration", "relay", "initiatorPreviousRouteID", "responderPreviousRouteID"];
const relayFields = ["host", "port", "useTLS", "transport", "tlsCertificateFingerprintSHA256", "directorySigningPublicKey"];

const currentSecond = () => Math.floor(Date.now() / 1_000);

/** Creates a confidential, endpoint-signed artifact for an already anchored v5 route pair. */
export async function createDirectV5RecoveryInvitation({
  session, binding, cause, issuedAt = currentSecond(), expiresAt = issuedAt + maximumLifetimeSeconds,
  now = currentSecond(), allowInsecureLoopback = false
}) {
  const access = directV5RecoveryArtifactAccess(session, "invitation");
  const pinned = normalizeBinding(binding, allowInsecureLoopback);
  if (cause !== undefined) requireRetentionLossCause(cause);
  validateLifetime({ issuedAt, expiresAt }, now);
  const secret = new Uint8Array(access.crypto.randomBytes(32));
  let wire;
  try {
    if (secret.byteLength !== 32 || !secret.some((byte) => byte !== 0)) throw new Error("Invalid Direct v5 recovery bearer.");
    const payload = { ...pinned, issuedAt, expiresAt, carrierSecret: base64(secret),
      ...(cause === undefined ? {} : { cause }) };
    wire = signArtifact(access, "invitation", payload);
    const invitation = await verifiedInvitation(access, payload, access.role, secret, wire);
    return { wire, invitation };
  } catch (error) {
    wire?.fill(0);
    throw error;
  } finally {
    secret.fill(0);
  }
}

/** Validates a recovery artifact against the receiver's committed predecessor route pair. */
export async function openDirectV5RecoveryInvitation({
  wire, session, binding, author = "peer", now = currentSecond(), allowInsecureLoopback = false
}) {
  const access = directV5RecoveryArtifactAccess(session, "invitation");
  const pinned = normalizeBinding(binding, allowInsecureLoopback);
  const { body, encoded } = openArtifact(access, "invitation", wire, author);
  let secret;
  try {
    const { payload } = body;
    requireExactRecord(payload, [...invitationBindingFields, "issuedAt", "expiresAt", "carrierSecret"], ["cause"], "Direct v5 recovery invitation");
    if (Object.hasOwn(payload, "cause")) requireRetentionLossCause(payload.cause);
    requireExactRecord(payload.relay, relayFields, [], "Direct v5 recovery relay");
    validateLifetime(payload, now);
    for (const field of invitationBindingFields) {
      if (canonicalJson(payload[field]) !== canonicalJson(pinned[field])) {
        throw new Error("Direct v5 recovery invitation does not match the committed route pair.");
      }
    }
    secret = nonzeroMaterial(payload.carrierSecret, "Direct v5 recovery bearer");
    return await verifiedInvitation(access, payload, body.sender, secret, encoded);
  } finally {
    encoded.fill(0);
    secret?.fill(0);
  }
}

export function copyDirectV5RecoveryCarrierSecret(invitation) {
  const proof = invitations.get(invitation);
  if (!proof) throw new TypeError("Direct v5 recovery requires an authenticated invitation.");
  return new Uint8Array(proof.secret);
}

export function discardDirectV5RecoveryInvitation(invitation) {
  invitations.get(invitation)?.secret.fill(0);
  invitations.delete(invitation);
}

/** Signs the exact invitation digest. The caller must anchor retirement before releasing the certificate. */
export function createDirectV5RecoveryAbandonment({ session, invitationDigest }) {
  requireBase64(invitationDigest, 48, "Direct v5 abandoned recovery invitation digest");
  const access = directV5RecoveryArtifactAccess(session, "abandonment");
  return signArtifact(access, "abandonment", { invitationDigest });
}

export function openDirectV5RecoveryAbandonment({ wire, session, author = "peer" }) {
  const access = directV5RecoveryArtifactAccess(session, "abandonment");
  const { body, encoded } = openArtifact(access, "abandonment", wire, author);
  try {
    const { payload, sender } = body;
    requireExactRecord(payload, ["invitationDigest"], [], "Direct v5 recovery abandonment");
    const { invitationDigest } = payload;
    requireBase64(invitationDigest, 48, "Direct v5 abandoned recovery invitation digest");
    return Object.freeze({ invitationDigest, sender });
  } finally {
    encoded.fill(0);
  }
}

export async function createDirectV5RecoveryGrant({ session, invitation, route, checkpoint, now = currentSecond() }) {
  const access = directV5RecoveryArtifactAccess(session, "grant");
  requireInvitation(invitation, access, now);
  const payload = {
    invitationDigest: invitation.invitationDigest,
    route: validateGrantRoute(route, invitation, access.role, now),
    checkpoint: validateCheckpoint(checkpoint)
  };
  const wire = signArtifact(access, "grant", payload);
  try {
    const grant = await verifiedGrant(access, payload, access.role, wire);
    return { wire, grant };
  } catch (error) {
    wire.fill(0);
    throw error;
  }
}

export async function openDirectV5RecoveryGrant({ wire, session, invitation, author = "peer", now = currentSecond() }) {
  const access = directV5RecoveryArtifactAccess(session, "grant");
  requireInvitation(invitation, access, now);
  const { body, encoded } = openArtifact(access, "grant", wire, author);
  try {
    const { payload, sender } = body;
    requireExactRecord(payload, ["invitationDigest", "route", "checkpoint"], [], "Direct v5 recovery grant");
    if (payload.invitationDigest !== invitation.invitationDigest) throw new Error("Direct v5 recovery grant names a different invitation.");
    return await verifiedGrant(access, {
      invitationDigest: payload.invitationDigest,
      route: validateGrantRoute(payload.route, invitation, sender, now),
      checkpoint: validateCheckpoint(payload.checkpoint)
    }, sender, encoded);
  } finally {
    encoded.fill(0);
  }
}

export async function prepareDirectV5RecoveryPair({
  session, invitation, initiatorGrant, responderGrant, now = currentSecond()
}) {
  const access = directV5RecoveryArtifactAccess(session, "ready");
  requireInvitation(invitation, access, now);
  if (grants.get(initiatorGrant) !== access.recoveryBinding || grants.get(responderGrant) !== access.recoveryBinding ||
      initiatorGrant.sender !== "initiator" || responderGrant.sender !== "responder" ||
      initiatorGrant.invitationDigest !== invitation.invitationDigest || responderGrant.invitationDigest !== invitation.invitationDigest ||
      initiatorGrant.grantDigest === responderGrant.grantDigest) {
    throw new Error("Direct v5 recovery requires the two authenticated, role-ordered grants.");
  }
  const credentials = [
    invitation.initiatorPreviousRouteID.rawValue, invitation.responderPreviousRouteID.rawValue,
    ...[initiatorGrant.route, responderGrant.route].flatMap(({ routeID, sendCapability, payloadKey }) =>
      [routeID.rawValue, sendCapability.rawValue, payloadKey.rawValue])
  ];
  if (new Set(credentials).size !== credentials.length) throw new Error("Direct v5 recovery route credentials must be independent.");
  const digestInput = canonicalJsonBytes({
    purpose: "nw.direct-v5.route-recovery-pair", invitationDigest: invitation.invitationDigest,
    initiatorGrantDigest: initiatorGrant.grantDigest, responderGrantDigest: responderGrant.grantDigest
  });
  const pairDigest = base64(await access.crypto.sha384(digestInput));
  access.assertActive();
  const pair = Object.freeze({ invitationDigest: invitation.invitationDigest, pairDigest, initiatorGrant, responderGrant });
  pairs.set(pair, access.recoveryBinding);
  return pair;
}

export function createDirectV5RecoveryReady({ session, invitation, pair, now = currentSecond() }) {
  const access = directV5RecoveryArtifactAccess(session, "ready");
  requirePair(invitation, pair, access, now);
  const payload = { invitationDigest: pair.invitationDigest, pairDigest: pair.pairDigest };
  const wire = signArtifact(access, "ready", payload);
  return { wire, ready: Object.freeze({ ...payload, sender: access.role }) };
}

export function openDirectV5RecoveryReady({ wire, session, invitation, pair, author = "peer", now = currentSecond() }) {
  const access = directV5RecoveryArtifactAccess(session, "ready");
  requirePair(invitation, pair, access, now);
  const { body, encoded } = openArtifact(access, "ready", wire, author);
  try {
    const { payload, sender } = body;
    requireExactRecord(payload, ["invitationDigest", "pairDigest"], [], "Direct v5 recovery readiness");
    if (payload.invitationDigest !== pair.invitationDigest || payload.pairDigest !== pair.pairDigest) {
      throw new Error("Direct v5 recovery readiness names a different route pair.");
    }
    return Object.freeze({ ...payload, sender });
  } finally {
    encoded.fill(0);
  }
}

export async function createDirectV5RecoveryReadyReceipt({ session, invitation, pair, peerReadyWire, now = currentSecond() }) {
  const access = directV5RecoveryArtifactAccess(session, "readyReceipt");
  openDirectV5RecoveryReady({ wire: peerReadyWire, session, invitation, pair, now });
  const payload = { invitationDigest: pair.invitationDigest, pairDigest: pair.pairDigest,
    readyDigest: base64(await access.crypto.sha384(peerReadyWire)) };
  return signArtifact(access, "readyReceipt", payload);
}

export async function openDirectV5RecoveryReadyReceipt({
  wire, session, invitation, pair, readyWire, author = "peer", now = currentSecond()
}) {
  const access = directV5RecoveryArtifactAccess(session, "readyReceipt");
  openDirectV5RecoveryReady({ wire: readyWire, session, invitation, pair, author: author === "peer" ? "local" : "peer", now });
  const { body, encoded } = openArtifact(access, "readyReceipt", wire, author);
  try {
    const { payload } = body;
    requireExactRecord(payload, ["invitationDigest", "pairDigest", "readyDigest"], [], "Direct v5 recovery readiness receipt");
    if (payload.invitationDigest !== pair.invitationDigest || payload.pairDigest !== pair.pairDigest ||
        payload.readyDigest !== base64(await access.crypto.sha384(readyWire))) {
      throw new Error("Direct v5 recovery readiness receipt does not acknowledge the exact Ready.");
    }
    access.assertActive();
  } finally {
    encoded.fill(0);
  }
}

export async function sealDirectV5RecoveryContinuation({
  session, invitation, grant, ready = null, readyReceipt = null, now = currentSecond()
}) {
  const access = directV5RecoveryArtifactAccess(session, "ready");
  requireInvitation(invitation, access, now);
  const payload = {
    grant: encodeContinuationArtifact(grant), ready: ready === null ? null : encodeContinuationArtifact(ready),
    readyReceipt: readyReceipt === null ? null : encodeContinuationArtifact(readyReceipt)
  };
  requireContinuationProgress(payload);
  const plaintext = canonicalJsonBytes(payload);
  const nonce = access.crypto.randomBytes(continuationNonceBytes);
  let key, ciphertext;
  try {
    if (!(nonce instanceof Uint8Array) || nonce.byteLength !== continuationNonceBytes ||
        plaintext.byteLength + continuationNonceBytes + continuationTagBytes > maximumDirectV5RecoveryContinuationBytes) {
      throw new TypeError("Direct v5 recovery continuation exceeds its wire bound.");
    }
    key = await continuationKey(access, invitation, access.role);
    ciphertext = await access.crypto.aesGcmEncrypt({
      key, nonce, plaintext, additionalData: continuationAAD(invitation, access.role)
    });
    access.assertActive();
    return concatBytes(nonce, ciphertext);
  } finally {
    plaintext.fill(0);
    key?.fill(0);
    ciphertext?.fill(0);
  }
}

export class DirectV5RecoveryContinuationAuthenticationError extends Error {
  constructor(cause) {
    super("Direct v5 recovery continuation could not be authenticated.", { cause });
  }
}

export async function openDirectV5RecoveryContinuation({ session, invitation, wire, now = currentSecond() }) {
  const access = directV5RecoveryArtifactAccess(session, "ready");
  requireInvitation(invitation, access, now);
  if (!(wire instanceof Uint8Array) || wire.byteLength <= continuationNonceBytes + continuationTagBytes ||
      wire.byteLength > maximumDirectV5RecoveryContinuationBytes) {
    throw new TypeError("Invalid Direct v5 recovery continuation size.");
  }
  const sender = access.role === "initiator" ? "responder" : "initiator";
  const key = await continuationKey(access, invitation, sender);
  let plaintext, grant, ready, readyReceipt;
  try {
    try {
      plaintext = await access.crypto.aesGcmDecrypt({
        key, nonce: wire.subarray(0, continuationNonceBytes), ciphertext: wire.subarray(continuationNonceBytes),
        additionalData: continuationAAD(invitation, sender)
      });
    } catch (error) {
      throw new DirectV5RecoveryContinuationAuthenticationError(error);
    }
    access.assertActive();
    const payload = parseExactJSON(decoder.decode(plaintext), { maximumDepth: 3, canonicalNumbers: true });
    requireExactRecord(payload, ["grant", "ready", "readyReceipt"], [], "Direct v5 recovery continuation");
    requireContinuationProgress(payload);
    const exact = canonicalJsonBytes(payload);
    try {
      if (!equalBytes(exact, plaintext)) throw new TypeError("Direct v5 recovery continuation must be canonical.");
    } finally {
      exact.fill(0);
    }
    grant = decodeContinuationArtifact(payload.grant);
    ready = payload.ready === null ? null : decodeContinuationArtifact(payload.ready);
    readyReceipt = payload.readyReceipt === null ? null : decodeContinuationArtifact(payload.readyReceipt);
    return { grant, ready, readyReceipt };
  } catch (error) {
    grant?.fill(0);
    ready?.fill(0);
    readyReceipt?.fill(0);
    if (error instanceof DirectV5RecoveryContinuationAuthenticationError) throw error;
    throw new Error("Direct v5 recovery continuation has invalid authenticated contents.", { cause: error });
  } finally {
    plaintext?.fill(0);
    key.fill(0);
  }
}

function requireContinuationProgress({ ready, readyReceipt }) {
  if (ready === null && readyReceipt !== null) throw new TypeError("Direct v5 recovery receipt requires the sender’s Ready.");
}

function encodeContinuationArtifact(wire) {
  if (!(wire instanceof Uint8Array) || wire.byteLength < 1 || wire.byteLength > maximumWireBytes) {
    throw new TypeError("Invalid Direct v5 recovery continuation artifact size.");
  }
  return base64(wire);
}

function decodeContinuationArtifact(value) {
  const wire = requireBase64(value, undefined, "Direct v5 recovery continuation artifact");
  if (wire.byteLength > maximumWireBytes) {
    wire.fill(0);
    throw new TypeError("Direct v5 recovery continuation artifact exceeds its wire bound.");
  }
  return wire;
}

function continuationAAD(invitation, sender) {
  return canonicalJsonBytes({ purpose: continuationPurpose, version: 5, invitationDigest: invitation.invitationDigest, sender });
}

async function continuationKey(access, invitation, sender) {
  const secret = copyDirectV5RecoveryCarrierSecret(invitation);
  try {
    return await access.crypto.hkdfSha384({
      ikm: secret, salt: requireBase64(invitation.invitationDigest, 48, "Direct v5 recovery invitation digest"),
      info: encoder.encode(`${continuationPurpose}/${sender}`), length: 32
    });
  } finally {
    secret.fill(0);
  }
}

function normalizeBinding(binding, allowInsecureLoopback) {
  requireExactRecord(binding, invitationBindingFields, [], "Direct v5 recovery binding");
  const { recoveryGeneration, relay, initiatorPreviousRouteID, responderPreviousRouteID } = binding;
  requireInteger(recoveryGeneration, "Direct v5 recovery generation", 1, Number.MAX_SAFE_INTEGER);
  const endpoint = {
    ...normalizeRelayEndpoint(relay),
    tlsCertificateFingerprintSHA256: relay.tlsCertificateFingerprintSHA256 ?? null,
    directorySigningPublicKey: relay.directorySigningPublicKey ?? null
  };
  if (endpoint.transport !== "http" ||
      (!endpoint.useTLS && !(allowInsecureLoopback === true && ["127.0.0.1", "::1"].includes(endpoint.host)))) {
    throw new TypeError("Direct v5 recovery requires HTTPS or explicitly enabled HTTP numeric loopback.");
  }
  if (endpoint.tlsCertificateFingerprintSHA256 !== null) requireBase64(endpoint.tlsCertificateFingerprintSHA256, 32, "Relay TLS fingerprint");
  if (endpoint.directorySigningPublicKey !== null) requireBase64(endpoint.directorySigningPublicKey, 2592, "Relay directory signing key");
  const initiatorPrevious = validateRouteID(initiatorPreviousRouteID);
  const responderPrevious = validateRouteID(responderPreviousRouteID);
  if (initiatorPrevious.rawValue === responderPrevious.rawValue) throw new Error("Direct v5 recovery predecessor routes must be distinct.");
  return freezeWire({
    recoveryGeneration, relay: endpoint, initiatorPreviousRouteID: initiatorPrevious, responderPreviousRouteID: responderPrevious
  });
}

function validateLifetime({ issuedAt, expiresAt }, now) {
  requireInteger(now, "Direct v5 recovery verification time", 0, maximumEpochSecond);
  requireInteger(issuedAt, "Direct v5 recovery issue time", 0, maximumEpochSecond);
  requireInteger(expiresAt, "Direct v5 recovery expiry", 0, maximumEpochSecond);
  if (issuedAt > now || now >= expiresAt || expiresAt - issuedAt > maximumLifetimeSeconds) {
    throw new Error("Direct v5 recovery invitation is outside its validity window.");
  }
}

function requireRetentionLossCause(cause) {
  if (cause !== "retention-loss") throw new TypeError("Invalid Direct v5 recovery invitation cause.");
}

function validateRouteID(routeID) {
  requireExactRecord(routeID, ["rawValue"], [], "Direct v5 recovery route ID");
  nonzeroMaterial(routeID.rawValue, "Direct v5 recovery route ID").fill(0);
  return { rawValue: routeID.rawValue };
}

function nonzeroMaterial(encoded, label) {
  const bytes = requireBase64(encoded, 32, label);
  if (!bytes.some((byte) => byte !== 0)) throw new TypeError(`${label} must be nonzero.`);
  return bytes;
}

async function verifiedInvitation(access, { carrierSecret, ...payload }, sender, secret, wire) {
  const digestBytes = await access.crypto.sha384(wire);
  const routeIDs = {};
  for (const role of roles) {
    const bytes = await access.crypto.hkdfSha384({
      ikm: secret, salt: digestBytes, info: encoder.encode(`nw.direct-v5.route-recovery/application-route/${role}`), length: 32
    });
    routeIDs[role] = validateRouteID({ rawValue: base64(bytes) });
  }
  access.assertActive();
  const routeSet = [routeIDs.initiator, routeIDs.responder, payload.initiatorPreviousRouteID, payload.responderPreviousRouteID];
  if (new Set(routeSet.map(({ rawValue }) => rawValue)).size !== routeSet.length) {
    throw new Error("Direct v5 recovery route identifiers must be fresh and independent.");
  }
  const invitation = freezeWire({ ...payload, sender, invitationDigest: base64(digestBytes), routeIDs });
  invitations.set(invitation, { binding: access.recoveryBinding, secret: new Uint8Array(secret) });
  return invitation;
}

function requireInvitation(invitation, access, now) {
  const proof = invitations.get(invitation);
  if (proof?.binding !== access.recoveryBinding) {
    throw new Error("Direct v5 recovery requires this session's authenticated invitation.");
  }
  validateLifetime(invitation, now);
}

function requirePair(invitation, pair, access, now) {
  requireInvitation(invitation, access, now);
  if (pairs.get(pair) !== access.recoveryBinding || pair.invitationDigest !== invitation.invitationDigest) {
    throw new Error("Direct v5 recovery requires the authenticated route pair.");
  }
}

function validateGrantRoute(value, invitation, role, now) {
  const route = validateOpaqueSendRouteV2(value);
  const issued = Date.parse(route.validFrom) / 1_000;
  const expires = Date.parse(route.expiresAt) / 1_000;
  if (canonicalJson(value) !== canonicalJson(route) || canonicalJson(route.relay) !== canonicalJson(invitation.relay) ||
      canonicalJson(route.policy) !== canonicalJson(routePolicy) || route.routeID.rawValue !== invitation.routeIDs[role]?.rawValue ||
      route.state !== "active" || route.routeRevision !== 0 || route.priority !== 100 || route.testedAt !== route.validFrom ||
      issued < invitation.issuedAt || issued >= invitation.expiresAt || issued > now || now >= expires ||
      expires - issued !== leaseSeconds ||
      new Set([route.routeID.rawValue, route.sendCapability.rawValue, route.payloadKey.rawValue]).size !== 3) {
    throw new Error("Direct v5 recovery grant does not match the invited route and lease policy.");
  }
  return route;
}

function validateCheckpoint(checkpoint) {
  if (checkpoint === null) return null;
  requireExactRecord(checkpoint, ["counter", "envelopeDigest"], [], "Direct v5 recovery checkpoint");
  requireInteger(checkpoint.counter, "Direct v5 recovery receipt counter", 0, Number.MAX_SAFE_INTEGER - 1);
  requireBase64(checkpoint.envelopeDigest, 48, "Direct v5 recovery receipt digest");
  return freezeWire(checkpoint);
}

async function verifiedGrant(access, payload, sender, wire) {
  const grantDigest = base64(await access.crypto.sha384(wire));
  access.assertActive();
  const grant = Object.freeze({ ...payload, sender, grantDigest });
  grants.set(grant, access.recoveryBinding);
  return grant;
}

function signArtifact(access, kind, payload) {
  const body = { type: directV5RecoveryArtifactTypes[kind], ...access.fields, sender: access.role, payload };
  const wire = canonicalJsonBytes({ body, endpointSignature: base64(access.sign(body)) });
  if (wire.byteLength > maximumWireBytes) {
    wire.fill(0);
    throw new TypeError("Direct v5 recovery artifact exceeds its wire bound.");
  }
  return wire;
}

function openArtifact(access, kind, wire, author) {
  if (author !== "peer" && author !== "local") throw new TypeError("Invalid Direct v5 recovery artifact author.");
  if (!(wire instanceof Uint8Array) || wire.byteLength < 1 || wire.byteLength > maximumWireBytes) {
    throw new TypeError("Invalid Direct v5 recovery artifact size.");
  }
  const encoded = new Uint8Array(wire);
  try {
    const signed = parseExactJSON(decoder.decode(encoded), { maximumDepth: 8, canonicalNumbers: true });
    requireExactRecord(signed, ["body", "endpointSignature"], [], "Direct v5 recovery artifact");
    requireExactRecord(signed.body, bodyFields, [], "Direct v5 recovery artifact body");
    const signature = requireBase64(signed.endpointSignature, 4_627, "Direct v5 recovery endpoint signature");
    const canonical = canonicalJsonBytes(signed);
    try {
      const verify = author === "peer" ? access.verify : access.verifyLocal;
      if (signed.body.type !== directV5RecoveryArtifactTypes[kind] || !equalBytes(encoded, canonical) ||
          !verify(signed.body, signature)) {
        throw new Error("Direct v5 recovery artifact signature or session binding is invalid.");
      }
      return { body: signed.body, encoded };
    } finally {
      canonical.fill(0);
    }
  } catch (error) {
    encoded.fill(0);
    throw error;
  }
}
