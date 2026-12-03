import { decodeDirectV5AttachmentDescriptor, directV5AttachmentLimits } from "../src/crypto/direct-v5-attachment.js";
import { directV5BootstrapGeneration, directV5BootstrapProfile } from "../src/crypto/direct-v5-bootstrap.js";
import { base64, canonicalJson, canonicalJsonBytes } from "../src/crypto/swift-canonical.js";
import {
  createOpaqueRoutePacketReassemblerV2,
  validateOpaqueRouteBundleIdV2,
  validateOpaqueRoutePacketReassemblerStateV2,
  validateOpaqueRoutePacketShapeV2,
  validateOpaqueRoutePayloadKeyV2
} from "../src/opaque-route-packet-v2.js";
import {
  validateOpaqueRouteCreateSubmissionShapeV2, validateOpaqueRouteCursorV2, validateOpaqueRouteRenewSubmissionShapeV2
} from "../src/opaque-route-relay-v2.js";
import { validateOpaqueReceiveRouteV2, validateOpaqueRouteClientCapabilityMaterialV2 } from "../src/opaque-route-v2.js";
import {
  noctweavePairwiseOpaqueRoutesV2,
  validateLocalOpaqueReceiveRouteV2,
  validateOpaqueRouteGapStateV2,
  validateOpaqueSendRouteV2
} from "../src/pairwise-opaque-route-v2.js";
import { requireCanonicalTimestamp } from "../src/private-v2.js";
import { validateAppendRendezvousTransportV2Request } from "../src/rendezvous-relay-v2.js";
import { parseExactJSON } from "../src/strict-json.js";
import { validateDirectV5AttachmentUpload } from "./direct-v5-attachment-upload.js";

const maximumSessions = 256;
const confirmationBytes = 65_536;
const maximumSessionTextCharacters = 4 * 1_024 * 1_024;
export const maximumDirectV5PayloadBytes = 16_384;
export const maximumBrowserDirectV5AttachmentSendBytes = 2 * 1_024 * 1_024;
export const maximumDirectV5SendReceipts = 512;
export const maximumDirectV5InboxEvents = 256;
export const maximumDirectV5UnconfirmedEnvelopes = 32;
export const maximumDirectV5ReceiptPackets = 4;
export const maximumDirectV5RecoveryWireBytes = 8_192;
export const maximumDirectV5RecoveryAbandonments = 32;
// A v5 lease refresh can extend the same route without changing its packet key or AEAD context.
export const directV5PacketEpoch = 0;
export const directV5RouteLeaseDurationMs = 86_400_000;
const uuidPattern = /^[0-9A-F]{8}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{12}$/u;
const decoder = new TextDecoder();
const binaryFields = Object.freeze({
  transcriptHash: 48,
  initiatorEndpointKey: 2_592,
  responderEndpointKey: 2_592,
  localEndpointSecretKey: 4_896,
  sendChain: 48,
  receiveChain: 48
});
const stateFields = [
  "version", "role", "profile", "generation", "relationshipId", "conversationId",
  "sendCounter", "receiveCounter", ...Object.keys(binaryFields)
];
const entryFields = ["invitationDigest", "confirmationAppendDigest", "status", "snapshot"];
const localRouteFields = ["relay", "route", "clientCapabilities", "payloadKey", "committedCursor",
  "committedSequence", "committedRecordDigest", "gapState", "reassembler"];
const initialReceiveDigest = base64(new Uint8Array(32));
const initialReassembler = canonicalJson(createOpaqueRoutePacketReassemblerV2().snapshot());

export function emptyDirectV5MessagingState() {
  return { version: 1, sessions: [] };
}

export function packInitialDirectV5Session(snapshot, result, reservation) {
  const packed = packDirectV5SessionSnapshot(snapshot, { initial: true });
  if (packed.role !== reservation.role ||
      packed.relationshipId !== reservation.relationshipId || packed.conversationId !== reservation.conversationId ||
      packed.profile !== result.profile || packed.generation !== result.generation ||
      packed.transcriptHash !== result.transcriptHash ||
      !(result.initiatorEndpointKey instanceof Uint8Array) || result.initiatorEndpointKey.byteLength !== binaryFields.initiatorEndpointKey ||
      packed.initiatorEndpointKey !== base64(result.initiatorEndpointKey) ||
      !(result.responderEndpointKey instanceof Uint8Array) || result.responderEndpointKey.byteLength !== binaryFields.responderEndpointKey ||
      packed.responderEndpointKey !== base64(result.responderEndpointKey)) {
    throw new Error("Direct v5 session snapshot conflicts with the authenticated bootstrap result.");
  }
  return packed;
}

export function packDirectV5SessionSnapshot(snapshot, { initial = false } = {}) {
  try {
    requireFields(snapshot, stateFields, "session snapshot");
    const packed = { ...snapshot };
    for (const [field, length] of Object.entries(binaryFields)) {
      if (!(snapshot[field] instanceof Uint8Array) || snapshot[field].byteLength !== length) {
        throw new TypeError("Invalid Direct v5 session snapshot byte field.");
      }
      packed[field] = base64(snapshot[field]);
    }
    validateSnapshot(packed, initial);
    return packed;
  } finally {
    wipeDirectV5SnapshotSecrets(snapshot);
  }
}

export function unpackDirectV5SessionSnapshot(snapshot) {
  validateSnapshot(snapshot, false);
  const state = { ...snapshot };
  for (const field of Object.keys(binaryFields)) state[field] = decodeDeliveryBytes(snapshot[field]);
  return state;
}

export function wipeDirectV5SnapshotSecrets(snapshot) {
  for (const field of ["localEndpointSecretKey", "sendChain", "receiveChain"]) {
    if (snapshot?.[field] instanceof Uint8Array) snapshot[field].fill(0);
  }
}

export function emptyDirectV5Delivery() {
  return { pending: null, sent: [], inbox: [] };
}

export function directV5AttachmentBinding({ relationshipId, conversationId, transcriptHash, role }, sender = role) {
  return { relationshipId, conversationId, transcriptHash, sender };
}

export function emptyDirectV5Receipts() {
  return { unconfirmed: [], confirmedThrough: null, latestInbound: null, publishedThrough: null, publication: null };
}

export function requireDirectV5DeliveryEntry(state, relationshipId) {
  if (!canonicalUUID(relationshipId)) throw new TypeError("Direct v5 delivery requires an uppercase relationship UUID.");
  const entry = state.sessions.find(({ snapshot }) => snapshot.relationshipId === relationshipId);
  if (entry?.status !== "active" || !entry.routes) throw new Error("Direct v5 delivery requires an active routed session.");
  return entry;
}

export async function directV5ConfirmationAppendDigest(append, crypto) {
  const record = validateAppendRendezvousTransportV2Request(append);
  if (record.frame.sequence !== 2 || record.frame.ciphertext.length !== 4 * Math.ceil(confirmationBytes / 3)) {
    throw new TypeError("Invalid Direct v5 confirmation append.");
  }
  const bytes = canonicalJsonBytes(record);
  try {
    return base64(new Uint8Array(await crypto.subtle.digest("SHA-384", bytes)));
  } finally {
    bytes.fill(0);
  }
}

export function parseDirectV5MessagingState(text, journal) {
  if (typeof text !== "string" || text.length > maximumSessionTextCharacters) {
    throw new TypeError("Direct v5 messaging state exceeds its encoding bound.");
  }
  const state = parseExactJSON(text, { maximumDepth: 14, canonicalNumbers: true });
  validateDirectV5MessagingState(state, journal);
  if (canonicalStateText(state) !== text) throw new TypeError("Direct v5 messaging state is noncanonical.");
  return state;
}

export function encodeDirectV5MessagingState(state, journal) {
  validateDirectV5MessagingState(state, journal);
  const text = canonicalStateText(state);
  if (text.length > maximumSessionTextCharacters) {
    throw new TypeError("Direct v5 messaging state exceeds its encoding bound.");
  }
  return text;
}

export function stageDirectV5MessagingSession(state, reservation, snapshot, confirmationAppendDigest) {
  const existing = state.sessions.find((entry) => entry.invitationDigest === reservation.invitationDigest);
  if (existing) {
    if (existing.confirmationAppendDigest !== confirmationAppendDigest ||
        stateFields.some((field) => existing.snapshot[field] !== snapshot[field])) {
      throw new Error("Direct v5 session conflicts with the staged session.");
    }
    return false;
  }
  if (state.sessions.length >= maximumSessions) throw new Error("Direct v5 messaging session capacity is exhausted.");
  state.sessions.push({
    invitationDigest: reservation.invitationDigest,
    confirmationAppendDigest,
    status: reservation.role === "initiator" ? "active" : "awaitingConfirmationPublication",
    snapshot
  });
  return true;
}

export function promoteDirectV5MessagingSession(state, invitationDigest, confirmationAppendDigest) {
  const entry = state.sessions.find((candidate) => candidate.invitationDigest === invitationDigest);
  if (!entry || entry.snapshot.role !== "responder" || entry.confirmationAppendDigest !== confirmationAppendDigest) {
    throw new Error("Direct v5 confirmation acknowledgement conflicts with the staged session.");
  }
  if (entry.status === "active") return false;
  entry.status = "active";
  return true;
}

export async function prepareDirectV5Routing(completion, crypto) {
  const { invitationDigest, relationshipId, conversationId, transcriptHash, role } = completion;
  const binding = {
    invitationDigest: encodeDigest(invitationDigest),
    relationshipId,
    conversationId,
    transcriptHash: encodeDigest(transcriptHash),
    role
  };
  const local = structuredClone(completion.localReceiveRoute);
  const peer = validateOpaqueSendRouteV2(completion.peerSendRoute);
  const localReceiveRoute = await validateLocalOpaqueReceiveRouteV2({ crypto, route: local });
  const routes = { localReceiveRoute, peerSendRoute: peer };
  validateRouting(routes);
  return { binding, routes };
}

export function installDirectV5Routing(state, reservation, routing, persona, at = Date.now()) {
  const { binding, routes } = routing;
  const entry = state.sessions.find(({ invitationDigest }) => invitationDigest === binding.invitationDigest);
  if (!entry || entry.status !== "active" ||
      reservation.invitationDigest !== binding.invitationDigest ||
      reservation.role !== binding.role || reservation.relationshipId !== binding.relationshipId ||
      reservation.conversationId !== binding.conversationId ||
      entry.snapshot.role !== binding.role ||
      entry.snapshot.relationshipId !== binding.relationshipId ||
      entry.snapshot.conversationId !== binding.conversationId ||
      entry.snapshot.transcriptHash !== binding.transcriptHash) {
    throw new Error("Direct v5 routing completion is missing its matching active session and receipt.");
  }
  if (entry.routes !== undefined) {
    if (canonicalJson(entry.routes) !== canonicalJson(routes)) {
      throw new Error("Direct v5 routing conflicts with the committed route pair.");
    }
    return false;
  }
  if (entry.delivery !== undefined || entry.snapshot.sendCounter !== 0 || entry.snapshot.receiveCounter !== 0) {
    throw new Error("Direct v5 cannot install initial routes for an advanced session.");
  }
  validateRouting(routes);
  requireUsableInitialRouting(routes, at);
  const usedHandles = legacyRouteHandles(persona);
  for (const other of state.sessions) {
    addEntryRouteHandles(usedHandles, other);
  }
  addUniqueRouteHandles(usedHandles, routes);
  entry.routes = routes;
  return true;
}

export function requireUnusedDirectV5RecoveryHandles(state, persona, routeIDs) {
  const usedHandles = legacyRouteHandles(persona);
  for (const entry of state.sessions) addEntryRouteHandles(usedHandles, entry);
  for (const { rawValue } of routeIDs) addUniqueRouteHandle(usedHandles, rawValue);
}

function validateDirectV5MessagingState(state, journal) {
  requireFields(state, ["version", "sessions"], "messaging state");
  if (state.version !== 1 || !Array.isArray(state.sessions) || state.sessions.length > maximumSessions) {
    throw new TypeError("Invalid Direct v5 messaging state version or capacity.");
  }
  const byInvitation = new Map(journal.entries.map((entry) => [entry.reservation.invitationDigest, entry]));
  const invitations = new Set();
  const routeHandles = new Set();
  for (const entry of state.sessions) {
    const hasRouting = Object.hasOwn(entry ?? {}, "routes");
    const operational = Object.hasOwn(entry ?? {}, "delivery");
    const hasMaintenance = Object.hasOwn(entry ?? {}, "routeLeaseMaintenance");
    const hasPeerLeaseDigest = Object.hasOwn(entry ?? {}, "peerLeaseControlDigest");
    const hasObservedSerial = Object.hasOwn(entry ?? {}, "observedReceiveLeaseSerial");
    const hasRecovery = Object.hasOwn(entry ?? {}, "routeRecovery");
    const hasInstalledRecovery = Object.hasOwn(entry ?? {}, "installedRouteRecovery");
    const hasAbandonments = Object.hasOwn(entry ?? {}, "routeRecoveryAbandonments");
    requireFields(entry, [
      ...entryFields, ...(hasRouting ? ["routes"] : []), ...(operational ? ["delivery"] : []),
      ...(hasMaintenance ? ["routeLeaseMaintenance"] : []), ...(hasPeerLeaseDigest ? ["peerLeaseControlDigest"] : []),
      ...(hasObservedSerial ? ["observedReceiveLeaseSerial"] : []), ...(hasRecovery ? ["routeRecovery"] : []),
      ...(hasInstalledRecovery ? ["installedRouteRecovery"] : []), ...(hasAbandonments ? ["routeRecoveryAbandonments"] : [])
    ], "messaging entry");
    const { invitationDigest, confirmationAppendDigest, status, snapshot } = entry;
    requireBase64(invitationDigest, 48);
    validateSnapshot(snapshot, !operational);
    if (invitations.has(invitationDigest)) throw new TypeError("Duplicate Direct v5 messaging session.");
    invitations.add(invitationDigest);
    const recorded = byInvitation.get(invitationDigest);
    if (!recorded?.receipt || snapshot.role !== recorded.reservation.role ||
        snapshot.relationshipId !== recorded.reservation.relationshipId ||
        snapshot.conversationId !== recorded.reservation.conversationId ||
        snapshot.transcriptHash !== recorded.receipt.transcriptHash ||
        snapshot.generation !== recorded.receipt.generation ||
        snapshot.profile !== recorded.receipt.profile) {
      throw new TypeError("Direct v5 session is missing its matching anchored bootstrap receipt.");
    }
    if (snapshot.role === "initiator") {
      if (status !== "active" || confirmationAppendDigest !== null) {
        throw new TypeError("Invalid Direct v5 initiator activation state.");
      }
    } else {
      requireBase64(confirmationAppendDigest, 48);
      if (status !== "active" && status !== "awaitingConfirmationPublication") {
        throw new TypeError("Invalid Direct v5 responder activation state.");
      }
    }
    if (hasRouting) {
      if (status !== "active") throw new TypeError("Direct v5 routes require an active session.");
      validateRouting(entry.routes, { requirePristine: !operational, allowRenewedLeases: true });
    }
    if (hasPeerLeaseDigest !== ((entry.routes?.peerSendRoute.routeRevision ?? 0) > 0)) {
      throw new TypeError("Direct v5 peer route revision must match its authenticated control history.");
    }
    if (hasPeerLeaseDigest) requireBase64(entry.peerLeaseControlDigest, 48);
    if (hasMaintenance) {
      if (!hasRouting) throw new TypeError("Direct v5 route maintenance requires installed routes.");
      validateRouteLeaseMaintenance(entry.routeLeaseMaintenance, entry.routes);
    }
    if (hasObservedSerial) {
      const serial = entry.observedReceiveLeaseSerial;
      const local = entry.routes?.localReceiveRoute;
      if (!local || !operational || local.committedSequence === 0 || !Number.isSafeInteger(serial) || serial < 1 ||
          serial > local.route.lease.renewalSequence) {
        throw new TypeError("Invalid Direct v5 observed receive lease revision.");
      }
    }
    if (hasRecovery || hasInstalledRecovery || hasAbandonments) {
      if (!hasRouting) throw new TypeError("Direct v5 recovery requires an installed route pair.");
      validateRecovery(entry);
    }
    if (entry.installedRouteRecovery?.replacementRequired && (hasMaintenance || hasObservedSerial)) {
      throw new TypeError("Direct v5 expired replacement lineage retains live lease state.");
    }
    if (operational) {
      if (!hasRouting) throw new TypeError("Direct v5 delivery requires installed routes.");
      validateDelivery(entry);
    }
    addEntryRouteHandles(routeHandles, entry);
  }
}

function validateRecovery({ installedRouteRecovery, routeRecovery, routeRecoveryAbandonments, routes, snapshot, delivery }) {
  if (installedRouteRecovery !== undefined) {
    const fields = ["generation", "invitationDigest", "pairDigest", "retiredRouteIDs"];
    if (Object.hasOwn(installedRouteRecovery, "evidence")) fields.push("evidence");
    if (Object.hasOwn(installedRouteRecovery, "replacementRequired")) fields.push("replacementRequired");
    requireFields(installedRouteRecovery, fields, "installed route recovery");
    if (!Number.isSafeInteger(installedRouteRecovery.generation) || installedRouteRecovery.generation < 1 ||
        !Array.isArray(installedRouteRecovery.retiredRouteIDs) ||
        installedRouteRecovery.retiredRouteIDs.length !== installedRouteRecovery.generation * 2) {
      throw new TypeError("Invalid installed Direct v5 recovery generation.");
    }
    requireBase64(installedRouteRecovery.invitationDigest, 48);
    requireBase64(installedRouteRecovery.pairDigest, 48);
    for (const routeID of installedRouteRecovery.retiredRouteIDs) validateRecoveryRouteID(routeID);
    if (fields.includes("evidence")) validateCompletedRecoveryEvidence(installedRouteRecovery.evidence);
    if (fields.includes("replacementRequired") && (installedRouteRecovery.replacementRequired !== true ||
        !installedRouteRecovery.evidence?.peerReadyReceiptWire || routes.localReceiveRoute.route.lease.renewalSequence !== 0 ||
        routes.peerSendRoute.routeRevision !== 0)) {
      throw new TypeError("Invalid Direct v5 expired replacement lineage.");
    }
  }
  if (routeRecoveryAbandonments !== undefined) {
    validateRecoveryAbandonments(routeRecoveryAbandonments, routeRecovery, installedRouteRecovery);
  }
  if (routeRecovery === undefined) return;
  const fields = ["generation", "author", "invitationWire", "invitationDigest", "freshRouteIDs", "localCheckpoint", "intent",
    "localGrant", "grantPublished", "candidate", "readyPublished"];
  const continuing = Object.hasOwn(routeRecovery, "continuation");
  if (continuing) fields.push("continuation");
  requireFields(routeRecovery, fields, "route recovery");
  if (!Number.isSafeInteger(routeRecovery.generation) ||
      routeRecovery.generation !== (installedRouteRecovery?.generation ?? 0) + 1 ||
      !["local", "peer"].includes(routeRecovery.author) ||
      typeof routeRecovery.grantPublished !== "boolean" || typeof routeRecovery.readyPublished !== "boolean") {
    throw new TypeError("Invalid staged Direct v5 recovery generation or phase.");
  }
  requireDeliveryBytes(routeRecovery.invitationWire, 1, maximumDirectV5RecoveryWireBytes);
  requireBase64(routeRecovery.invitationDigest, 48);
  const { freshRouteIDs, localCheckpoint, intent, localGrant, candidate, grantPublished, readyPublished } = routeRecovery;
  if (!Array.isArray(freshRouteIDs) || freshRouteIDs.length !== 2) throw new TypeError("Invalid Direct v5 fresh recovery routes.");
  for (const routeID of freshRouteIDs) validateRecoveryRouteID(routeID);
  if (canonicalJson(localCheckpoint) !== canonicalJson(delivery?.receipts?.latestInbound ?? null) ||
      (localCheckpoint === null) !== (snapshot.receiveCounter === 0)) {
    throw new TypeError("Direct v5 recovery requires a committed inbound envelope checkpoint.");
  }
  if ((localGrant !== null && intent === null) || (grantPublished && localGrant === null) ||
      (candidate !== null && (localGrant === null || (!grantPublished && !continuing))) ||
      (readyPublished && candidate?.readyAppend == null) || (continuing && candidate === null)) {
    throw new TypeError("Invalid Direct v5 route recovery phase sequence.");
  }
  if (intent !== null) {
    requireFields(intent, ["submission", "clientCapabilities", "payloadKey"], "recovery receive route intent");
    const { request, renewCapability } = validateOpaqueRouteCreateSubmissionShapeV2(intent.submission);
    const clientCapabilities = validateOpaqueRouteClientCapabilityMaterialV2(intent.clientCapabilities);
    const payloadKey = validateOpaqueRoutePayloadKeyV2(intent.payloadKey);
    const oldIDs = [routes.localReceiveRoute.route.routeID.rawValue, routes.peerSendRoute.routeID.rawValue];
    if (request.routeID.rawValue !== clientCapabilities.routeID.rawValue ||
        renewCapability.rawValue !== clientCapabilities.renewCapability.rawValue ||
        oldIDs.includes(request.routeID.rawValue) ||
        request.routeID.rawValue !== freshRouteIDs[snapshot.role === "initiator" ? 0 : 1].rawValue ||
        new Set([...Object.values(clientCapabilities), payloadKey].map(({ rawValue }) => rawValue)).size !== 6) {
      throw new TypeError("Invalid Direct v5 recovery receive route intent binding.");
    }
  }
  if (localGrant !== null) {
    requireFields(localGrant, ["wire", "append", "route"], "anchored recovery grant");
    requireDeliveryBytes(localGrant.wire, 1, maximumDirectV5RecoveryWireBytes);
    const append = validateAppendRendezvousTransportV2Request(localGrant.append);
    const route = validateOpaqueReceiveRouteV2(localGrant.route);
    if (append.frame.sequence !== 1 || route.routeID.rawValue !== intent.clientCapabilities.routeID.rawValue ||
        canonicalJson(route.lease) !== canonicalJson(intent.submission.request.lease) ||
        route.status !== "active") {
      throw new TypeError("Invalid Direct v5 anchored recovery grant.");
    }
  }
  if (candidate !== null) {
    requireFields(candidate, ["peerGrantWire", "pairDigest", "readyWire", "readyAppend"], "recovery candidate");
    requireDeliveryBytes(candidate.peerGrantWire, 1, maximumDirectV5RecoveryWireBytes);
    requireDeliveryBytes(candidate.readyWire, 1, maximumDirectV5RecoveryWireBytes);
    requireBase64(candidate.pairDigest, 48);
    if (candidate.readyAppend === null ? !continuing :
      validateAppendRendezvousTransportV2Request(candidate.readyAppend).frame.sequence !== 2) {
      throw new TypeError("Invalid Direct v5 recovery readiness sequence.");
    }
  }
  if (continuing) {
    const { continuation } = routeRecovery;
    const fields = ["peerReadyWire", "localReadyReceiptWire", "peerReadyReceiptWire"];
    if (Object.hasOwn(continuation, "replacementRequired")) fields.push("replacementRequired");
    requireFields(continuation, fields, "recovery continuation proof");
    if (fields.includes("replacementRequired") && continuation.replacementRequired !== true) {
      throw new TypeError("Invalid Direct v5 expired replacement proof.");
    }
    validateOptionalRecoveryWire(continuation.peerReadyWire);
    validateOptionalRecoveryWire(continuation.localReadyReceiptWire);
    validateOptionalRecoveryWire(continuation.peerReadyReceiptWire);
    if ((continuation.peerReadyWire === null) !== (continuation.localReadyReceiptWire === null) ||
        (continuation.peerReadyReceiptWire !== null && continuation.localReadyReceiptWire === null)) {
      throw new TypeError("Direct v5 recovery continuation requires a receipt for the saved peer Ready.");
    }
  }
}

function validateRecoveryAbandonments(records, pending, installed) {
  const nextGeneration = (installed?.generation ?? 0) + 1;
  if (!Array.isArray(records) || records.length === 0 || records.length > maximumDirectV5RecoveryAbandonments) {
    throw new TypeError("Invalid Direct v5 recovery abandonment capacity.");
  }
  const digests = new Set([pending?.invitationDigest, installed?.invitationDigest]);
  let minimumGeneration = 1;
  for (const record of records) {
    requireFields(record, ["generation", "invitationDigest", "freshRouteIDs", "localWire"], "recovery abandonment");
    const { generation, invitationDigest, freshRouteIDs, localWire } = record;
    if (!Number.isSafeInteger(generation) || generation < minimumGeneration || generation > nextGeneration ||
        digests.has(invitationDigest) || !Array.isArray(freshRouteIDs) || freshRouteIDs.length !== 2) {
      throw new TypeError("Invalid anchored Direct v5 recovery abandonment.");
    }
    requireBase64(invitationDigest, 48);
    digests.add(invitationDigest);
    minimumGeneration = generation;
    for (const routeID of freshRouteIDs) validateRecoveryRouteID(routeID);
    validateOptionalRecoveryWire(localWire);
  }
}

function validateCompletedRecoveryEvidence(evidence) {
  requireFields(evidence, ["author", "invitationWire", "initiatorGrantWire", "responderGrantWire", "localReadyWire", "peerReadyWire",
    "localReadyReceiptWire", "peerReadyReceiptWire"], "installed recovery evidence");
  if (!["local", "peer"].includes(evidence.author) || evidence.localReadyWire === evidence.peerReadyWire) {
    throw new TypeError("Invalid Direct v5 installed recovery evidence.");
  }
  for (const field of ["invitationWire", "initiatorGrantWire", "responderGrantWire", "localReadyWire", "peerReadyWire"]) {
    requireDeliveryBytes(evidence[field], 1, maximumDirectV5RecoveryWireBytes);
  }
  validateOptionalRecoveryWire(evidence.localReadyReceiptWire);
  validateOptionalRecoveryWire(evidence.peerReadyReceiptWire);
  if (evidence.peerReadyReceiptWire !== null && evidence.localReadyReceiptWire === null) {
    throw new TypeError("Direct v5 installed recovery receipt proof is incomplete.");
  }
}

function validateOptionalRecoveryWire(wire) {
  if (wire !== null) requireDeliveryBytes(wire, 1, maximumDirectV5RecoveryWireBytes);
}

function validateRouting(routes, { requirePristine = true, allowRenewedLeases = false } = {}) {
  requireFields(routes, ["localReceiveRoute", "peerSendRoute"], "route pair");
  const local = routes.localReceiveRoute;
  requireFields(local, localRouteFields, "local receive route");
  const route = validateOpaqueReceiveRouteV2(local.route);
  const authorities = validateOpaqueRouteClientCapabilityMaterialV2(local.clientCapabilities);
  const payloadKey = validateOpaqueRoutePayloadKeyV2(local.payloadKey);
  const peer = validateOpaqueSendRouteV2(routes.peerSendRoute);
  const secretsAndHandles = [
    ...Object.values(authorities).map(({ rawValue }) => rawValue), payloadKey.rawValue,
    peer.routeID.rawValue, peer.sendCapability.rawValue, peer.payloadKey.rawValue
  ];
  if (route.routeID.rawValue !== authorities.routeID.rawValue ||
      route.status !== "active" || peer.state !== "active" ||
      (!allowRenewedLeases && (route.lease.renewalSequence !== 0 || peer.routeRevision !== 0)) ||
      canonicalJson(local.relay) !== canonicalJson(peer.relay) ||
      new Set(secretsAndHandles).size !== secretsAndHandles.length) {
    throw new TypeError("Direct v5 requires distinct fresh receive and send routes on one relay.");
  }
  if (requirePristine && (local.committedCursor !== null || local.committedSequence !== 0 ||
      local.committedRecordDigest !== initialReceiveDigest || local.gapState !== null ||
      canonicalJson(local.reassembler) !== initialReassembler)) {
    throw new TypeError("Direct v5 initial receive route cursor must be pristine.");
  }
  if (!requirePristine) {
    const reassembler = validateOpaqueRoutePacketReassemblerStateV2(local.reassembler, { routeID: route.routeID });
    const cursor = local.committedCursor === null ? null : validateOpaqueRouteCursorV2(local.committedCursor);
    if (reassembler.maximumBufferedBytes > noctweavePairwiseOpaqueRoutesV2.maximumPersistedReassemblerBufferedBytes ||
        reassembler.pendingBundles.some(({ routeRevision }) => routeRevision !== directV5PacketEpoch) ||
        reassembler.completedBundles.some(({ routeRevision }) => routeRevision !== directV5PacketEpoch) ||
        !Number.isSafeInteger(local.committedSequence) || local.committedSequence < 0 ||
        (cursor === null && (local.committedSequence !== 0 || local.committedRecordDigest !== initialReceiveDigest))) {
      throw new TypeError("Invalid Direct v5 receive route checkpoint.");
    }
    requireDeliveryBytes(local.committedRecordDigest, 32, 32);
    if (local.gapState !== null) validateOpaqueRouteGapStateV2(local.gapState);
  }
}

function validateRouteLeaseMaintenance(maintenance, { localReceiveRoute: local, peerSendRoute: peer }) {
  if (maintenance?.kind === "publish") {
    requireFields(maintenance, ["kind", "bundle", "nextPacketIndex"], "route lease publication");
    if (local.route.lease.renewalSequence === 0) throw new TypeError("Direct v5 route lease publication requires a renewed lease.");
    validatePendingBundle(maintenance, peer);
    return;
  }
  requireFields(maintenance, ["kind", "request"], "route lease renewal");
  const { request } = validateOpaqueRouteRenewSubmissionShapeV2({
    request: maintenance.request,
    renewCapability: local.clientCapabilities.renewCapability
  });
  const { lease } = local.route;
  const authorizedAt = Date.parse(request.authorizedAt);
  if (maintenance.kind !== "renew" || request.routeID.rawValue !== local.route.routeID.rawValue ||
      request.renewalSequence !== lease.renewalSequence + 1 ||
      request.previousTransitionDigest !== local.route.lastTransitionDigest ||
      authorizedAt < Date.parse(lease.lastRenewedAt) || authorizedAt >= Date.parse(lease.expiresAt) ||
      Date.parse(request.newExpiry) <= Date.parse(lease.expiresAt) ||
      Date.parse(request.newExpiry) - authorizedAt !== directV5RouteLeaseDurationMs) {
    throw new TypeError("Direct v5 pending renewal does not match its installed lease.");
  }
}

function validateDelivery({ snapshot, routes, delivery, installedRouteRecovery }) {
  const fields = ["pending", "sent", "inbox"];
  if (Object.hasOwn(delivery ?? {}, "acknowledgedThrough")) fields.push("acknowledgedThrough");
  if (Object.hasOwn(delivery ?? {}, "receipts")) fields.push("receipts");
  if (Object.hasOwn(delivery ?? {}, "routeReplay")) fields.push("routeReplay");
  if (Object.hasOwn(delivery ?? {}, "attachmentUpload")) fields.push("attachmentUpload");
  requireFields(delivery, fields, "delivery state");
  const replacementRequired = installedRouteRecovery?.replacementRequired === true;
  if (replacementRequired && (delivery.routeReplay !== undefined || (delivery.receipts &&
      (delivery.receipts.publication !== null || delivery.receipts.publishedThrough !== null)))) {
    throw new TypeError("Direct v5 expired replacement lineage retains active packet state.");
  }
  const acknowledged = delivery.acknowledgedThrough === undefined ? 0 : delivery.acknowledgedThrough;
  if (!Array.isArray(delivery.sent) || delivery.sent.length > maximumDirectV5SendReceipts ||
      !Array.isArray(delivery.inbox) || delivery.inbox.length > maximumDirectV5InboxEvents ||
      !Number.isSafeInteger(acknowledged) || acknowledged < 0 || acknowledged > snapshot.receiveCounter ||
      snapshot.sendCounter !== delivery.sent.length + (delivery.pending === null ? 0 : 1) ||
      snapshot.receiveCounter - acknowledged !== delivery.inbox.length) {
    throw new TypeError("Direct v5 delivery history does not match its counters.");
  }
  const sentIDs = new Set();
  for (const [counter, receipt] of delivery.sent.entries()) {
    requireFields(receipt, sentReceiptFields(receipt), "sent receipt");
    validateSentReceipt(receipt, counter, sentIDs);
  }
  if (delivery.pending !== null) {
    const pending = delivery.pending;
    requireFields(pending, [...sentReceiptFields(pending), "bundle", "nextPacketIndex"], "pending send");
    validateSentReceipt(pending, delivery.sent.length, sentIDs);
    if (!replacementRequired) validatePendingBundle(pending, routes.peerSendRoute);
    else if (pending.bundle !== null || pending.nextPacketIndex !== 0 || pending.envelopeDigest === undefined) {
      throw new TypeError("Direct v5 expired replacement lineage requires an exact unpacketized send.");
    }
  }
  if (Object.hasOwn(delivery, "attachmentUpload")) {
    const upload = delivery.attachmentUpload;
    const { metadata } = validateDirectV5AttachmentUpload(upload, directV5AttachmentBinding(snapshot));
    if (delivery.pending !== null || sentIDs.has(upload.transactionId) ||
        metadata.byteCount > maximumBrowserDirectV5AttachmentSendBytes) {
      throw new TypeError("Invalid Direct v5 pending attachment upload.");
    }
  }
  for (const [counter, event] of delivery.inbox.entries()) {
    const fields = ["counter", "wireDigest", "payload"];
    if (event?.kind === "attachment") fields.push("kind");
    requireFields(event, fields, "received event");
    requireBase64(event.wireDigest, 48);
    if (event.kind === "attachment") {
      requireDeliveryBytes(event.payload, 1, directV5AttachmentLimits.maximumDescriptorBytes);
      decodeStoredDirectV5Attachment(event.payload);
    } else requireDeliveryBytes(event.payload, 1, maximumDirectV5PayloadBytes);
    if (event.counter !== acknowledged + counter) throw new TypeError("Direct v5 inbox counter is invalid.");
  }
  validateReceipts(delivery, snapshot, routes.peerSendRoute);
  validateRouteReplay(delivery, snapshot, routes.peerSendRoute);
}

function sentReceiptFields(receipt) {
  const fields = ["messageId", "payloadDigest", "counter"];
  if (Object.hasOwn(receipt, "envelopeDigest")) fields.push("envelopeDigest");
  if (Object.hasOwn(receipt, "attachmentExpiresAt")) fields.push("attachmentExpiresAt", "attachmentBlobId");
  return fields;
}

function validateSentReceipt(receipt, counter, sentIDs) {
  requireBase64(receipt.payloadDigest, 48);
  if (Object.hasOwn(receipt, "envelopeDigest")) requireBase64(receipt.envelopeDigest, 48);
  if (Object.hasOwn(receipt, "attachmentExpiresAt")) {
    requireCanonicalTimestamp(receipt.attachmentExpiresAt, "Direct v5 attachment expiry");
    if (receipt.envelopeDigest === undefined || !canonicalUUID(receipt.attachmentBlobId)) {
      throw new TypeError("Direct v5 attachment send requires its blob ID and envelope digest.");
    }
  }
  if (!canonicalUUID(receipt.messageId) || sentIDs.has(receipt.messageId) || receipt.counter !== counter) {
    throw new TypeError("Invalid Direct v5 send receipt.");
  }
  sentIDs.add(receipt.messageId);
}

function validateReceipts(delivery, snapshot, peerRoute) {
  const receipts = Object.hasOwn(delivery, "receipts") ? delivery.receipts : emptyDirectV5Receipts();
  requireFields(receipts, ["unconfirmed", "confirmedThrough", "latestInbound", "publishedThrough", "publication"], "receipts");
  const { unconfirmed, confirmedThrough, latestInbound, publishedThrough, publication } = receipts;
  if ((confirmedThrough !== null && (!validReceiptCounter(confirmedThrough) || !delivery.sent[confirmedThrough]?.envelopeDigest)) ||
      !Array.isArray(unconfirmed) || unconfirmed.length > maximumDirectV5UnconfirmedEnvelopes) {
    throw new TypeError("Invalid Direct v5 peer receipt history.");
  }
  const outstanding = delivery.sent.slice((confirmedThrough ?? -1) + 1).filter(({ envelopeDigest }) => envelopeDigest !== undefined);
  if (delivery.pending?.envelopeDigest !== undefined) outstanding.push(delivery.pending);
  if (outstanding.length !== unconfirmed.length) throw new TypeError("Direct v5 unconfirmed envelopes do not match sent history.");
  for (const [index, record] of unconfirmed.entries()) {
    requireFields(record, ["counter", "wire"], "unconfirmed envelope");
    requireDeliveryBytes(record.wire, 1, 32_768);
    if (record.counter !== outstanding[index].counter) throw new TypeError("Invalid Direct v5 unconfirmed envelope counter.");
  }
  if (latestInbound === null) {
    if (publishedThrough !== null || publication !== null) throw new TypeError("Missing Direct v5 inbound receipt checkpoint.");
    return;
  }
  requireFields(latestInbound, ["counter", "envelopeDigest"], "inbound receipt checkpoint");
  requireBase64(latestInbound.envelopeDigest, 48);
  if (!validReceiptCounter(latestInbound.counter) || latestInbound.counter + 1 !== snapshot.receiveCounter ||
      (delivery.inbox.length > 0 && delivery.inbox.at(-1).wireDigest !== latestInbound.envelopeDigest) ||
      (publishedThrough !== null && (!validReceiptCounter(publishedThrough) || publishedThrough > latestInbound.counter))) {
    throw new TypeError("Invalid Direct v5 inbound receipt checkpoint.");
  }
  if (publication !== null) {
    requireFields(publication, ["counter", "bundle", "nextPacketIndex"], "receipt publication");
    if (!validReceiptCounter(publication.counter) || publication.counter > latestInbound.counter ||
        (publishedThrough !== null && publication.counter <= publishedThrough)) {
      throw new TypeError("Invalid Direct v5 receipt publication counter.");
    }
    validatePendingBundle(publication, peerRoute, maximumDirectV5ReceiptPackets);
  }
}

function validReceiptCounter(counter) {
  return Number.isSafeInteger(counter) && counter >= 0 && counter < Number.MAX_SAFE_INTEGER;
}

function validateRouteReplay(delivery, snapshot, peerRoute) {
  if (delivery.routeReplay === undefined) return;
  const { routeReplay, receipts } = delivery;
  requireFields(routeReplay, ["nextCounter", "publication"], "recovery replay checkpoint");
  const first = (receipts?.confirmedThrough ?? -1) + 1;
  if (receipts?.unconfirmed.length !== snapshot.sendCounter - first ||
      !validReceiptCounter(routeReplay.nextCounter) || routeReplay.nextCounter < first ||
      routeReplay.nextCounter >= snapshot.sendCounter ||
      receipts.unconfirmed.some(({ counter }, index) => counter !== first + index)) {
    throw new TypeError("Direct v5 recovery replay requires an exact retained envelope suffix.");
  }
  if (routeReplay.publication !== null) {
    requireFields(routeReplay.publication, ["bundle", "nextPacketIndex"], "recovery replay publication");
    validatePendingBundle(routeReplay.publication, peerRoute);
  }
}

function validatePendingBundle({ bundle, nextPacketIndex }, route, maximumPackets = 128) {
  requireFields(bundle, ["bundleID", "bundleDigest", "routeRevision", "paddingBucket", "packets"], "pending packet bundle");
  validateOpaqueRouteBundleIdV2(bundle.bundleID);
  requireDeliveryBytes(bundle.bundleDigest, 32, 32);
  if (!Array.isArray(bundle.packets) || bundle.packets.length < 1 || bundle.packets.length > maximumPackets ||
      bundle.routeRevision !== directV5PacketEpoch || bundle.paddingBucket !== route.policy.paddingBucket ||
      !Number.isSafeInteger(nextPacketIndex) || nextPacketIndex < 0 || nextPacketIndex >= bundle.packets.length) {
    throw new TypeError("Invalid Direct v5 pending packet checkpoint.");
  }
  const packetIDs = new Set();
  for (const raw of bundle.packets) {
    const packet = validateOpaqueRoutePacketShapeV2(raw);
    if (packet.routeID.rawValue !== route.routeID.rawValue || packetIDs.has(packet.packetID.rawValue)) {
      throw new TypeError("Invalid Direct v5 pending packet route or identifier.");
    }
    packetIDs.add(packet.packetID.rawValue);
  }
}

function requireUsableInitialRouting({ localReceiveRoute: local, peerSendRoute: peer }, at) {
  if (Date.parse(local.route.lease.issuedAt) > at || Date.parse(local.route.lease.expiresAt) <= at ||
      Date.parse(peer.validFrom) > at || Date.parse(peer.expiresAt) <= at) {
    throw new Error("Direct v5 route pair is not within its active lease.");
  }
}

function addEntryRouteHandles(handles, entry) {
  if (entry.routes) addUniqueRouteHandles(handles, entry.routes);
  for (const { rawValue } of entry.installedRouteRecovery?.retiredRouteIDs ?? []) addUniqueRouteHandle(handles, rawValue);
  for (const { rawValue } of entry.routeRecovery?.freshRouteIDs ?? []) addUniqueRouteHandle(handles, rawValue);
  for (const record of entry.routeRecoveryAbandonments ?? []) {
    for (const { rawValue } of record.freshRouteIDs) addUniqueRouteHandle(handles, rawValue);
  }
}

function addUniqueRouteHandles(handles, routes) {
  addUniqueRouteHandle(handles, routes.localReceiveRoute.route.routeID.rawValue);
  addUniqueRouteHandle(handles, routes.peerSendRoute.routeID.rawValue);
}

function addUniqueRouteHandle(handles, handle) {
  if (handles.has(handle)) throw new Error("Direct v5 route handle was already used.");
  handles.add(handle);
}

function validateRecoveryRouteID(routeID) {
  requireFields(routeID, ["rawValue"], "recovery route ID");
  requireDeliveryBytes(routeID.rawValue, 32, 32);
  if (routeID.rawValue === initialReceiveDigest) throw new TypeError("Invalid Direct v5 recovery route ID.");
}

function legacyRouteHandles(persona) {
  const handles = new Set();
  const add = (route) => {
    const handle = route?.routeID?.rawValue;
    if (typeof handle === "string") handles.add(handle);
  };
  for (const relationship of persona.relationships ?? []) {
    for (const local of relationship.localReceiveRoutes ?? []) add(local.route);
    for (const advertised of relationship.localAdvertisedRoutes?.routes ?? []) add(advertised);
    for (const peer of relationship.peerIdentity?.sendRoutes?.routes ?? []) add(peer);
  }
  for (const pairing of persona.pendingPairings ?? []) {
    add(pairing.participant?.localReceiveRoute?.route);
    for (const peer of pairing.peerIntroduction?.receiveRoutes?.routes ?? []) add(peer);
  }
  return handles;
}

function validateSnapshot(snapshot, initial) {
  requireFields(snapshot, stateFields, "session snapshot");
  if (snapshot.version !== 5 || snapshot.profile !== directV5BootstrapProfile || snapshot.generation !== directV5BootstrapGeneration ||
      (snapshot.role !== "initiator" && snapshot.role !== "responder") ||
      !canonicalUUID(snapshot.relationshipId) || !canonicalUUID(snapshot.conversationId) ||
      snapshot.relationshipId === snapshot.conversationId ||
      snapshot.initiatorEndpointKey === snapshot.responderEndpointKey ||
      snapshot.sendChain === snapshot.receiveChain ||
      !Number.isSafeInteger(snapshot.sendCounter) || !Number.isSafeInteger(snapshot.receiveCounter) ||
      snapshot.sendCounter < 0 || snapshot.receiveCounter < 0 ||
      (initial && (snapshot.sendCounter !== 0 || snapshot.receiveCounter !== 0))) {
    throw new TypeError("Invalid Direct v5 session snapshot.");
  }
  for (const [field, length] of Object.entries(binaryFields)) requireBase64(snapshot[field], length);
}

function canonicalStateText(state) {
  const bytes = canonicalJsonBytes(state);
  try {
    return decoder.decode(bytes);
  } finally {
    bytes.fill(0);
  }
}

function canonicalUUID(value) {
  return typeof value === "string" && value.length === 36 && uuidPattern.test(value);
}

function requireBase64(value, length) {
  // Every stored digest, key and chain length is a multiple of three.
  if (typeof value !== "string" || value.length !== length * 4 / 3 || !/^[A-Za-z0-9+/]+$/u.test(value)) {
    throw new TypeError("Invalid Direct v5 messaging state Base64 field.");
  }
}

export function decodeDeliveryBytes(value) {
  return Uint8Array.from(atob(value), (octet) => octet.charCodeAt(0));
}

export function decodeStoredDirectV5Attachment(value) {
  const wire = decodeDeliveryBytes(value);
  try {
    return decodeDirectV5AttachmentDescriptor(wire);
  } finally {
    wire.fill(0);
  }
}

function requireDeliveryBytes(value, minimum, maximum) {
  if (typeof value !== "string" || value.length === 0 || value.length > 4 * Math.ceil(maximum / 3)) {
    throw new TypeError("Invalid Direct v5 delivery byte encoding.");
  }
  const bytes = decodeDeliveryBytes(value);
  try {
    if (bytes.byteLength < minimum || bytes.byteLength > maximum || base64(bytes) !== value) {
      throw new TypeError("Invalid Direct v5 delivery byte encoding.");
    }
  } finally {
    bytes.fill(0);
  }
}
function encodeDigest(value) {
  if (!(value instanceof Uint8Array) || value.byteLength !== 48) {
    throw new TypeError("Invalid Direct v5 routing completion digest.");
  }
  return base64(value);
}

function requireFields(value, fields, label) {
  if (!value || typeof value !== "object" || Array.isArray(value) ||
      Object.keys(value).length !== fields.length || fields.some((field) => !Object.hasOwn(value, field))) {
    throw new TypeError(`Invalid Direct v5 ${label} fields.`);
  }
}
