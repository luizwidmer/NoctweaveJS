import { directV5BootstrapGeneration, directV5BootstrapProfile } from "../src/crypto/direct-v5-bootstrap.js";
import { base64, canonicalJsonBytes } from "../src/crypto/swift-canonical.js";
import { parseExactJSON } from "../src/strict-json.js";

const maximumEntries = 256;
const maximumLegacyIdentifiers = 8_192;
const maximumConfirmationBytes = 1_024;
const digestLength = 48;
const authorityKeyLength = 2_592;
const uuidPattern = /^[0-9A-F]{8}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{12}$/u;
const decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });
const reservationFields = ["invitationDigest", "relationshipId", "conversationId", "role",
  "initiatorAuthorityDigest", "responderAuthorityDigest"];

export function emptyDirectV5BootstrapJournal() {
  return { version: 1, legacyIdentifiers: [], entries: [] };
}

export function validateDirectV5BootstrapJournal(journal) {
  requireFields(journal, ["version", "legacyIdentifiers", "entries"], "journal");
  if (journal.version !== 1 || !Array.isArray(journal.entries) || journal.entries.length > maximumEntries ||
      !Array.isArray(journal.legacyIdentifiers) || journal.legacyIdentifiers.length > maximumLegacyIdentifiers) {
    throw new TypeError("Invalid Direct v5 journal version or capacity.");
  }
  const identifiers = new Set();
  const authorities = new Set();
  const invitations = new Set();
  for (const [index, identifier] of journal.legacyIdentifiers.entries()) {
    requireUUID(identifier);
    if (index > 0 && identifier <= journal.legacyIdentifiers[index - 1]) {
      throw new TypeError("Invalid Direct v5 journal legacy identifier order.");
    }
    identifiers.add(identifier);
  }
  for (const entry of journal.entries) {
    requireFields(entry, ["reservation", "receipt"], "journal entry");
    const reservation = entry.reservation;
    validateReservation(reservation);
    if (entry.receipt !== null) validateReceipt(entry.receipt, reservation.role);
    if (invitations.has(reservation.invitationDigest) ||
        identifiers.has(reservation.relationshipId) || identifiers.has(reservation.conversationId) ||
        authorities.has(reservation.initiatorAuthorityDigest) || authorities.has(reservation.responderAuthorityDigest)) {
      throw new TypeError("Direct v5 journal contains conflicting reservations.");
    }
    invitations.add(reservation.invitationDigest);
    identifiers.add(reservation.relationshipId);
    identifiers.add(reservation.conversationId);
    authorities.add(reservation.initiatorAuthorityDigest);
    authorities.add(reservation.responderAuthorityDigest);
  }
  return journal;
}

export function preserveDirectV5LegacyIdentifiers(journal, persona) {
  if (!Array.isArray(persona?.relationships) || !Array.isArray(persona.pendingPairings)) {
    throw new TypeError("Direct v5 journal requires the persisted browser persona.");
  }
  const identifiers = new Set(journal.legacyIdentifiers);
  for (const relationship of persona.relationships) {
    identifiers.add(normalizedLegacyIdentifier(relationship?.relationshipID));
  }
  for (const pairing of persona.pendingPairings) {
    if (pairing?.relationshipID !== null) identifiers.add(normalizedLegacyIdentifier(pairing?.relationshipID));
  }
  if (identifiers.size > maximumLegacyIdentifiers) {
    throw new Error("Direct v5 journal legacy identifier capacity is exhausted.");
  }
  for (const { reservation } of journal.entries) requireFreshIdentifiers(reservation, identifiers);
  if (identifiers.size === journal.legacyIdentifiers.length) return false;
  journal.legacyIdentifiers = [...identifiers].sort();
  return true;
}

export async function directV5JournalReservation(context, role, crypto) {
  requireFields(context, ["invitationDigest", "relationshipId", "conversationId", "initiatorAuthorityKey",
    "responderAuthorityKey"], "reservation context");
  const reservation = {
    invitationDigest: base64(requireBytes(context.invitationDigest, digestLength, "invitation digest")),
    relationshipId: requireUUID(context.relationshipId),
    conversationId: requireUUID(context.conversationId),
    role
  };
  const [initiator, responder] = await Promise.all([
    crypto.subtle.digest("SHA-384", requireBytes(context.initiatorAuthorityKey, authorityKeyLength, "initiator authority key")),
    crypto.subtle.digest("SHA-384", requireBytes(context.responderAuthorityKey, authorityKeyLength, "responder authority key"))
  ]);
  return validateReservation({
    ...reservation,
    initiatorAuthorityDigest: base64(new Uint8Array(initiator)),
    responderAuthorityDigest: base64(new Uint8Array(responder))
  });
}

export function reserveDirectV5Bootstrap(journal, reservation) {
  requireFreshIdentifiers(reservation, new Set(journal.legacyIdentifiers));
  const existing = journal.entries.find(({ reservation: prior }) =>
    prior.invitationDigest === reservation.invitationDigest ||
    [prior.relationshipId, prior.conversationId].includes(reservation.relationshipId) ||
    [prior.relationshipId, prior.conversationId].includes(reservation.conversationId) ||
    [prior.initiatorAuthorityDigest, prior.responderAuthorityDigest].includes(reservation.initiatorAuthorityDigest) ||
    [prior.initiatorAuthorityDigest, prior.responderAuthorityDigest].includes(reservation.responderAuthorityDigest)
  );
  if (existing) {
    throw new Error(sameReservation(existing.reservation, reservation)
      ? "Direct v5 invitation is already reserved."
      : "Direct v5 reservation conflicts with a previous invitation, identifier or authority.");
  }
  if (journal.entries.length >= maximumEntries) {
    throw new Error("Direct v5 journal reservation capacity is exhausted.");
  }
  journal.entries.push({ reservation, receipt: null });
}

export function directV5JournalReceipt(result, confirmation) {
  const binding = {
    invitationDigest: base64(requireBytes(result?.invitationDigest, digestLength, "result invitation digest")),
    relationshipId: requireUUID(result?.relationshipId),
    conversationId: requireUUID(result?.conversationId),
    role: result?.role
  };
  if (confirmation !== null && (!(confirmation instanceof Uint8Array) ||
      confirmation.byteLength === 0 || confirmation.byteLength > maximumConfirmationBytes)) {
    throw new TypeError("Invalid Direct v5 responder confirmation bytes.");
  }
  const receipt = {
    transcriptHash: base64(requireBytes(result?.transcriptHash, digestLength, "transcript hash")),
    generation: result?.generation,
    profile: result?.profile,
    outboundConfirmation: confirmation === null ? null : base64(confirmation)
  };
  validateReceipt(receipt, binding.role);
  return { binding, receipt };
}

export function recordDirectV5Bootstrap(journal, reservation, { binding, receipt }) {
  requireFreshIdentifiers(reservation, new Set(journal.legacyIdentifiers));
  const entry = journal.entries.find(({ reservation: prior }) => prior.invitationDigest === binding.invitationDigest);
  if (!entry) throw new Error("Direct v5 reservation is missing.");
  if (!sameReservation(entry.reservation, reservation) ||
      Object.keys(binding).some((field) => binding[field] !== reservation[field])) {
    throw new Error("Direct v5 result conflicts with the reserved invitation context.");
  }
  if (entry.receipt !== null) {
    if (Object.keys(receipt).some((field) => receipt[field] !== entry.receipt[field])) {
      throw new Error("Direct v5 result conflicts with the recorded receipt.");
    }
    return false;
  }
  entry.receipt = receipt;
  return true;
}

function validateReservation(reservation) {
  requireFields(reservation, reservationFields, "reservation");
  requireBase64(reservation.invitationDigest, digestLength);
  requireBase64(reservation.initiatorAuthorityDigest, digestLength);
  requireBase64(reservation.responderAuthorityDigest, digestLength);
  requireUUID(reservation.relationshipId);
  requireUUID(reservation.conversationId);
  if ((reservation.role !== "initiator" && reservation.role !== "responder") ||
      reservation.relationshipId === reservation.conversationId ||
      reservation.initiatorAuthorityDigest === reservation.responderAuthorityDigest) {
    throw new TypeError("Direct v5 reservation requires a role and distinct IDs and authorities.");
  }
  return reservation;
}

function validateReceipt(receipt, role) {
  requireFields(receipt, ["transcriptHash", "generation", "profile", "outboundConfirmation"], "receipt");
  requireBase64(receipt.transcriptHash, digestLength);
  if (receipt.generation !== directV5BootstrapGeneration || receipt.profile !== directV5BootstrapProfile) {
    throw new TypeError("Direct v5 receipt has an invalid generation or profile.");
  }
  if (role === "initiator" && receipt.outboundConfirmation === null) return;
  if (role !== "responder") throw new TypeError("Direct v5 receipt has an invalid role or confirmation.");
  const bytes = requireBase64(receipt.outboundConfirmation, undefined, maximumConfirmationBytes);
  const frame = parseExactJSON(decoder.decode(bytes));
  requireFields(frame, ["type", "version", "transcriptHash", "tag"], "confirmation");
  requireBase64(frame.tag, digestLength);
  if (frame.type !== "nw.direct-v5.confirm" || frame.version !== 5 ||
      frame.transcriptHash !== receipt.transcriptHash ||
      base64(canonicalJsonBytes(frame)) !== receipt.outboundConfirmation) {
    throw new TypeError("Direct v5 receipt has an invalid or noncanonical confirmation.");
  }
}

function sameReservation(left, right) {
  return reservationFields.every((field) => left[field] === right[field]);
}

function requireFreshIdentifiers(reservation, legacyIdentifiers) {
  if (legacyIdentifiers.has(reservation.relationshipId) || legacyIdentifiers.has(reservation.conversationId)) {
    throw new Error("Direct v5 reservation matches a legacy relationship or conversation identifier.");
  }
}

function normalizedLegacyIdentifier(value) {
  if (typeof value !== "string") throw new TypeError("Invalid legacy relationship identifier.");
  return requireUUID(value.toUpperCase());
}

function requireUUID(value) {
  if (typeof value !== "string" || value.length !== 36 || !uuidPattern.test(value)) {
    throw new TypeError("Direct v5 journal identifiers must be uppercase UUIDs.");
  }
  return value;
}

function requireBytes(value, size, field) {
  if (!(value instanceof Uint8Array) || value.byteLength !== size) {
    throw new TypeError(`Invalid Direct v5 journal ${field}.`);
  }
  return value;
}

function requireBase64(value, length, maximum = length) {
  if (typeof value !== "string" || value.length === 0 || value.length > 4 * Math.ceil(maximum / 3)) {
    throw new TypeError("Invalid Direct v5 journal Base64 field.");
  }
  const bytes = Uint8Array.from(atob(value), (character) => character.charCodeAt(0));
  if ((length !== undefined && bytes.byteLength !== length) || bytes.byteLength > maximum || base64(bytes) !== value) {
    throw new TypeError("Invalid Direct v5 journal Base64 field.");
  }
  return bytes;
}

function requireFields(value, fields, label) {
  if (!value || typeof value !== "object" || Array.isArray(value) ||
      Object.keys(value).length !== fields.length || fields.some((field) => !Object.hasOwn(value, field))) {
    throw new TypeError(`Invalid Direct v5 ${label} fields.`);
  }
}
