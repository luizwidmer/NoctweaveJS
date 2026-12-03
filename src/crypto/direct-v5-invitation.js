import { equalBytes, requireBase64, requireExactRecord, requireInteger } from "../private-v2.js";
import { parseExactJSON } from "../strict-json.js";
import { directV5BootstrapProfile } from "./direct-v5-bootstrap.js";
import { base64, canonicalJsonBytes, swiftUUID } from "./swift-canonical.js";
import { WebCryptoPrimitives } from "./webcrypto.js";

const INVITATION_TYPE = "nw.direct-v5.invitation";
const VERSION = 5;
const NONCE_BYTES = 32;
const DIGEST_BYTES = 48;
const AUTHORITY_KEY_BYTES = 2592;
const MAX_INVITATION_BYTES = 1024;
const MAX_LIFETIME_SECONDS = 600;
const FIELDS = [
  "type", "version", "profile", "nonce", "relationshipId", "conversationId",
  "initiatorAuthorityDigest", "responderAuthorityDigest", "issuedAt", "expiresAt"
];
const UUID = /^[0-9A-F]{8}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{12}$/;
const decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

/** An invitation commitment for verification against an independently authenticated digest. */
export class DirectV5Invitation {
  static async create({
    initiatorAuthorityKey, responderAuthorityKey, issuedAt, expiresAt, webcrypto = new WebCryptoPrimitives()
  }) {
    requireLifetime(issuedAt, expiresAt);
    const [initiator, responder] = snapshotAuthorityKeys(initiatorAuthorityKey, responderAuthorityKey);
    const relationshipId = swiftUUID();
    const conversationId = swiftUUID();
    requireDistinctIDs(relationshipId, conversationId);
    const nonce = base64(requireBytes(webcrypto.randomBytes(NONCE_BYTES), NONCE_BYTES, "invitation nonce"));
    const [initiatorDigest, responderDigest] = await Promise.all([sha384(webcrypto, initiator), sha384(webcrypto, responder)]);
    const bytes = canonicalJsonBytes({
      type: INVITATION_TYPE, version: VERSION, profile: directV5BootstrapProfile,
      nonce, relationshipId, conversationId, issuedAt, expiresAt,
      initiatorAuthorityDigest: base64(initiatorDigest), responderAuthorityDigest: base64(responderDigest)
    });
    requireWireBytes(bytes);
    return { bytes, digest: await sha384(webcrypto, bytes) };
  }

  static async authenticate(input) {
    return (await this.authenticateWithExpiry(input)).context;
  }

  static async authenticateWithExpiry({
    bytes, expectedDigest, initiatorAuthorityKey, responderAuthorityKey, now, webcrypto = new WebCryptoPrimitives()
  }) {
    const wire = new Uint8Array(requireWireBytes(bytes));
    const expected = new Uint8Array(requireBytes(expectedDigest, DIGEST_BYTES, "authenticated invitation digest"));
    const [initiator, responder] = snapshotAuthorityKeys(initiatorAuthorityKey, responderAuthorityKey);
    requireInteger(now, "Direct v5 invitation verification time", 0, Number.MAX_SAFE_INTEGER);
    const invitationDigest = await sha384(webcrypto, wire);
    if (!equalBytes(invitationDigest, expected)) {
      throw new TypeError("Direct v5 invitation does not match the authenticated digest.");
    }

    const invitation = parseExactJSON(decoder.decode(wire), { maximumDepth: 2, canonicalNumbers: true });
    requireExactRecord(invitation, FIELDS, [], "Direct v5 invitation");
    if (!equalBytes(wire, canonicalJsonBytes(invitation))) {
      throw new TypeError("Direct v5 invitation must use exact NCJ-1 encoding.");
    }
    if (invitation.type !== INVITATION_TYPE || invitation.version !== VERSION || invitation.profile !== directV5BootstrapProfile) {
      throw new TypeError("Direct v5 invitation type, version, or profile is invalid.");
    }
    const { relationshipId, conversationId, issuedAt, expiresAt } = invitation;
    requireDistinctIDs(relationshipId, conversationId);
    requireLifetime(issuedAt, expiresAt);
    if (now < issuedAt || now >= expiresAt) {
      throw new TypeError("Direct v5 invitation is outside its validity window.");
    }
    requireBase64(invitation.nonce, NONCE_BYTES, "Direct v5 invitation nonce");
    const initiatorCommitment = requireBase64(invitation.initiatorAuthorityDigest, DIGEST_BYTES, "Direct v5 initiator authority digest");
    const responderCommitment = requireBase64(invitation.responderAuthorityDigest, DIGEST_BYTES, "Direct v5 responder authority digest");
    const [initiatorDigest, responderDigest] = await Promise.all([sha384(webcrypto, initiator), sha384(webcrypto, responder)]);
    if (!equalBytes(initiatorDigest, initiatorCommitment) || !equalBytes(responderDigest, responderCommitment)) {
      throw new TypeError("Direct v5 invitation authority keys do not match their ordered commitments.");
    }
    return {
      expiresAt,
      context: { invitationDigest, relationshipId, conversationId, initiatorAuthorityKey: initiator, responderAuthorityKey: responder }
    };
  }
}

function requireLifetime(issuedAt, expiresAt) {
  requireInteger(issuedAt, "Direct v5 invitation issuance", 0, Number.MAX_SAFE_INTEGER);
  requireInteger(expiresAt, "Direct v5 invitation expiry", 0, Number.MAX_SAFE_INTEGER);
  if (expiresAt <= issuedAt || expiresAt - issuedAt > MAX_LIFETIME_SECONDS) {
    throw new TypeError("Direct v5 invitation lifetime must be from 1 to 600 seconds.");
  }
}

function requireDistinctIDs(relationshipId, conversationId) {
  if ([relationshipId, conversationId].some((id) => typeof id !== "string" || id.length !== 36 || !UUID.test(id)) ||
      relationshipId === conversationId) {
    throw new TypeError("Direct v5 invitation relationship and conversation IDs must be distinct uppercase UUIDs.");
  }
}

function snapshotAuthorityKeys(initiatorAuthorityKey, responderAuthorityKey) {
  const initiator = new Uint8Array(requireBytes(initiatorAuthorityKey, AUTHORITY_KEY_BYTES, "initiator authority key"));
  const responder = new Uint8Array(requireBytes(responderAuthorityKey, AUTHORITY_KEY_BYTES, "responder authority key"));
  if (equalBytes(initiator, responder)) throw new TypeError("Direct v5 invitation authority keys must be distinct.");
  return [initiator, responder];
}

function requireWireBytes(value) {
  if (!(value instanceof Uint8Array) || value.byteLength === 0 || value.byteLength > MAX_INVITATION_BYTES) {
    throw new TypeError("Direct v5 invitation has an invalid encoding or size.");
  }
  return value;
}

function requireBytes(value, length, label) {
  if (!(value instanceof Uint8Array) || value.byteLength !== length) {
    throw new TypeError(`Direct v5 ${label} must be ${length} bytes.`);
  }
  return value;
}

async function sha384(webcrypto, bytes) {
  return requireBytes(await webcrypto.sha384(bytes), DIGEST_BYTES, "SHA-384 digest");
}
