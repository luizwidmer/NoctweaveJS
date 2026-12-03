import { equalBytes, requireBase64, requireExactRecord, requireNonzeroFixedBase64 } from "../private-v2.js";
import { parseExactJSON } from "../strict-json.js";
import { DirectV5Invitation } from "./direct-v5-invitation.js";
import { base64, canonicalJsonBytes } from "./swift-canonical.js";
import { WebCryptoPrimitives } from "./webcrypto.js";

const TYPE = "nw.direct-v5.relay-enrollment";
const VERSION = 5;
const FIELDS = ["type", "version", "invitation", "carrierSecret"];
const SECRET_BYTES = 32;
const DIGEST_BYTES = 48;
const AUTHORITY_KEY_BYTES = 2592;
const MAX_INVITATION_BYTES = 1024;
const MAX_ENROLLMENT_BYTES = 2048;
const decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

/** Private enrollment material for out-of-band exchange and independent digest verification. */
export class DirectV5RelayEnrollment {
  static async create({
    initiatorAuthorityKey, responderAuthorityKey, issuedAt, expiresAt, webcrypto = new WebCryptoPrimitives()
  }) {
    // Invitation creation snapshots both authority keys before any asynchronous work.
    let invitation;
    try {
      ({ bytes: invitation } = await DirectV5Invitation.create({
        initiatorAuthorityKey, responderAuthorityKey, issuedAt, expiresAt, webcrypto
      }));
    } catch {
      throw new TypeError("Direct v5 relay enrollment could not create an invitation.");
    }
    requireWireBytes(invitation, MAX_INVITATION_BYTES, "invitation");

    let random;
    try {
      random = webcrypto.randomBytes(SECRET_BYTES);
    } catch {
      throw new TypeError("Direct v5 relay enrollment could not generate a carrier secret.");
    }
    const secret = snapshotBytes(random, SECRET_BYTES, "carrier secret");
    let bytes;
    try {
      if (!secret.some((octet) => octet !== 0)) {
        throw new TypeError("Direct v5 relay enrollment carrier secret must be nonzero.");
      }
      bytes = canonicalJsonBytes({
        type: TYPE, version: VERSION, invitation: base64(invitation), carrierSecret: base64(secret)
      });
      requireWireBytes(bytes, MAX_ENROLLMENT_BYTES, "artifact");
      return { bytes, digest: await sha384(webcrypto, bytes) };
    } catch (error) {
      bytes?.fill(0);
      throw error;
    } finally {
      secret.fill(0);
    }
  }

  static async authenticate({
    bytes, expectedDigest, initiatorAuthorityKey, responderAuthorityKey, now, webcrypto = new WebCryptoPrimitives()
  }) {
    const expected = snapshotBytes(expectedDigest, DIGEST_BYTES, "authenticated digest");
    const initiator = snapshotBytes(initiatorAuthorityKey, AUTHORITY_KEY_BYTES, "initiator authority key");
    const responder = snapshotBytes(responderAuthorityKey, AUTHORITY_KEY_BYTES, "responder authority key");
    const wire = new Uint8Array(requireWireBytes(bytes, MAX_ENROLLMENT_BYTES, "artifact"));
    try {
      if (!equalBytes(await sha384(webcrypto, wire), expected)) {
        throw new TypeError("Direct v5 relay enrollment does not match the authenticated digest.");
      }
      const artifact = decodeArtifact(wire);
      const invitation = requireWireBytes(
        requireBase64(artifact.invitation, undefined, "Direct v5 relay enrollment invitation"),
        MAX_INVITATION_BYTES,
        "invitation"
      );
      const invitationDigest = await sha384(webcrypto, invitation);
      let verified;
      try {
        verified = await DirectV5Invitation.authenticateWithExpiry({
          bytes: invitation, expectedDigest: invitationDigest, initiatorAuthorityKey: initiator,
          responderAuthorityKey: responder, now, webcrypto
        });
      } catch {
        throw new TypeError("Direct v5 relay enrollment invitation is invalid, expired, or uses different authority keys.");
      }
      const carrierSecret = requireNonzeroFixedBase64(
        artifact.carrierSecret, SECRET_BYTES, "Direct v5 relay enrollment carrier secret"
      );
      return { invitation, invitationDigest, carrierSecret, context: verified.context, expiresAt: verified.expiresAt };
    } finally {
      wire.fill(0);
    }
  }
}

function decodeArtifact(wire) {
  let artifact;
  try {
    artifact = parseExactJSON(decoder.decode(wire), { maximumDepth: 2, canonicalNumbers: true });
  } catch {
    throw new TypeError("Direct v5 relay enrollment must use exact NCJ-1 encoding.");
  }
  requireExactRecord(artifact, FIELDS, [], "Direct v5 relay enrollment");
  if (!equalBytes(wire, canonicalJsonBytes(artifact))) {
    throw new TypeError("Direct v5 relay enrollment must use exact NCJ-1 encoding.");
  }
  if (artifact.type !== TYPE || artifact.version !== VERSION) {
    throw new TypeError("Direct v5 relay enrollment type or version is invalid.");
  }
  return artifact;
}

function requireWireBytes(value, limit, label) {
  if (!(value instanceof Uint8Array) || value.byteLength === 0 || value.byteLength > limit) {
    throw new TypeError(`Direct v5 relay enrollment ${label} has an invalid encoding or size.`);
  }
  return value;
}

function snapshotBytes(value, length, label) {
  if (!(value instanceof Uint8Array) || value.byteLength !== length) {
    throw new TypeError(`Direct v5 relay enrollment ${label} must be ${length} bytes.`);
  }
  return new Uint8Array(value);
}

async function sha384(webcrypto, bytes) {
  try {
    return snapshotBytes(await webcrypto.sha384(bytes), DIGEST_BYTES, "SHA-384 digest");
  } catch {
    throw new TypeError("Direct v5 relay enrollment could not compute a SHA-384 digest.");
  }
}
