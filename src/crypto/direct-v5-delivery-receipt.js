import { concatBytes, equalBytes, requireBase64, requireExactRecord, requireInteger } from "../private-v2.js";
import { parseExactJSON } from "../strict-json.js";
import { directV5DeliveryReceiptAccess, directV5DeliveryReceiptType } from "./direct-v5-message-session.js";
import { base64, canonicalJsonBytes } from "./swift-canonical.js";

const prefix = new TextEncoder().encode(`\0${directV5DeliveryReceiptType}\0`);
const decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });
const bodyFields = ["type", "version", "profile", "generation", "relationshipId", "conversationId", "transcriptHash",
  "sender", "counter", "envelopeDigest"];

export function isDirectV5DeliveryReceipt(wire) {
  return wire instanceof Uint8Array && equalBytes(wire.subarray(0, prefix.length), prefix);
}

export function sealDirectV5DeliveryReceipt({ checkpoint, session }) {
  const access = directV5DeliveryReceiptAccess(session);
  const { counter, envelopeDigest } = validateCheckpoint(checkpoint);
  const body = {
    type: directV5DeliveryReceiptType, ...access.fields, sender: access.role, counter, envelopeDigest
  };
  return concatBytes(prefix, canonicalJsonBytes({ body, endpointSignature: base64(access.sign(body)) }));
}

export function openDirectV5DeliveryReceipt({ wire, session }) {
  if (!isDirectV5DeliveryReceipt(wire) || wire.byteLength > 8_192) throw new Error("Invalid Direct v5 delivery receipt.");
  const encoded = wire.subarray(prefix.length);
  const receipt = parseExactJSON(decoder.decode(encoded), { maximumDepth: 3, canonicalNumbers: true });
  requireExactRecord(receipt, ["body", "endpointSignature"], [], "Direct v5 delivery receipt");
  const { body } = receipt;
  requireExactRecord(body, bodyFields, [], "Direct v5 delivery receipt body");
  const checkpoint = validateCheckpoint(body);
  const signature = requireBase64(receipt.endpointSignature, 4_627, "Direct v5 delivery receipt signature");
  if (!equalBytes(encoded, canonicalJsonBytes(receipt)) || !directV5DeliveryReceiptAccess(session).verify(body, signature)) {
    throw new Error("Invalid Direct v5 delivery receipt signature or binding.");
  }
  return checkpoint;
}

function validateCheckpoint({ counter, envelopeDigest }) {
  requireInteger(counter, "Direct v5 delivery receipt counter", 0, Number.MAX_SAFE_INTEGER - 1);
  requireBase64(envelopeDigest, 48, "Direct v5 delivery receipt envelope digest");
  return { counter, envelopeDigest };
}
