import { noctweaveOpaqueRoutesV2 } from "../opaque-route-v2.js";
import { createOpaqueSendRouteV2, validateOpaqueSendRouteV2 } from "../pairwise-opaque-route-v2.js";
import { concatBytes, equalBytes, requireBase64, requireExactRecord, requireInteger } from "../private-v2.js";
import { parseExactJSON } from "../strict-json.js";
import { directV5LeaseControlAccess, directV5RouteLeaseControlType } from "./direct-v5-message-session.js";
import { base64, canonicalJson, canonicalJsonBytes, swiftISODate } from "./swift-canonical.js";

const prefix = new TextEncoder().encode(`\0${directV5RouteLeaseControlType}\0`);
const decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });
const duration = 86_400;
const maximumWireBytes = 8_192;
const bodyFields = [
  "type", "version", "profile", "generation", "relationshipId", "conversationId", "transcriptHash",
  "sender", "routeID", "previousRouteDigest", "renewalSequence", "renewedAt"
];

export function isDirectV5RouteLeaseControl(wire) {
  return wire instanceof Uint8Array && equalBytes(wire.subarray(0, prefix.length), prefix);
}

/** Signs lease metadata for transmission within the established encrypted delivery route. */
export async function createDirectV5RouteLeaseControl({ session, localRoute, renewedRoute }) {
  const access = directV5LeaseControlAccess(session);
  const { route: old, relay, clientCapabilities, payloadKey } = localRoute;
  const prior = old.lease;
  const next = renewedRoute.lease;
  const renewedAt = Date.parse(next.lastRenewedAt) / 1_000;
  if (old.status !== "active" || renewedRoute.status !== "active" || renewedRoute.routeID.rawValue !== old.routeID.rawValue ||
      next.renewalSequence !== prior.renewalSequence + 1 || !Number.isSafeInteger(next.renewalSequence) ||
      next.issuedAt !== prior.issuedAt || canonicalJson(next.policy) !== canonicalJson(prior.policy) ||
      !Number.isSafeInteger(renewedAt) || renewedAt < 0 || renewedAt >= Number.MAX_SAFE_INTEGER ||
      renewedAt * 1_000 < Date.parse(prior.lastRenewedAt) || renewedAt * 1_000 >= Date.parse(prior.expiresAt) ||
      Date.parse(next.expiresAt) <= Date.parse(prior.expiresAt) ||
      Date.parse(next.expiresAt) !== (renewedAt + duration) * 1_000) {
    throw new Error("Invalid Direct v5 route lease transition.");
  }
  const crypto = access.crypto;
  const projection = { crypto, relay, clientCapabilities, payloadKey };
  const previousRoute = await createOpaqueSendRouteV2({ ...projection, route: old });
  await createOpaqueSendRouteV2({ ...projection, route: renewedRoute });
  const previousRouteDigest = await digest(crypto, previousRoute);
  const body = {
    type: directV5RouteLeaseControlType, ...access.fields, sender: access.role, routeID: previousRoute.routeID,
    previousRouteDigest, renewalSequence: next.renewalSequence, renewedAt
  };
  return concatBytes(prefix, canonicalJsonBytes({ body, endpointSignature: base64(access.sign(body)) }));
}

export async function acceptDirectV5RouteLeaseControl({ wire, session, peerRoute, lastControlDigest }) {
  if (!isDirectV5RouteLeaseControl(wire) || wire.byteLength > maximumWireBytes) {
    throw new Error("Invalid Direct v5 route lease control.");
  }
  const access = directV5LeaseControlAccess(session);
  const encoded = wire.subarray(prefix.length);
  const control = parseExactJSON(decoder.decode(encoded), { maximumDepth: 4, canonicalNumbers: true });
  requireExactRecord(control, ["body", "endpointSignature"], [], "Direct v5 lease control");
  const { body } = control;
  requireExactRecord(body, bodyFields, [], "Direct v5 lease control body");
  requireExactRecord(body.routeID, ["rawValue"], [], "Direct v5 lease control route ID");
  const signature = requireBase64(control.endpointSignature, 4_627, "Direct v5 lease control signature");
  requireBase64(body.previousRouteDigest, 48, "Direct v5 previous route digest");
  const serial = requireInteger(body.renewalSequence, "Direct v5 lease serial", 1, Number.MAX_SAFE_INTEGER);
  const renewedAt = requireInteger(body.renewedAt, "Direct v5 lease authorized time", 0, Number.MAX_SAFE_INTEGER - 1) * 1_000;
  if (!equalBytes(encoded, canonicalJsonBytes(control)) || body.routeID.rawValue !== peerRoute.routeID.rawValue ||
      !access.verify(body, signature)) {
    throw new Error("Invalid Direct v5 route lease control signature or binding.");
  }
  const previousExpiry = Date.parse(peerRoute.expiresAt);
  const expiry = renewedAt + duration * 1_000;
  if (renewedAt < Date.parse(peerRoute.validFrom) ||
      renewedAt > Date.now() + noctweaveOpaqueRoutesV2.maximumAuthorizationClockSkewSeconds * 1_000) {
    throw new Error("Invalid Direct v5 route lease transition time.");
  }
  if (serial < peerRoute.routeRevision && expiry < previousExpiry) return { route: peerRoute, digest: lastControlDigest };
  const bodyDigest = await digest(access.crypto, body);
  access.assertActive();
  if (serial === peerRoute.routeRevision && expiry === previousExpiry && bodyDigest === lastControlDigest) {
    return { route: peerRoute, digest: lastControlDigest };
  }
  if (serial !== peerRoute.routeRevision + 1 || renewedAt >= previousExpiry || expiry <= previousExpiry ||
      await digest(access.crypto, peerRoute) !== body.previousRouteDigest) {
    throw new Error("Invalid Direct v5 route lease transition or fork.");
  }
  access.assertActive();
  const route = validateOpaqueSendRouteV2({ ...peerRoute, routeRevision: serial, expiresAt: swiftISODate(new Date(expiry)) });
  return { route, digest: bodyDigest };
}

async function digest(crypto, value) {
  const encoded = canonicalJsonBytes(value);
  try {
    return base64(await crypto.sha384(encoded));
  } finally {
    encoded.fill(0);
  }
}
