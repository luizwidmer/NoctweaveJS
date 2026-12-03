import {
  validateOpaqueRouteCommitResponseShapeV2,
  validateOpaqueRouteCommitSubmissionShapeV2,
  validateOpaqueRouteCreateSubmissionShapeV2,
  validateOpaqueRouteEnqueueResponseShapeV2,
  validateOpaqueRouteEnqueueSubmissionShapeV2,
  validateOpaqueRouteRenewSubmissionShapeV2,
  validateOpaqueRouteSyncResponseShapeV2,
  validateOpaqueRouteSyncSubmissionShapeV2,
  validateOpaqueRouteTeardownSubmissionShapeV2
} from "./opaque-route-relay-v2.js";
import { validateOpaqueReceiveRouteV2 } from "./opaque-route-v2.js";
import {
  validateAppendRendezvousTransportV2Request,
  validateDeleteRendezvousTransportV2Request,
  validateRegisterRendezvousTransportV2Request,
  validateRendezvousRelaySyncBatchV2,
  validateSyncRendezvousTransportV2Request
} from "./rendezvous-relay-v2.js";
import { validateProtocolModuleCapability } from "./architecture-v2.js";
import { normalizeRelayEndpoint } from "./endpoint.js";
import {
  validateNoctweaveNetHostFetchV2,
  validateNoctweaveNetHostObjectBody,
  validateNoctweaveNetHostPresenceV1,
  validateNoctweaveNetHostPutBody,
  validateNoctweaveNetHostReleaseBody,
  validateNoctweaveNetHostReleaseReceiptV1,
  validateNoctweaveNetHostingReceiptV2
} from "./noctweave-net-host-v1.js";
import {
  validateNoctwebDataAccountReceiptV2,
  validateNoctwebDataAccountRegisterRequestV2,
  validateNoctwebDataDatabaseCreateRequestV2,
  validateNoctwebDataDatabaseReceiptV2,
  validateNoctwebDataDeleteReceiptV2,
  validateNoctwebDataRecordDeleteRequestV2,
  validateNoctwebDataRecordGetRequestV2,
  validateNoctwebDataRecordListRequestV2,
  validateNoctwebDataRecordListV2,
  validateNoctwebDataRecordPutRequestV2,
  validateNoctwebDataRecordV2
} from "./noctweb-data-v2.js";
import {
  requireBase64,
  requireCanonicalTimestamp,
  requireExactRecord,
  requireInteger,
  requireNonzeroFixedBase64,
  requireRecord,
  timestampMilliseconds
} from "./private-v2.js";
import { canonicalJson, swiftUUID } from "./crypto/swift-canonical.js";
import {
  validateOpaqueRelaySyncBatchV1,
  validatePairingLobbyAcquireRequestV1,
  validatePairingLobbyLeaseV1,
  validatePairingLobbyListingsV1,
  validatePairingLobbyListRequestV1,
  validatePairingLobbyReleaseRequestV1,
  validateRealtimeRouteAppendReceiptV1,
  validateRealtimeRouteAppendRequestV1,
  validateRealtimeRouteCreatedV1,
  validateRealtimeRouteCreateRequestV1,
  validateRealtimeRouteSubscribeRequestV1,
  validateRealtimeRouteSubscriptionV1,
  validateRealtimeRouteSyncRequestV1,
  validateRealtimeRouteUnsubscribeRequestV1
} from "./realtime-relay-v1.js";

const encryptedAttachmentPayloadLimits = Object.freeze({
  nonceBytes: 12,
  tagBytes: 16,
  maximumEncodedBytes: 128 * 1_024,
  maximumChunkCount: 512
});
const mediaBlobLimits = Object.freeze({
  capabilityBytes: 32,
  idempotencyKeyBytes: 32,
  maximumChunkBytes: 512 * 1_024,
  maximumChunks: 256,
  minimumTTLSeconds: 60,
  maximumTTLSeconds: 604_800,
  defaultTTLSeconds: 86_400
});
const maximumMediaBlobExpiryClockSkewMilliseconds = 30_000;
const mlDsa87PublicKeyBytes = 2_592;
const mlDsa87SignatureBytes = 4_627;
const maximumFederationNodes = 10_000;

const relayErrorCodes = new Set([
  "authentication-required",
  "rate-limited",
  "invalid-request",
  "unavailable",
  "not-found",
  "conflict",
  "capacity",
  "internal-failure"
]);

const bindings = Object.freeze({
  health: Object.freeze({ module: "nw.core", version: 2, method: "health", body: null }),
  info: Object.freeze({ module: "nw.core", version: 2, method: "info", body: "relayInfo" }),
  createOpaqueRoute: Object.freeze({ module: "nw.opaque-route", version: 2, method: "create", body: "route" }),
  renewOpaqueRoute: Object.freeze({ module: "nw.opaque-route", version: 2, method: "renew", body: "route" }),
  teardownOpaqueRoute: Object.freeze({ module: "nw.opaque-route", version: 2, method: "teardown", body: "route" }),
  enqueueOpaqueRoute: Object.freeze({ module: "nw.opaque-route", version: 2, method: "append", body: "receipt" }),
  syncOpaqueRoute: Object.freeze({ module: "nw.opaque-route", version: 2, method: "sync", body: "batch" }),
  commitOpaqueRoute: Object.freeze({ module: "nw.opaque-route", version: 2, method: "commit", body: "commit" }),
  registerRendezvousTransportV2: Object.freeze({
    module: "nw.rendezvous-transport", version: 2, method: "register", body: null
  }),
  appendRendezvousTransportV2: Object.freeze({
    module: "nw.rendezvous-transport", version: 2, method: "append", body: null
  }),
  syncRendezvousTransportV2: Object.freeze({
    module: "nw.rendezvous-transport", version: 2, method: "sync", body: "batch"
  }),
  deleteRendezvousTransportV2: Object.freeze({
    module: "nw.rendezvous-transport", version: 2, method: "delete", body: null
  }),
  createRealtimeRouteV1: Object.freeze({
    module: "nw.realtime-route", version: 1, method: "create", body: "route"
  }),
  appendRealtimeRouteV1: Object.freeze({
    module: "nw.realtime-route", version: 1, method: "append", body: "receipt"
  }),
  subscribeRealtimeRouteV1: Object.freeze({
    module: "nw.realtime-route", version: 1, method: "subscribe", body: "subscription"
  }),
  syncRealtimeRouteV1: Object.freeze({
    module: "nw.realtime-route", version: 1, method: "sync", body: "batch"
  }),
  unsubscribeRealtimeRouteV1: Object.freeze({
    module: "nw.realtime-route", version: 1, method: "unsubscribe", body: null
  }),
  acquirePairingLobbyV1: Object.freeze({
    module: "nw.pairing-lobby", version: 1, method: "acquire", body: "listing"
  }),
  releasePairingLobbyV1: Object.freeze({
    module: "nw.pairing-lobby", version: 1, method: "release", body: null
  }),
  listPairingLobbyV1: Object.freeze({
    module: "nw.pairing-lobby", version: 1, method: "list", body: "listings"
  }),
  uploadAttachment: Object.freeze({ module: "nw.blobs", version: 1, method: "upload", body: "chunk" }),
  fetchAttachment: Object.freeze({ module: "nw.blobs", version: 1, method: "fetch", body: "chunk" }),
  createMediaBlob: Object.freeze({ module: "nw.media-blobs", version: 1, method: "create", body: "blob" }),
  uploadMediaBlob: Object.freeze({ module: "nw.media-blobs", version: 1, method: "upload", body: "chunk" }),
  fetchMediaBlob: Object.freeze({ module: "nw.media-blobs", version: 1, method: "fetch", body: "chunk" }),
  releaseMediaBlob: Object.freeze({ module: "nw.media-blobs", version: 1, method: "release", body: null }),
  registerFederationNode: Object.freeze({
    module: "nw.federation", version: 1, method: "register",
    body: Object.freeze(["nodes", "snapshot"])
  }),
  listFederationNodes: Object.freeze({
    module: "nw.federation", version: 1, method: "list",
    body: Object.freeze(["nodes", "snapshot"])
  }),
  putNetHostObject: Object.freeze({
    module: "nw.net-host", version: 1, method: "put", body: "receipt"
  }),
  getNetHostObject: Object.freeze({
    module: "nw.net-host", version: 1, method: "get", body: "object"
  }),
  hasNetHostObject: Object.freeze({
    module: "nw.net-host", version: 1, method: "has", body: "presence"
  }),
  releaseNetHostObject: Object.freeze({
    module: "nw.net-host", version: 1, method: "release", body: "release"
  }),
  createNoctwebDatabase: Object.freeze({
    module: "nw.noctweb-data", version: 2, method: "create", body: "database"
  }),
  registerNoctwebAccount: Object.freeze({
    module: "nw.noctweb-data", version: 2, method: "register", body: "account"
  }),
  putNoctwebRecord: Object.freeze({
    module: "nw.noctweb-data", version: 2, method: "put", body: "record"
  }),
  getNoctwebRecord: Object.freeze({
    module: "nw.noctweb-data", version: 2, method: "get", body: "record"
  }),
  listNoctwebRecords: Object.freeze({
    module: "nw.noctweb-data", version: 2, method: "list", body: "records"
  }),
  deleteNoctwebRecord: Object.freeze({
    module: "nw.noctweb-data", version: 2, method: "delete", body: "deletion"
  })
});

export const relayRequests = Object.freeze({
  health(authToken) { return makeRequest(bindings.health, {}, authToken); },
  info(authToken) { return makeRequest(bindings.info, {}, authToken); },
  createOpaqueRoute(request, authToken) {
    return makeRequest(bindings.createOpaqueRoute, validateOpaqueRouteCreateSubmissionShapeV2(request), authToken);
  },
  renewOpaqueRoute(request, authToken) {
    return makeRequest(bindings.renewOpaqueRoute, validateOpaqueRouteRenewSubmissionShapeV2(request), authToken);
  },
  teardownOpaqueRoute(request, authToken) {
    return makeRequest(bindings.teardownOpaqueRoute, validateOpaqueRouteTeardownSubmissionShapeV2(request), authToken);
  },
  enqueueOpaqueRoute(request, authToken) {
    return makeRequest(bindings.enqueueOpaqueRoute, validateOpaqueRouteEnqueueSubmissionShapeV2(request), authToken);
  },
  syncOpaqueRoute(request, authToken) {
    return makeRequest(bindings.syncOpaqueRoute, validateOpaqueRouteSyncSubmissionShapeV2(request), authToken);
  },
  commitOpaqueRoute(request, authToken) {
    return makeRequest(bindings.commitOpaqueRoute, validateOpaqueRouteCommitSubmissionShapeV2(request), authToken);
  },
  registerRendezvousTransportV2(request, authToken) {
    return makeRequest(
      bindings.registerRendezvousTransportV2,
      validateRegisterRendezvousTransportV2Request(request, { at: new Date() }),
      authToken
    );
  },
  appendRendezvousTransportV2(request, authToken) {
    return makeRequest(
      bindings.appendRendezvousTransportV2,
      validateAppendRendezvousTransportV2Request(request),
      authToken
    );
  },
  syncRendezvousTransportV2(request, authToken) {
    return makeRequest(
      bindings.syncRendezvousTransportV2,
      validateSyncRendezvousTransportV2Request(request),
      authToken
    );
  },
  deleteRendezvousTransportV2(request, authToken) {
    return makeRequest(
      bindings.deleteRendezvousTransportV2,
      validateDeleteRendezvousTransportV2Request(request),
      authToken
    );
  },
  createRealtimeRouteV1(request, authToken) {
    return makeRequest(bindings.createRealtimeRouteV1, {
      request: validateRealtimeRouteCreateRequestV1(request)
    }, authToken);
  },
  appendRealtimeRouteV1(request, authToken) {
    return makeRequest(bindings.appendRealtimeRouteV1, {
      request: validateRealtimeRouteAppendRequestV1(request)
    }, authToken);
  },
  subscribeRealtimeRouteV1(request, authToken) {
    return makeRequest(bindings.subscribeRealtimeRouteV1, {
      request: validateRealtimeRouteSubscribeRequestV1(request)
    }, authToken);
  },
  syncRealtimeRouteV1(request, authToken) {
    return makeRequest(bindings.syncRealtimeRouteV1, {
      request: validateRealtimeRouteSyncRequestV1(request)
    }, authToken);
  },
  unsubscribeRealtimeRouteV1(request, authToken) {
    return makeRequest(bindings.unsubscribeRealtimeRouteV1, {
      request: validateRealtimeRouteUnsubscribeRequestV1(request)
    }, authToken);
  },
  acquirePairingLobbyV1(request, authToken) {
    return makeRequest(bindings.acquirePairingLobbyV1, {
      request: validatePairingLobbyAcquireRequestV1(request)
    }, authToken);
  },
  releasePairingLobbyV1(request, authToken) {
    return makeRequest(bindings.releasePairingLobbyV1, {
      request: validatePairingLobbyReleaseRequestV1(request)
    }, authToken);
  },
  listPairingLobbyV1(request = {}, authToken) {
    return makeRequest(bindings.listPairingLobbyV1, {
      request: validatePairingLobbyListRequestV1(request)
    }, authToken);
  },
  uploadAttachment(request, authToken) {
    requireExactRecord(
      request,
      ["attachmentId", "chunkIndex", "payload", "idempotencyKey"],
      ["ttlSeconds"],
      "Attachment upload request"
    );
    return makeRequest(bindings.uploadAttachment, {
      attachmentId: request.attachmentId,
      chunkIndex: request.chunkIndex,
      payload: request.payload,
      ttlSeconds: request.ttlSeconds ?? null,
      idempotencyKey: request.idempotencyKey
    }, authToken);
  },
  fetchAttachment(request, authToken) {
    requireRecord(request, "Attachment retrieval request");
    return makeRequest(bindings.fetchAttachment, request, authToken);
  },
  createMediaBlob(request, authToken) {
    requireRecord(request, "Media blob create request");
    const { ttlSeconds = mediaBlobLimits.defaultTTLSeconds } = request;
    return makeRequest(bindings.createMediaBlob, { request: { ...request, ttlSeconds } }, authToken);
  },
  uploadMediaBlob(request, authToken) {
    requireRecord(request, "Media blob upload request");
    return makeRequest(bindings.uploadMediaBlob, { request: { ...request } }, authToken);
  },
  fetchMediaBlob(request, authToken) {
    requireRecord(request, "Media blob fetch request");
    return makeRequest(bindings.fetchMediaBlob, { request: { ...request } }, authToken);
  },
  releaseMediaBlob(request, authToken) {
    requireRecord(request, "Media blob release request");
    return makeRequest(bindings.releaseMediaBlob, { request: { ...request } }, authToken);
  },
  registerFederationNode(request, authToken) {
    return makeRequest(
      bindings.registerFederationNode,
      normalizeFederationNodeRegistrationRequest(request),
      authToken
    );
  },
  listFederationNodes(request = {}, authToken) {
    return makeRequest(
      bindings.listFederationNodes,
      normalizeListFederationNodesRequest(request),
      authToken
    );
  },
  putNetHostObject(request, authToken) {
    return makeRequest(bindings.putNetHostObject, validateNoctweaveNetHostPutBody(request), authToken);
  },
  getNetHostObject(request, authToken) {
    return makeRequest(
      bindings.getNetHostObject,
      validateNoctweaveNetHostObjectBody(request),
      authToken
    );
  },
  hasNetHostObject(request, authToken) {
    return makeRequest(
      bindings.hasNetHostObject,
      validateNoctweaveNetHostObjectBody(request),
      authToken
    );
  },
  releaseNetHostObject(request, authToken) {
    return makeRequest(
      bindings.releaseNetHostObject,
      validateNoctweaveNetHostReleaseBody(request),
      authToken
    );
  },
  createNoctwebDatabase(request, authToken) {
    return makeRequest(
      bindings.createNoctwebDatabase,
      { request: validateNoctwebDataDatabaseCreateRequestV2(request) },
      authToken
    );
  },
  registerNoctwebAccount(request, authToken) {
    return makeRequest(
      bindings.registerNoctwebAccount,
      { request: validateNoctwebDataAccountRegisterRequestV2(request) },
      authToken
    );
  },
  putNoctwebRecord(request) {
    return makeRequest(
      bindings.putNoctwebRecord,
      { request: validateNoctwebDataRecordPutRequestV2(request) }
    );
  },
  getNoctwebRecord(request) {
    return makeRequest(
      bindings.getNoctwebRecord,
      { request: validateNoctwebDataRecordGetRequestV2(request) }
    );
  },
  listNoctwebRecords(request) {
    return makeRequest(
      bindings.listNoctwebRecords,
      { request: validateNoctwebDataRecordListRequestV2(request) }
    );
  },
  deleteNoctwebRecord(request) {
    return makeRequest(
      bindings.deleteNoctwebRecord,
      { request: validateNoctwebDataRecordDeleteRequestV2(request) }
    );
  }
});

export function validateRelayRequestEnvelopeV2(value) {
  requireExactRecord(
    value,
    ["requestID", "module", "version", "method", "body", "authToken"],
    [],
    "Relay request"
  );
  if (!canonicalUUID(value.requestID)) throw new TypeError("Relay requestID is invalid.");
  const binding = currentBinding(value.module, value.version, value.method);
  validateAuthToken(value.authToken);
  requireRecord(value.body, "Relay request body");
  validateRequestBody(binding, value.body);
  return value;
}

export function validateRelayResponseEnvelopeV2(value, request) {
  validateRelayRequestEnvelopeV2(request);
  requireExactRecord(
    value,
    ["requestID", "module", "version", "method", "status", "body", "error"],
    [],
    "Relay response"
  );
  if (value.requestID !== request.requestID || value.module !== request.module ||
      value.version !== request.version || value.method !== request.method) {
    throw new Error("Relay response does not correlate to its request.");
  }
  const binding = currentBinding(value.module, value.version, value.method);
  if (value.status === "success") {
    if (value.error !== null) throw new TypeError("Successful relay response error must be null.");
    requireRecord(value.body, "Relay success body");
    const expected = binding.body === null
      ? []
      : Array.isArray(binding.body) ? binding.body : [binding.body];
    requireExactRecord(value.body, expected, [], "Relay success body");
    validateResponseBody(binding, value.body, request);
    return value.body;
  }
  if (value.status === "error") {
    if (value.body !== null) throw new TypeError("Error relay response body must be null.");
    requireExactRecord(value.error, ["code", "message", "retryable"], [], "Relay error");
    if (!relayErrorCodes.has(value.error.code) || typeof value.error.message !== "string" ||
        value.error.message.length === 0 || new TextEncoder().encode(value.error.message).byteLength > 512 ||
        typeof value.error.retryable !== "boolean") {
      throw new TypeError("Relay error body is invalid.");
    }
    const error = new Error("Relay rejected the request.");
    error.code = value.error.code;
    error.retryable = value.error.retryable;
    throw error;
  }
  throw new TypeError("Relay response status is invalid.");
}

function validateResponseBody(binding, body, request) {
  switch (`${binding.module}/${binding.method}`) {
  case "nw.core/health": break;
  case "nw.core/info": validateRelayInfoV2(body.relayInfo); break;
  case "nw.blobs/upload":
  case "nw.blobs/fetch": validateAttachmentChunkResponse(body.chunk, request.body); break;
  case "nw.media-blobs/create":
    validateMediaBlobCreatedResponse(body.blob, request.body.request);
    break;
  case "nw.media-blobs/upload":
  case "nw.media-blobs/fetch":
    validateMediaBlobChunkResponse(body.chunk, request.body.request);
    break;
  case "nw.media-blobs/release": break;
  case "nw.opaque-route/create":
  case "nw.opaque-route/renew":
  case "nw.opaque-route/teardown": validateOpaqueReceiveRouteV2(body.route); break;
  case "nw.opaque-route/append": validateOpaqueRouteEnqueueResponseShapeV2(body.receipt); break;
  case "nw.opaque-route/sync": validateOpaqueRouteSyncResponseShapeV2(body.batch); break;
  case "nw.opaque-route/commit": validateOpaqueRouteCommitResponseShapeV2(body.commit); break;
  case "nw.rendezvous-transport/register":
  case "nw.rendezvous-transport/append":
  case "nw.rendezvous-transport/delete": break;
  case "nw.rendezvous-transport/sync": validateRendezvousRelaySyncBatchV2(body.batch); break;
  case "nw.realtime-route/create":
    validateRealtimeRouteCreatedV1(body.route, request.body.request);
    break;
  case "nw.realtime-route/append":
    validateRealtimeRouteAppendReceiptV1(body.receipt, request.body.request);
    break;
  case "nw.realtime-route/subscribe":
    validateRealtimeRouteSubscriptionV1(body.subscription, request.body.request);
    break;
  case "nw.realtime-route/sync":
    validateOpaqueRelaySyncBatchV1(body.batch, request.body.request);
    break;
  case "nw.realtime-route/unsubscribe": break;
  case "nw.pairing-lobby/acquire":
    validatePairingLobbyLeaseV1(body.listing, request.body.request);
    break;
  case "nw.pairing-lobby/release": break;
  case "nw.pairing-lobby/list": validatePairingLobbyListingsV1(body.listings); break;
  case "nw.federation/register":
  case "nw.federation/list": validateFederationNodesResponse(body); break;
  case "nw.net-host/put":
    validateNoctweaveNetHostingReceiptV2(body.receipt, request.body.objectID);
    break;
  case "nw.net-host/get":
    validateNoctweaveNetHostFetchV2(body.object, request.body.objectID);
    break;
  case "nw.net-host/has":
    validateNoctweaveNetHostPresenceV1(body.presence, request.body.objectID);
    break;
  case "nw.net-host/release":
    validateNoctweaveNetHostReleaseReceiptV1(body.release, request.body.objectID);
    break;
  case "nw.noctweb-data/create":
    validateNoctwebDataDatabaseReceiptV2(body.database);
    if (body.database.databaseID !== request.body.request.databaseID) {
      throw new TypeError("Noctweb database receipt does not match its request.");
    }
    break;
  case "nw.noctweb-data/register":
    validateNoctwebDataAccountReceiptV2(body.account);
    if (body.account.databaseID !== request.body.request.databaseID ||
        body.account.accountID !== request.body.request.accountID) {
      throw new TypeError("Noctweb account receipt does not match its request.");
    }
    break;
  case "nw.noctweb-data/put":
    validateNoctwebDataRecordV2(body.record);
    if (body.record.databaseID !== request.body.request.databaseID ||
        body.record.collection !== request.body.request.collection ||
        body.record.recordID !== request.body.request.recordID ||
        body.record.ownerAccountID !== request.body.request.ownerAccountID ||
        body.record.payload !== request.body.request.payload ||
        body.record.revision !== request.body.request.expectedRevision + 1 ||
        body.record.provenance.actorKind !== request.body.request.authorization.actorKind ||
        body.record.provenance.actorID !== request.body.request.authorization.actorID ||
        body.record.provenance.authorizationNonce !== request.body.request.authorization.nonce ||
        body.record.provenance.authorizationExpiresAt !== request.body.request.authorization.expiresAt ||
        body.record.provenance.idempotencyKey !== request.body.request.idempotencyKey ||
        body.record.provenance.expectedRevision !== request.body.request.expectedRevision ||
        body.record.provenance.signature !== request.body.request.authorization.signature) {
      throw new TypeError("Noctweb record does not match its request.");
    }
    break;
  case "nw.noctweb-data/get": {
    validateNoctwebDataRecordV2(body.record);
    if (body.record.databaseID !== request.body.request.databaseID ||
        body.record.collection !== request.body.request.collection ||
        body.record.recordID !== request.body.request.recordID ||
        body.record.ownerAccountID !== request.body.request.ownerAccountID) {
      throw new TypeError("Noctweb record does not match its request.");
    }
    break;
  }
  case "nw.noctweb-data/list":
    validateNoctwebDataRecordListV2(body.records);
    {
    if (body.records.records.length > request.body.request.limit ||
        body.records.records.some((record) =>
      record.databaseID !== request.body.request.databaseID ||
      record.collection !== request.body.request.collection ||
      record.ownerAccountID !== request.body.request.ownerAccountID ||
      (request.body.request.afterRecordID !== undefined &&
        record.recordID <= request.body.request.afterRecordID))) {
      throw new TypeError("Noctweb record list escaped its requested collection.");
    }
    }
    break;
  case "nw.noctweb-data/delete":
    validateNoctwebDataDeleteReceiptV2(body.deletion);
    if (body.deletion.databaseID !== request.body.request.databaseID ||
        body.deletion.collection !== request.body.request.collection ||
        body.deletion.recordID !== request.body.request.recordID ||
        body.deletion.ownerAccountID !== request.body.request.ownerAccountID ||
        body.deletion.deletedRevision !== request.body.request.expectedRevision) {
      throw new TypeError("Noctweb deletion receipt does not match its request.");
    }
    break;
  default: throw new TypeError("Relay response binding has no body validator.");
  }
}

function validateRelayInfoV2(value) {
  requireExactRecord(
    value,
    [
      "kind",
      "federation",
      "temporalBucketSeconds",
      "temporalBucketScheduleSeconds",
      "attachmentDefaultTTLSeconds",
      "attachmentMaxTTLSeconds",
      "attachmentsEnabled",
      "attachmentStorageBackend",
      "hiddenRetrieval",
      "onionTransport",
      "mixnetTransport",
      "wakeSupport",
      "iceService",
      "relayName",
      "operatorNote",
      "softwareVersion",
      "protocolCapabilities",
      "requiresPassword",
      "tlsEnabled",
      "transport",
      "federationCoordinatorEndpoints",
      "coordinatorReportedRelayCount",
      "coordinatorRegistrationAuthRequired",
      "curatedStrictPolicyEnabled",
      "curatedCoordinatorQuorum",
      "curatedRequireSignedDirectory",
      "federationDirectoryPublicKey",
      "knownOpenPeers",
      "openFederationDiscovery",
      "relayIdentity",
      "advertisedAt"
    ],
    [],
    "Relay info"
  );
  if (![
    "standard",
    "passthrough",
    "host",
    "discovery",
    "bridge",
    "privateRelay",
    "coordinator"
  ].includes(value.kind)) {
    throw new TypeError("Relay kind is invalid.");
  }
  validateFederationDescriptor(value.federation);
  requireInteger(value.temporalBucketSeconds, "Relay temporal bucket", 0, 86_400);
  boundedRelayTimestamp(value.advertisedAt, "Relay advertisedAt");

  if (value.temporalBucketScheduleSeconds !== null) {
    validateCanonicalIntegerList(
      value.temporalBucketScheduleSeconds,
      "Relay temporal bucket schedule",
      1,
      16,
      1,
      86_400
    );
  }
  if (value.attachmentDefaultTTLSeconds !== null) {
    requireInteger(value.attachmentDefaultTTLSeconds, "Attachment default TTL", 60, 2_592_000);
  }
  if (value.attachmentMaxTTLSeconds !== null) {
    requireInteger(value.attachmentMaxTTLSeconds, "Attachment maximum TTL", 60, 2_592_000);
    if (value.attachmentDefaultTTLSeconds !== null &&
        value.attachmentMaxTTLSeconds < value.attachmentDefaultTTLSeconds) {
      throw new TypeError("Attachment maximum TTL must cover the default TTL.");
    }
  }
  validateOptionalBooleanFields(value, [
    "attachmentsEnabled",
    "requiresPassword",
    "tlsEnabled",
    "coordinatorRegistrationAuthRequired",
    "curatedStrictPolicyEnabled",
    "curatedRequireSignedDirectory"
  ]);
  for (const field of ["attachmentStorageBackend", "relayName", "operatorNote", "softwareVersion"]) {
    if (value[field] !== null) validateBoundedText(value[field], `Relay ${field}`, 1_024);
  }
  if (value.hiddenRetrieval !== null) validateHiddenRetrievalSupport(value.hiddenRetrieval);
  if (value.onionTransport !== null) validateOnionTransportSupport(value.onionTransport);
  if (value.mixnetTransport !== null) validateMixnetTransportSupport(value.mixnetTransport);
  if (value.wakeSupport !== null) validateWakeSupport(value.wakeSupport);
  if (value.iceService !== null) validateRelayICEServiceV1(value.iceService);
  if (value.protocolCapabilities !== null) {
    validateRelayCapabilityManifestV2(value.protocolCapabilities);
  }
  if (value.transport !== null && !["tcp", "http", "websocket"].includes(value.transport)) {
    throw new TypeError("Relay transport is invalid.");
  }
  if (value.federationCoordinatorEndpoints !== null) {
    validateEndpointList(value.federationCoordinatorEndpoints, "Federation coordinator endpoints", 16);
  }
  if (value.coordinatorReportedRelayCount !== null) {
    requireInteger(value.coordinatorReportedRelayCount, "Coordinator relay count", 0, 1_000_000);
  }
  if (value.curatedCoordinatorQuorum !== null) {
    requireInteger(value.curatedCoordinatorQuorum, "Curated coordinator quorum", 1, 16);
  }
  if (value.federationDirectoryPublicKey !== null) {
    requireBase64(
      value.federationDirectoryPublicKey,
      mlDsa87PublicKeyBytes,
      "Federation directory public key"
    );
  }
  if (value.knownOpenPeers !== null) {
    validateEndpointList(value.knownOpenPeers, "Known open peers", 128);
  }
  if (value.openFederationDiscovery !== null) {
    validateOpenFederationDiscoverySupport(value.openFederationDiscovery);
  }
  if (value.relayIdentity !== null) validateSignedRelayIdentityClaimV2(value.relayIdentity);
  return value;
}

function validateFederationDescriptor(value) {
  requireExactRecord(value, ["mode", "name", "description"], [], "Federation descriptor");
  if (!["solo", "manual", "curated", "open"].includes(value.mode)) {
    throw new TypeError("Federation mode is invalid.");
  }
  if (value.name !== null) validateBoundedText(value.name, "Federation name", 1_024);
  if (value.description !== null) {
    validateBoundedText(value.description, "Federation description", 1_024);
  }
}

function validateRelayCapabilityManifestV2(value) {
  requireExactRecord(value, ["architectureVersion", "modules"], [], "Relay capability manifest");
  if (value.architectureVersion !== 2 || !Array.isArray(value.modules) ||
      value.modules.length === 0 || value.modules.length > 64) {
    throw new TypeError("Relay capability manifest is outside its protocol bounds.");
  }
  const modules = value.modules.map(validateProtocolModuleCapability);
  const moduleNames = modules.map(({ module }) => module);
  if (moduleNames.some((module, index) => index > 0 && module <= moduleNames[index - 1]) ||
      !modules.some(({ module, versions }) => module === "nw.core" && versions.includes(2))) {
    throw new TypeError("Relay capability modules must be unique, sorted, and include nw.core v2.");
  }
}

function validateRelayICEServiceV1(value) {
  requireExactRecord(
    value,
    [
      "version",
      "urls",
      "credentialMode",
      "credentialLifetimeSeconds",
      "realm",
      "relayOnlySupported"
    ],
    [],
    "Relay ICE service"
  );
  if (value.version !== 1 || !Array.isArray(value.urls) ||
      value.urls.length === 0 || value.urls.length > 8) {
    throw new TypeError("Relay ICE service is outside its protocol bounds.");
  }
  const urls = value.urls.map(validateRelayICEURL);
  if (new Set(urls).size !== urls.length ||
      urls.some((url, index) => index > 0 && url <= urls[index - 1])) {
    throw new TypeError("Relay ICE URLs must be unique and sorted.");
  }
  if (!["none", "turn-rest"].includes(value.credentialMode)) {
    throw new TypeError("Relay ICE credential mode is invalid.");
  }
  validateBoolean(value.relayOnlySupported, "Relay ICE relay-only support");
  if (value.realm !== null) validateBoundedText(value.realm, "Relay ICE realm", 255);
  if (value.credentialMode === "none") {
    if (value.credentialLifetimeSeconds !== null) {
      throw new TypeError("Relay ICE credentials must be absent in none mode.");
    }
    return;
  }
  if (!urls.some((url) => url.startsWith("turn:") || url.startsWith("turns:")) ||
      value.realm === null) {
    throw new TypeError("TURN-REST requires a TURN URL and realm.");
  }
  requireInteger(value.credentialLifetimeSeconds, "TURN credential lifetime", 60, 3_600);
}

function validateRelayICEURL(value) {
  if (typeof value !== "string" || value.length === 0 ||
      new TextEncoder().encode(value).byteLength > 2_048 || value.trim() !== value ||
      /[\s\u0000-\u001f\u007f-\u009f#@]/u.test(value)) {
    throw new TypeError("Relay ICE URL is outside its protocol bounds.");
  }
  const match = /^(stun|stuns|turn|turns):([^/?]+)(?:\?transport=(udp|tcp))?$/u.exec(value);
  if (!match || match[2].length === 0 || match[2].includes("\\") ||
      (match[3] !== undefined && match[1] !== "turn" && match[1] !== "turns")) {
    throw new TypeError("Relay ICE URL is invalid.");
  }
  return value;
}

function validateSignedRelayIdentityClaimV2(value) {
  requireExactRecord(
    value,
    ["claim", "signatureAlgorithm", "signature"],
    [],
    "Signed relay identity"
  );
  validateRelayIdentityClaimV2(value.claim);
  if (value.signatureAlgorithm !== "ML-DSA-87") {
    throw new TypeError("Relay identity signature algorithm is invalid.");
  }
  requireBase64(value.signature, mlDsa87SignatureBytes, "Relay identity signature");
}

function validateRelayIdentityClaimV2(value) {
  requireExactRecord(
    value,
    [
      "version",
      "relayID",
      "signingPublicKey",
      "sequence",
      "relayKind",
      "federationMode",
      "federationName",
      "advertisedEndpoints",
      "noctwebSuffix",
      "hostSigningPublicKey",
      "capabilityDigest",
      "issuedAt",
      "expiresAt"
    ],
    [],
    "Relay identity claim"
  );
  if (value.version !== 2) throw new TypeError("Relay identity version is invalid.");
  if (typeof value.relayID !== "string" ||
      !/^nwr2[0-9a-f]{96}$/u.test(value.relayID)) {
    throw new TypeError("Relay identity ID is invalid.");
  }
  requireBase64(value.signingPublicKey, mlDsa87PublicKeyBytes, "Relay identity public key");
  requireInteger(value.sequence, "Relay identity sequence", 0, Number.MAX_SAFE_INTEGER);
  if (!["standard", "passthrough", "host", "coordinator"].includes(value.relayKind) ||
      !["solo", "manual", "curated", "open"].includes(value.federationMode)) {
    throw new TypeError("Relay identity role is invalid.");
  }
  if (value.federationName !== null) {
    validateBoundedText(value.federationName, "Relay identity federation name", 1_024);
  }
  if (!Array.isArray(value.advertisedEndpoints) ||
      value.advertisedEndpoints.length === 0 || value.advertisedEndpoints.length > 16) {
    throw new TypeError("Relay identity endpoints exceed their protocol bounds.");
  }
  const endpoints = value.advertisedEndpoints.map(validateRelayEndpoint);
  if (new Set(endpoints).size !== endpoints.length ||
      endpoints.some((endpoint, index) => index > 0 && endpoint <= endpoints[index - 1])) {
    throw new TypeError("Relay identity endpoints must be unique and sorted.");
  }
  if (value.noctwebSuffix !== null) validateNoctwebRelaySuffixV1(value.noctwebSuffix);
  if (value.hostSigningPublicKey !== null) {
    requireBase64(value.hostSigningPublicKey, mlDsa87PublicKeyBytes, "Relay host signing public key");
    if (value.hostSigningPublicKey === value.signingPublicKey) {
      throw new TypeError("Relay host signing key must differ from the relay identity key.");
    }
  }
  requireBase64(value.capabilityDigest, 48, "Relay capability digest");
  const issuedAt = boundedRelayTimestamp(value.issuedAt, "Relay identity issuedAt");
  const expiresAt = boundedRelayTimestamp(value.expiresAt, "Relay identity expiresAt");
  if (expiresAt <= issuedAt || expiresAt - issuedAt > 7 * 24 * 60 * 60 * 1_000) {
    throw new TypeError("Relay identity lifetime is invalid.");
  }
}

function validateNoctwebRelaySuffixV1(value) {
  if (typeof value !== "string" || value.length < 3 ||
      new TextEncoder().encode(value).byteLength > 64 ||
      !/^\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])$/u.test(value)) {
    throw new TypeError("Noctweb relay suffix is invalid.");
  }
}

function validateHiddenRetrievalSupport(value) {
  requireExactRecord(
    value,
    ["mode", "defaultCoverSetSize", "maxCoverSetSize", "replicatedXorPIRReplicas"],
    [],
    "Hidden retrieval support"
  );
  if (!["coverQuery", "replicatedXorPIR"].includes(value.mode)) {
    throw new TypeError("Hidden retrieval mode is invalid.");
  }
  requireInteger(value.defaultCoverSetSize, "Default cover set size", 2, 4_096);
  requireInteger(value.maxCoverSetSize, "Maximum cover set size", value.defaultCoverSetSize, 4_096);
  if (value.replicatedXorPIRReplicas !== null) {
    if (!Array.isArray(value.replicatedXorPIRReplicas) ||
        value.replicatedXorPIRReplicas.length === 0 ||
        value.replicatedXorPIRReplicas.length > 256) {
      throw new TypeError("Hidden retrieval replicas exceed their protocol bounds.");
    }
    const identities = new Set();
    const operators = new Set();
    const endpoints = new Set();
    for (const replica of value.replicatedXorPIRReplicas) {
      requireExactRecord(replica, ["replicaId", "operatorId", "endpoint"], [], "Hidden retrieval replica");
      validateBoundedText(replica.replicaId, "Hidden retrieval replica ID", 1_024);
      validateBoundedText(replica.operatorId, "Hidden retrieval operator ID", 1_024);
      const endpointKey = validateRelayEndpoint(replica.endpoint);
      const identity = replica.replicaId.toLowerCase();
      const operator = replica.operatorId.toLowerCase();
      if (identities.has(identity) || operators.has(operator) || endpoints.has(endpointKey)) {
        throw new TypeError("Hidden retrieval replicas must be distinct.");
      }
      identities.add(identity);
      operators.add(operator);
      endpoints.add(endpointKey);
    }
  }
  if (value.mode === "replicatedXorPIR" &&
      (value.replicatedXorPIRReplicas === null || value.replicatedXorPIRReplicas.length < 2)) {
    throw new TypeError("Replicated XOR-PIR requires at least two replicas.");
  }
}

function validateOnionTransportSupport(value) {
  requireExactRecord(
    value,
    ["enabled", "maxHops", "requiresFixedSizePackets"],
    [],
    "Onion transport support"
  );
  validateBoolean(value.enabled, "Onion transport enabled");
  requireInteger(value.maxHops, "Onion transport maxHops", 1, 8);
  validateBoolean(value.requiresFixedSizePackets, "Onion fixed-size packet requirement");
}

function validateMixnetTransportSupport(value) {
  requireExactRecord(
    value,
    ["enabled", "batchIntervalSeconds", "minBatchSize", "coverPacketsPerBatch", "maxDelaySeconds"],
    [],
    "Mixnet transport support"
  );
  validateBoolean(value.enabled, "Mixnet transport enabled");
  requireInteger(value.batchIntervalSeconds, "Mixnet batch interval", 5, 3_600);
  requireInteger(value.minBatchSize, "Mixnet minimum batch size", 1, 256);
  requireInteger(value.coverPacketsPerBatch, "Mixnet cover packets", 0, 256);
  requireInteger(value.maxDelaySeconds, "Mixnet maximum delay", 0, 3_600);
}

function validateWakeSupport(value) {
  requireExactRecord(
    value,
    ["mode", "minPollIntervalSeconds", "maxPollIntervalSeconds", "jitterPermille", "longPollTimeoutSeconds"],
    [],
    "Wake support"
  );
  if (!["pullOnly", "longPoll"].includes(value.mode)) throw new TypeError("Wake mode is invalid.");
  requireInteger(value.minPollIntervalSeconds, "Wake minimum poll interval", 5, 86_400);
  requireInteger(
    value.maxPollIntervalSeconds,
    "Wake maximum poll interval",
    value.minPollIntervalSeconds,
    86_400
  );
  requireInteger(value.jitterPermille, "Wake jitter", 0, 1_000);
  if (value.mode === "pullOnly") {
    if (value.longPollTimeoutSeconds !== null) throw new TypeError("Pull-only wake timeout must be null.");
  } else {
    requireInteger(
      value.longPollTimeoutSeconds,
      "Wake long-poll timeout",
      5,
      value.maxPollIntervalSeconds
    );
  }
}

function validateOpenFederationDiscoverySupport(value) {
  requireExactRecord(
    value,
    [
      "dhtNodeEnabled",
      "peerExchangeEnabled",
      "peerExchangeLimit",
      "requirePublicEndpoint",
      "maxDHTRecords",
      "maxDHTRecordsPerHost",
      "maxDHTQueryRecords"
    ],
    [],
    "Open federation discovery support"
  );
  validateBoolean(value.dhtNodeEnabled, "DHT node enabled");
  validateBoolean(value.peerExchangeEnabled, "Peer exchange enabled");
  validateBoolean(value.requirePublicEndpoint, "Public endpoint requirement");
  requireInteger(value.peerExchangeLimit, "Peer exchange limit", 0, 128);
  requireInteger(value.maxDHTRecords, "Maximum DHT records", 1, 256);
  requireInteger(value.maxDHTRecordsPerHost, "Maximum DHT records per host", 1, 16);
  if (value.maxDHTRecordsPerHost > value.maxDHTRecords) {
    throw new TypeError("DHT records per host cannot exceed the total record bound.");
  }
  requireInteger(value.maxDHTQueryRecords, "Maximum DHT query records", 1, 512);
}

function validateEndpointList(value, label, maximum) {
  if (!Array.isArray(value) || value.length > maximum) {
    throw new TypeError(`${label} exceed their protocol bounds.`);
  }
  const endpointKeys = value.map(validateRelayEndpoint);
  if (new Set(endpointKeys).size !== endpointKeys.length) {
    throw new TypeError(`${label} must be unique.`);
  }
}

function validateRelayEndpoint(value) {
  requireExactRecord(
    value,
    [
      "host",
      "port",
      "useTLS",
      "transport",
      "tlsCertificateFingerprintSHA256",
      "directorySigningPublicKey"
    ],
    [],
    "Relay endpoint"
  );
  const normalized = normalizeRelayEndpoint(value);
  validateBoundedText(normalized.host, "Relay endpoint host", 255);
  if (value.tlsCertificateFingerprintSHA256 !== null) {
    requireBase64(value.tlsCertificateFingerprintSHA256, 32, "TLS certificate fingerprint");
  }
  if (value.directorySigningPublicKey !== null) {
    requireBase64(
      value.directorySigningPublicKey,
      mlDsa87PublicKeyBytes,
      "Directory signing public key"
    );
  }
  return `${normalized.host.toLowerCase()}\0${normalized.port}\0${normalized.useTLS}\0${normalized.transport}`;
}

function normalizeFederationNodeRegistrationRequest(value) {
  requireExactRecord(
    value,
    ["endpoint", "relayInfo"],
    ["ttlSeconds"],
    "Federation node registration request"
  );
  return validateFederationNodeRegistrationRequest({
    endpoint: value.endpoint,
    relayInfo: value.relayInfo,
    ttlSeconds: value.ttlSeconds ?? null
  });
}

function validateFederationNodeRegistrationRequest(value) {
  requireExactRecord(
    value,
    ["endpoint", "relayInfo", "ttlSeconds"],
    [],
    "Federation node registration request"
  );
  validateRelayEndpoint(value.endpoint);
  validateRelayInfoV2(value.relayInfo);
  if (value.ttlSeconds !== null) {
    requireInteger(value.ttlSeconds, "Federation node TTL", 1, 900);
  }
  return value;
}

function normalizeListFederationNodesRequest(value) {
  requireExactRecord(
    value,
    [],
    ["mode", "federationName", "onlyHealthy", "maxStalenessSeconds", "requireSignedSnapshot"],
    "Federation node list request"
  );
  return validateListFederationNodesRequest({
    mode: value.mode ?? null,
    federationName: value.federationName ?? null,
    onlyHealthy: value.onlyHealthy ?? null,
    maxStalenessSeconds: value.maxStalenessSeconds ?? null,
    requireSignedSnapshot: value.requireSignedSnapshot ?? null
  });
}

function validateListFederationNodesRequest(value) {
  requireExactRecord(
    value,
    ["mode", "federationName", "onlyHealthy", "maxStalenessSeconds", "requireSignedSnapshot"],
    [],
    "Federation node list request"
  );
  if (value.mode !== null && !["solo", "manual", "curated", "open"].includes(value.mode)) {
    throw new TypeError("Federation list mode is invalid.");
  }
  if (value.federationName !== null) {
    validateBoundedText(value.federationName, "Federation list name", 1_024);
  }
  if (value.onlyHealthy !== null) validateBoolean(value.onlyHealthy, "Federation healthy filter");
  if (value.maxStalenessSeconds !== null) {
    requireInteger(value.maxStalenessSeconds, "Federation maximum staleness", 1, 86_400);
  }
  if (value.requireSignedSnapshot !== null) {
    validateBoolean(value.requireSignedSnapshot, "Federation signed-snapshot requirement");
  }
  return value;
}

function validateFederationNodesResponse(value) {
  requireExactRecord(value, ["nodes", "snapshot"], [], "Federation nodes response");
  validateFederationNodeList(value.nodes, "Federation response nodes");
  if (value.snapshot !== null) {
    validateFederationDirectorySnapshot(value.snapshot);
    if (canonicalJson(value.snapshot.nodes) !== canonicalJson(value.nodes)) {
      throw new TypeError("Federation snapshot nodes do not match the response directory.");
    }
  }
  return value;
}

function validateFederationNodeList(value, label) {
  if (!Array.isArray(value) || value.length > maximumFederationNodes) {
    throw new TypeError(`${label} exceed their protocol bounds.`);
  }
  const endpoints = value.map(validateFederationNodeRecord);
  if (new Set(endpoints).size !== endpoints.length) {
    throw new TypeError(`${label} must use unique canonical endpoints.`);
  }
  return value;
}

function validateFederationNodeRecord(value) {
  requireExactRecord(
    value,
    ["endpoint", "relayInfo", "lastHeartbeatAt", "expiresAt"],
    [],
    "Federation node record"
  );
  const endpoint = validateRelayEndpoint(value.endpoint);
  validateRelayInfoV2(value.relayInfo);
  const heartbeat = boundedRelayTimestamp(value.lastHeartbeatAt, "Federation node heartbeat");
  const expiry = boundedRelayTimestamp(value.expiresAt, "Federation node expiry");
  if (expiry <= heartbeat || expiry - heartbeat > 900_000) {
    throw new TypeError("Federation node expiry is outside its heartbeat lease.");
  }
  return endpoint;
}

function validateFederationDirectorySnapshot(value) {
  requireExactRecord(
    value,
    [
      "version",
      "mode",
      "federationName",
      "issuedAt",
      "validUntil",
      "maxStalenessSeconds",
      "nodes",
      "signatureAlgorithm",
      "signature"
    ],
    [],
    "Federation directory snapshot"
  );
  if (value.version !== 2 || !["solo", "manual", "curated", "open"].includes(value.mode)) {
    throw new TypeError("Federation directory snapshot version or mode is invalid.");
  }
  if (value.federationName !== null) {
    validateBoundedText(value.federationName, "Federation snapshot name", 1_024);
  }
  const issued = boundedRelayTimestamp(value.issuedAt, "Federation snapshot issue time");
  const validUntil = boundedRelayTimestamp(value.validUntil, "Federation snapshot validity");
  const maximumStaleness = requireInteger(
    value.maxStalenessSeconds,
    "Federation snapshot maximum staleness",
    1,
    86_400
  );
  if (validUntil <= issued || validUntil - issued > maximumStaleness * 1_000) {
    throw new TypeError("Federation snapshot validity is outside its staleness bound.");
  }
  validateFederationNodeList(value.nodes, "Federation snapshot nodes");
  if (value.signatureAlgorithm === null || value.signature === null) {
    if (value.signatureAlgorithm !== null || value.signature !== null) {
      throw new TypeError("Federation snapshot signature fields must both be null or both be present.");
    }
  } else {
    if (value.signatureAlgorithm !== "ML-DSA-87") {
      throw new TypeError("Federation snapshot signature algorithm is invalid.");
    }
    requireBase64(value.signature, mlDsa87SignatureBytes, "Federation snapshot signature");
  }
  return value;
}

function boundedRelayTimestamp(value, label) {
  const timestamp = new Date(requireCanonicalTimestamp(value, label)).getTime();
  if (timestamp > 4_102_444_800_000) {
    throw new TypeError(`${label} exceeds the protocol timestamp horizon.`);
  }
  return timestamp;
}

function validateAttachmentChunkResponse(value, requestBody) {
  requireExactRecord(value, ["attachmentId", "chunkIndex", "payload"], [], "Attachment chunk");
  validateAttachmentCoordinates(value);
  validateEncryptedAttachmentPayload(value.payload);
  if (value.attachmentId.toLowerCase() !== requestBody.attachmentId.toLowerCase() ||
      value.chunkIndex !== requestBody.chunkIndex) {
    throw new TypeError("Attachment response does not correlate to its request coordinates.");
  }
}

function validateMediaBlobCreatedResponse(value, request) {
  requireExactRecord(value, ["blobID", "blobCapability", "chunkCount", "expiresAt"], [], "Created media blob");
  if (!canonicalUUID(value.blobID) || value.blobID.toLowerCase() !== request.blobID.toLowerCase() ||
      value.blobCapability !== request.blobCapability || value.chunkCount !== request.chunkCount) {
    throw new TypeError("Created media blob does not match its request.");
  }
  const expiresAt = timestampMilliseconds(value.expiresAt, "Media blob expiry");
  const now = Date.now();
  // A retry can return the original expiry after part of the retention period has elapsed.
  if (expiresAt <= now ||
      expiresAt > now + request.ttlSeconds * 1_000 + maximumMediaBlobExpiryClockSkewMilliseconds) {
    throw new TypeError("Media blob expiry is outside the active retention period.");
  }
}

function validateMediaBlobChunkResponse(value, request) {
  requireExactRecord(value, ["blobID", "chunkIndex", "payload"], [], "Media blob chunk");
  if (!canonicalUUID(value.blobID) || value.blobID.toLowerCase() !== request.blobID.toLowerCase() ||
      value.chunkIndex !== request.chunkIndex ||
      (request.payload !== undefined && value.payload !== request.payload)) {
    throw new TypeError("Media blob chunk does not match its request.");
  }
  validateMediaBlobPayload(value.payload);
}

function validateCanonicalIntegerList(value, label, minimumCount, maximumCount, minimum, maximum) {
  if (!Array.isArray(value) || value.length < minimumCount || value.length > maximumCount) {
    throw new TypeError(`${label} exceeds its protocol bounds.`);
  }
  const normalized = value.map((entry) => requireInteger(entry, label, minimum, maximum));
  if (new Set(normalized).size !== normalized.length ||
      normalized.some((entry, index) => index > 0 && entry <= normalized[index - 1])) {
    throw new TypeError(`${label} must be unique and sorted.`);
  }
}

function validateOptionalBooleanFields(value, fields) {
  for (const field of fields) {
    if (value[field] !== null) validateBoolean(value[field], `Relay ${field}`);
  }
}

function validateBoolean(value, label) {
  if (typeof value !== "boolean") throw new TypeError(`${label} must be a boolean.`);
}

function validateBoundedText(value, label, maximumBytes) {
  if (typeof value !== "string" || value.length === 0 || value.trim() !== value ||
      new TextEncoder().encode(value).byteLength > maximumBytes || /[\u0000-\u001f\u007f-\u009f]/u.test(value)) {
    throw new TypeError(`${label} is outside its protocol bounds.`);
  }
}

function makeRequest(binding, body, authToken) {
  validateAuthToken(authToken ?? null);
  return validateRelayRequestEnvelopeV2({
    requestID: swiftUUID(),
    module: binding.module,
    version: binding.version,
    method: binding.method,
    body,
    authToken: authToken == null || authToken === "" ? null : authToken
  });
}

function currentBinding(module, version, method) {
  const binding = Object.values(bindings).find((candidate) =>
    candidate.module === module && candidate.version === version && candidate.method === method);
  if (!binding) throw new TypeError("Relay module, version, or method is unsupported.");
  return binding;
}

function validateRequestBody(binding, body) {
  switch (`${binding.module}/${binding.method}`) {
  case "nw.core/health":
  case "nw.core/info": requireExactRecord(body, [], [], "Core relay request body"); break;
  case "nw.opaque-route/create": validateOpaqueRouteCreateSubmissionShapeV2(body); break;
  case "nw.opaque-route/renew": validateOpaqueRouteRenewSubmissionShapeV2(body); break;
  case "nw.opaque-route/teardown": validateOpaqueRouteTeardownSubmissionShapeV2(body); break;
  case "nw.opaque-route/append": validateOpaqueRouteEnqueueSubmissionShapeV2(body); break;
  case "nw.opaque-route/sync": validateOpaqueRouteSyncSubmissionShapeV2(body); break;
  case "nw.opaque-route/commit": validateOpaqueRouteCommitSubmissionShapeV2(body); break;
  case "nw.rendezvous-transport/register":
    validateRegisterRendezvousTransportV2Request(body, { at: new Date() });
    break;
  case "nw.rendezvous-transport/append": validateAppendRendezvousTransportV2Request(body); break;
  case "nw.rendezvous-transport/sync": validateSyncRendezvousTransportV2Request(body); break;
  case "nw.rendezvous-transport/delete": validateDeleteRendezvousTransportV2Request(body); break;
  case "nw.realtime-route/create":
    requireExactRecord(body, ["request"], [], "Realtime route create body");
    validateRealtimeRouteCreateRequestV1(body.request);
    break;
  case "nw.realtime-route/append":
    requireExactRecord(body, ["request"], [], "Realtime route append body");
    validateRealtimeRouteAppendRequestV1(body.request);
    break;
  case "nw.realtime-route/subscribe":
    requireExactRecord(body, ["request"], [], "Realtime route subscribe body");
    validateRealtimeRouteSubscribeRequestV1(body.request);
    break;
  case "nw.realtime-route/sync":
    requireExactRecord(body, ["request"], [], "Realtime route sync body");
    validateRealtimeRouteSyncRequestV1(body.request);
    break;
  case "nw.realtime-route/unsubscribe":
    requireExactRecord(body, ["request"], [], "Realtime route unsubscribe body");
    validateRealtimeRouteUnsubscribeRequestV1(body.request);
    break;
  case "nw.pairing-lobby/acquire":
    requireExactRecord(body, ["request"], [], "Pairing lobby acquire body");
    validatePairingLobbyAcquireRequestV1(body.request);
    break;
  case "nw.pairing-lobby/release":
    requireExactRecord(body, ["request"], [], "Pairing lobby release body");
    validatePairingLobbyReleaseRequestV1(body.request);
    break;
  case "nw.pairing-lobby/list":
    requireExactRecord(body, ["request"], [], "Pairing lobby list body");
    validatePairingLobbyListRequestV1(body.request);
    break;
  case "nw.blobs/upload":
    requireExactRecord(body, ["attachmentId", "chunkIndex", "payload", "ttlSeconds", "idempotencyKey"], [],
      "Attachment upload body");
    validateAttachmentCoordinates(body);
    validateEncryptedAttachmentPayload(body.payload);
    requireBase64(body.idempotencyKey, 32, "Attachment upload idempotency key");
    if (body.ttlSeconds !== null) {
      requireInteger(body.ttlSeconds, "Attachment TTL", 60, 2_592_000);
    }
    break;
  case "nw.blobs/fetch":
    requireExactRecord(body, ["attachmentId", "chunkIndex"], [], "Attachment fetch body");
    validateAttachmentCoordinates(body);
    break;
  case "nw.media-blobs/create": {
    const request = validateMediaBlobRequest(body, ["chunkCount", "ttlSeconds"], "Media blob create request");
    requireInteger(request.chunkCount, "Media blob chunk count", 1, mediaBlobLimits.maximumChunks);
    requireInteger(request.ttlSeconds, "Media blob TTL", mediaBlobLimits.minimumTTLSeconds, mediaBlobLimits.maximumTTLSeconds);
    break;
  }
  case "nw.media-blobs/upload": {
    const request = validateMediaBlobRequest(body, ["chunkIndex", "payload", "idempotencyKey"], "Media blob upload request");
    requireInteger(request.chunkIndex, "Media blob chunk index", 0, mediaBlobLimits.maximumChunks - 1);
    validateMediaBlobPayload(request.payload);
    requireBase64(request.idempotencyKey, mediaBlobLimits.idempotencyKeyBytes, "Media blob upload idempotency key");
    break;
  }
  case "nw.media-blobs/fetch": {
    const request = validateMediaBlobRequest(body, ["chunkIndex"], "Media blob fetch request");
    requireInteger(request.chunkIndex, "Media blob chunk index", 0, mediaBlobLimits.maximumChunks - 1);
    break;
  }
  case "nw.media-blobs/release": validateMediaBlobRequest(body, [], "Media blob release request"); break;
  case "nw.federation/register": validateFederationNodeRegistrationRequest(body); break;
  case "nw.federation/list": validateListFederationNodesRequest(body); break;
  case "nw.net-host/put": validateNoctweaveNetHostPutBody(body); break;
  case "nw.net-host/get":
  case "nw.net-host/has": validateNoctweaveNetHostObjectBody(body); break;
  case "nw.net-host/release": validateNoctweaveNetHostReleaseBody(body); break;
  case "nw.noctweb-data/create":
    requireExactRecord(body, ["request"], [], "Noctweb database request body");
    validateNoctwebDataDatabaseCreateRequestV2(body.request);
    break;
  case "nw.noctweb-data/register":
    requireExactRecord(body, ["request"], [], "Noctweb account request body");
    validateNoctwebDataAccountRegisterRequestV2(body.request);
    break;
  case "nw.noctweb-data/put":
    requireExactRecord(body, ["request"], [], "Noctweb record put body");
    validateNoctwebDataRecordPutRequestV2(body.request);
    break;
  case "nw.noctweb-data/get":
    requireExactRecord(body, ["request"], [], "Noctweb record get body");
    validateNoctwebDataRecordGetRequestV2(body.request);
    break;
  case "nw.noctweb-data/list":
    requireExactRecord(body, ["request"], [], "Noctweb record list body");
    validateNoctwebDataRecordListRequestV2(body.request);
    break;
  case "nw.noctweb-data/delete":
    requireExactRecord(body, ["request"], [], "Noctweb record deletion body");
    validateNoctwebDataRecordDeleteRequestV2(body.request);
    break;
  default: throw new TypeError("Relay request binding has no body validator.");
  }
}

function validateAttachmentCoordinates(body) {
  if (!canonicalUUID(body.attachmentId) || !Number.isSafeInteger(body.chunkIndex) ||
      body.chunkIndex < 0 ||
      body.chunkIndex >= encryptedAttachmentPayloadLimits.maximumChunkCount) {
    throw new TypeError("Attachment coordinates are invalid.");
  }
}

function validateMediaBlobRequest(body, additionalFields, label) {
  requireExactRecord(body, ["request"], [], "Media blob request body");
  const request = requireExactRecord(body.request, ["blobID", "blobCapability", ...additionalFields], [], label);
  if (!canonicalUUID(request.blobID)) throw new TypeError("Media blob ID is invalid.");
  requireNonzeroFixedBase64(request.blobCapability, mediaBlobLimits.capabilityBytes, "Media blob capability");
  return request;
}

function validateMediaBlobPayload(value) {
  const maximumEncodedBytes = 4 * Math.ceil(mediaBlobLimits.maximumChunkBytes / 3);
  if (typeof value !== "string" || value.length === 0 || value.length > maximumEncodedBytes) {
    throw new TypeError("Media blob payload exceeds its protocol size bounds.");
  }
  const payload = requireBase64(value, undefined, "Media blob payload");
  if (payload.byteLength > mediaBlobLimits.maximumChunkBytes) {
    throw new TypeError("Media blob payload exceeds its protocol size bounds.");
  }
}

function validateEncryptedAttachmentPayload(value) {
  requireExactRecord(value, ["nonce", "ciphertext", "tag"], [], "Encrypted attachment payload");
  const maximumCiphertextBytes = encryptedAttachmentPayloadLimits.maximumEncodedBytes -
    encryptedAttachmentPayloadLimits.nonceBytes - encryptedAttachmentPayloadLimits.tagBytes;
  const maximumCiphertextBase64Bytes = 4 * Math.ceil(maximumCiphertextBytes / 3);
  if (typeof value.ciphertext !== "string" || value.ciphertext.length > maximumCiphertextBase64Bytes) {
    throw new TypeError("Encrypted attachment ciphertext exceeds the protocol size limit.");
  }
  const nonce = requireBase64(
    value.nonce,
    encryptedAttachmentPayloadLimits.nonceBytes,
    "Encrypted attachment nonce"
  );
  const ciphertext = requireBase64(value.ciphertext, undefined, "Encrypted attachment ciphertext");
  const tag = requireBase64(
    value.tag,
    encryptedAttachmentPayloadLimits.tagBytes,
    "Encrypted attachment tag"
  );
  if (ciphertext.byteLength === 0 ||
      nonce.byteLength + ciphertext.byteLength + tag.byteLength >
        encryptedAttachmentPayloadLimits.maximumEncodedBytes) {
    throw new TypeError("Encrypted attachment payload has invalid cryptographic field lengths.");
  }
  return value;
}

function validateAuthToken(value) {
  if (value !== null && (typeof value !== "string" || value.length === 0 ||
      new TextEncoder().encode(value).byteLength > 4_096)) {
    throw new TypeError("Relay authentication token must be null or 1 to 4096 UTF-8 bytes.");
  }
}

function canonicalUUID(value) {
  return typeof value === "string" &&
    /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/iu.test(value);
}
