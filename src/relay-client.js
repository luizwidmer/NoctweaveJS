import { normalizeRelayEndpoint, relayEndpointURL } from "./endpoint.js";
import {
  relayRequests,
  validateRelayRequestEnvelopeV2,
  validateRelayResponseEnvelopeV2
} from "./requests.js";
import {
  validateOpaqueRouteCommitResponseV2,
  validateOpaqueRouteCommitSubmissionV2,
  validateOpaqueRouteCreateSubmissionV2,
  validateOpaqueRouteEnqueueResponseV2,
  validateOpaqueRouteEnqueueSubmissionV2,
  validateOpaqueRouteRenewSubmissionV2,
  validateOpaqueRouteStateResponseV2,
  validateOpaqueRouteSyncResponseV2,
  validateOpaqueRouteSyncSubmissionV2,
  validateOpaqueRouteTeardownSubmissionV2
} from "./opaque-route-relay-v2.js";
import {
  validateAppendRendezvousTransportV2Request,
  validateDeleteRendezvousTransportV2Request,
  validateRegisterRendezvousTransportV2Request,
  validateRendezvousRelaySyncBatchV2,
  validateSyncRendezvousTransportV2Request
} from "./rendezvous-relay-v2.js";
import { base64, canonicalJson } from "./crypto/swift-canonical.js";
import { bytes, WebCryptoPrimitives } from "./crypto/webcrypto.js";
import {
  createNoctweaveNetHostPutV1,
  validateNoctweaveNetHostObjectID,
  verifyNoctweaveNetHostFetchV2,
  verifyNoctweaveNetHostingReceiptV2
} from "./noctweave-net-host-v1.js";
import { parseExactJSON } from "./strict-json.js";

const DEFAULT_TIMEOUT_MS = 8000;
const MAX_TIMEOUT_MS = 10 * 60 * 1000;
// Covers one maximally populated rendezvous lane after base64/JSON expansion.
const DEFAULT_MAX_RESPONSE_BYTES = 4 * 1024 * 1024;
// Carries one maximum-size nw.net-host object after base64 and JSON expansion.
const DEFAULT_MAX_REQUEST_BYTES = 2 * 1024 * 1024;
const ABSOLUTE_MAX_RESPONSE_BYTES = 16 * 1024 * 1024;
const ABSOLUTE_MAX_REQUEST_BYTES = 8 * 1024 * 1024;
const DEFAULT_TCP_PORT = 9339;
const NUMERIC_LOOPBACK_HOSTS = new Set(["127.0.0.1", "::1", "[::1]", "0:0:0:0:0:0:0:1"]);

export const relayClientPolicyDefaults = Object.freeze({
  timeoutMs: DEFAULT_TIMEOUT_MS,
  defaultTCPPort: DEFAULT_TCP_PORT,
  maxResponseBytes: DEFAULT_MAX_RESPONSE_BYTES,
  maxRequestBytes: DEFAULT_MAX_REQUEST_BYTES
});

export const relayClientPolicyLimits = Object.freeze({
  maximumTimeoutMs: MAX_TIMEOUT_MS,
  maximumResponseBytes: ABSOLUTE_MAX_RESPONSE_BYTES,
  maximumRequestBytes: ABSOLUTE_MAX_REQUEST_BYTES
});

export function normalizeRelayClientPolicy(value = {}) {
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    throw new TypeError("Relay client policy must be an object.");
  }
  return Object.freeze({
    timeoutMs: normalizedTimeout(value.timeoutMs ?? DEFAULT_TIMEOUT_MS),
    defaultTCPPort: normalizedPort(value.defaultTCPPort ?? DEFAULT_TCP_PORT),
    maxResponseBytes: normalizedByteBudget(
      value.maxResponseBytes ?? DEFAULT_MAX_RESPONSE_BYTES,
      "response",
      ABSOLUTE_MAX_RESPONSE_BYTES
    ),
    maxRequestBytes: normalizedByteBudget(
      value.maxRequestBytes ?? DEFAULT_MAX_REQUEST_BYTES,
      "request",
      ABSOLUTE_MAX_REQUEST_BYTES
    )
  });
}

export class NoctweaveRelayClient {
  constructor(endpoint, options = {}) {
    this.policy = normalizeRelayClientPolicy(options.policy);
    this.endpoint = normalizeRelayEndpoint(endpoint, { defaultPort: this.policy.defaultTCPPort });
    this.authToken = options.authToken ?? null;
    if (this.authToken !== null &&
        (typeof this.authToken !== "string" || new TextEncoder().encode(this.authToken).byteLength > 4096)) {
      throw new TypeError("Relay authentication token must be a string no larger than 4096 bytes.");
    }
    this.fetch = options.fetch ?? globalThis.fetch?.bind(globalThis);
    this.WebSocket = options.WebSocket ?? globalThis.WebSocket;
    this.protocolCrypto = options.crypto ?? null;
    this.timeoutMs = normalizedTimeout(options.timeoutMs ?? this.policy.timeoutMs);

    if (!this.fetch) {
      throw new Error("fetch is not available. Pass a fetch implementation in options.");
    }
  }

  async health(options = {}) {
    return this.send(relayRequests.health(), options);
  }

  async info(options = {}) {
    return this.send(relayRequests.info(), options);
  }

  async createOpaqueRoute(request, options = {}) {
    const crypto = this.validationCrypto(options);
    const submission = await validateOpaqueRouteCreateSubmissionV2({
      crypto,
      submission: request
    });
    const response = requireOpaqueRouteResponse(
      await this.send(relayRequests.createOpaqueRoute(submission), options), "route"
    );
    return validateOpaqueRouteStateResponseV2(response, submission.request);
  }

  async renewOpaqueRoute(request, options = {}) {
    const crypto = this.validationCrypto(options);
    const submission = await validateOpaqueRouteRenewSubmissionV2({
      crypto,
      submission: request
    });
    const response = requireOpaqueRouteResponse(
      await this.send(relayRequests.renewOpaqueRoute(submission), options), "route"
    );
    return validateOpaqueRouteStateResponseV2(response, submission.request);
  }

  async teardownOpaqueRoute(request, options = {}) {
    const crypto = this.validationCrypto(options);
    const submission = await validateOpaqueRouteTeardownSubmissionV2({
      crypto,
      submission: request
    });
    const response = requireOpaqueRouteResponse(
      await this.send(relayRequests.teardownOpaqueRoute(submission), options), "route"
    );
    return validateOpaqueRouteStateResponseV2(response, submission.request);
  }

  async enqueueOpaqueRoute(request, options = {}) {
    const crypto = this.validationCrypto(options);
    const submission = await validateOpaqueRouteEnqueueSubmissionV2({
      crypto,
      submission: request
    });
    const response = requireOpaqueRouteResponse(
      await this.send(relayRequests.enqueueOpaqueRoute(submission), options), "receipt"
    );
    return validateOpaqueRouteEnqueueResponseV2(response, submission.packet);
  }

  async syncOpaqueRoute(request, options = {}) {
    const crypto = this.validationCrypto(options);
    const submission = await validateOpaqueRouteSyncSubmissionV2({
      crypto,
      submission: request
    });
    const response = requireOpaqueRouteResponse(
      await this.send(relayRequests.syncOpaqueRoute(submission), options), "batch"
    );
    return validateOpaqueRouteSyncResponseV2({
      crypto,
      response,
      request: submission.request
    });
  }

  async commitOpaqueRoute(request, options = {}) {
    const crypto = this.validationCrypto(options);
    const submission = await validateOpaqueRouteCommitSubmissionV2({
      crypto,
      submission: request
    });
    const response = requireOpaqueRouteResponse(
      await this.send(relayRequests.commitOpaqueRoute(submission), options), "commit"
    );
    return validateOpaqueRouteCommitResponseV2(response, submission.request);
  }

  async registerRendezvousTransportV2(request, options = {}) {
    const registration = validateRegisterRendezvousTransportV2Request(request, { at: new Date() });
    await this.send(relayRequests.registerRendezvousTransportV2(registration), options);
  }

  async appendRendezvousTransportV2(request, options = {}) {
    const append = validateAppendRendezvousTransportV2Request(request);
    await this.send(relayRequests.appendRendezvousTransportV2(append), options);
  }

  async syncRendezvousTransportV2(request, options = {}) {
    const sync = validateSyncRendezvousTransportV2Request(request);
    const response = await this.send(relayRequests.syncRendezvousTransportV2(sync), options);
    return validateRendezvousRelaySyncBatchV2(
      requireRendezvousSyncResponse(response),
      { request: sync }
    );
  }

  async deleteRendezvousTransportV2(request, options = {}) {
    const deletion = validateDeleteRendezvousTransportV2Request(request);
    await this.send(relayRequests.deleteRendezvousTransportV2(deletion), options);
  }

  async createRealtimeRouteV1(request, options = {}) {
    const response = await this.send(relayRequests.createRealtimeRouteV1(request), options);
    return response.route;
  }

  async appendRealtimeRouteV1(request, options = {}) {
    const response = await this.send(relayRequests.appendRealtimeRouteV1(request), options);
    return response.receipt;
  }

  async subscribeRealtimeRouteV1(request, options = {}) {
    const response = await this.send(relayRequests.subscribeRealtimeRouteV1(request), options);
    return response.subscription;
  }

  async syncRealtimeRouteV1(request, options = {}) {
    const response = await this.send(relayRequests.syncRealtimeRouteV1(request), options);
    return response.batch;
  }

  async unsubscribeRealtimeRouteV1(request, options = {}) {
    await this.send(relayRequests.unsubscribeRealtimeRouteV1(request), options);
  }

  async acquirePairingLobbyV1(request, options = {}) {
    const response = await this.send(relayRequests.acquirePairingLobbyV1(request), options);
    return response.listing;
  }

  async releasePairingLobbyV1(request, options = {}) {
    await this.send(relayRequests.releasePairingLobbyV1(request), options);
  }

  async listPairingLobbyV1(options = {}) {
    const response = await this.send(relayRequests.listPairingLobbyV1(), options);
    return response.listings;
  }

  async uploadAttachment(request, options = {}) {
    const response = await this.send(relayRequests.uploadAttachment(request), options);
    return response.chunk;
  }

  async fetchAttachment(request, options = {}) {
    const response = await this.send(relayRequests.fetchAttachment(request), options);
    return response.chunk;
  }

  async createMediaBlob(request, options = {}) {
    const response = await this.send(relayRequests.createMediaBlob(request), options);
    return response.blob;
  }

  async uploadMediaBlob(request, options = {}) {
    const response = await this.send(relayRequests.uploadMediaBlob(request), options);
    return response.chunk;
  }

  async fetchMediaBlob(request, options = {}) {
    const response = await this.send(relayRequests.fetchMediaBlob(request), options);
    return response.chunk;
  }

  async releaseMediaBlob(request, options = {}) {
    await this.send(relayRequests.releaseMediaBlob(request), options);
  }

  async registerFederationNode(request, options = {}) {
    const relayRequest = relayRequests.registerFederationNode(request);
    const response = await this.send(relayRequest, options);
    if (response.nodes.length !== 1 ||
        canonicalJson(response.nodes[0].endpoint) !== canonicalJson(relayRequest.body.endpoint)) {
      throw new TypeError("Federation registration response does not match the registered endpoint.");
    }
    return response;
  }

  async listFederationNodes(request = {}, options = {}) {
    return this.send(relayRequests.listFederationNodes(request), options);
  }

  async putNetHostObject(request, options = {}) {
    if (!request || typeof request !== "object" || Array.isArray(request)) {
      throw new TypeError("Noctweave Net host put input must be an object.");
    }
    const prepared = await createNoctweaveNetHostPutV1({
      crypto: this.netHostCrypto(options, true),
      payload: request.payload,
      ttlSeconds: request.ttlSeconds ?? null,
      releaseCapability: request.releaseCapability,
      idempotencyKey: request.idempotencyKey
    });
    const response = await this.send(
      relayRequests.putNetHostObject(prepared.request),
      options
    );
    if (response.receipt.byteCount !== prepared.byteCount ||
        !await verifyNoctweaveNetHostingReceiptV2(response.receipt)) {
      throw new TypeError("Noctweave Net host put receipt verification failed.");
    }
    this.verifyExpectedNetHostSigningKey(response.receipt, options);
    return Object.freeze({
      objectID: prepared.request.objectID,
      receipt: response.receipt,
      releaseCapability: prepared.releaseCapability,
      idempotencyKey: prepared.idempotencyKey
    });
  }

  async getNetHostObject(objectID, options = {}) {
    const normalizedObjectID = validateNoctweaveNetHostObjectID(objectID);
    const response = await this.send(
      relayRequests.getNetHostObject({ objectID: normalizedObjectID }),
      options
    );
    const fetched = await verifyNoctweaveNetHostFetchV2(
      this.netHostCrypto(options, false),
      response.object,
      normalizedObjectID
    );
    this.verifyExpectedNetHostSigningKey(fetched.receipt, options);
    return fetched;
  }

  async hasNetHostObject(objectID, options = {}) {
    const normalizedObjectID = validateNoctweaveNetHostObjectID(objectID);
    const response = await this.send(
      relayRequests.hasNetHostObject({ objectID: normalizedObjectID }),
      options
    );
    return response.presence;
  }

  async releaseNetHostObject({ objectID, releaseCapability }, options = {}) {
    const normalizedObjectID = validateNoctweaveNetHostObjectID(objectID);
    const capability = bytes(releaseCapability, "Noctweave Net release capability");
    if (capability.byteLength !== 32) {
      throw new TypeError("Noctweave Net release capability must contain exactly 32 bytes.");
    }
    const response = await this.send(
      relayRequests.releaseNetHostObject({
        objectID: normalizedObjectID,
        releaseCapability: base64(capability)
      }),
      options
    );
    return response.release;
  }

  async createNoctwebDatabase(request, options = {}) {
    const response = await this.send(relayRequests.createNoctwebDatabase(request), options);
    return response.database;
  }

  async registerNoctwebAccount(request, options = {}) {
    const response = await this.send(relayRequests.registerNoctwebAccount(request), options);
    return response.account;
  }

  async putNoctwebRecord(request, options = {}) {
    const response = await this.send(relayRequests.putNoctwebRecord(request), options);
    return response.record;
  }

  async getNoctwebRecord(request, options = {}) {
    const response = await this.send(relayRequests.getNoctwebRecord(request), options);
    return response.record;
  }

  async listNoctwebRecords(request, options = {}) {
    const response = await this.send(relayRequests.listNoctwebRecords(request), options);
    return response.records;
  }

  async deleteNoctwebRecord(request, options = {}) {
    const response = await this.send(relayRequests.deleteNoctwebRecord(request), options);
    return response.deletion;
  }

  async send(request, options = {}) {
    const authenticated = validateRelayRequestEnvelopeV2(this.withAuthToken(request));
    if (authenticated.module === "nw.media-blobs" && !this.endpoint.useTLS &&
        !NUMERIC_LOOPBACK_HOSTS.has(this.endpoint.host)) {
      throw new TypeError("Media blob transport requires TLS or a numeric loopback endpoint.");
    }
    const timeoutMs = normalizedTimeout(options.timeoutMs ?? this.timeoutMs);

    if (this.endpoint.transport === "websocket") {
      return this.sendWebSocket(authenticated, timeoutMs);
    }
    if (this.endpoint.transport === "tcp") {
      throw new Error("Browser JavaScript clients support HTTP/HTTPS and WebSocket/WSS relay endpoints, not raw TCP.");
    }
    return this.sendHTTP(authenticated, timeoutMs, options.signal);
  }

  async sendHTTP(request, timeoutMs, signal) {
    const controller = new AbortController();
    const abort = () => controller.abort(signal.reason);
    signal?.addEventListener("abort", abort, { once: true });
    if (signal?.aborted) abort();
    const timeout = setTimeout(() => controller.abort(), timeoutMs);
    try {
      const body = encodedRequest(request, this.policy.maxRequestBytes);
      const response = await this.fetch(relayEndpointURL(this.endpoint, "/relay"), {
        method: "POST",
        headers: {
          "accept": "application/json",
          "content-type": "application/json"
        },
        body,
        redirect: "error",
        credentials: "omit",
        referrerPolicy: "no-referrer",
        cache: "no-store",
        signal: controller.signal
      });
      const text = await boundedResponseText(response, this.policy.maxResponseBytes);
      if (!response.ok) {
        throw new Error(redactedHTTPError("Relay returned", response.status, text));
      }
      return decodeRelayResponse(text, request);
    } finally {
      clearTimeout(timeout);
      signal?.removeEventListener("abort", abort);
    }
  }

  sendWebSocket(request, timeoutMs) {
    if (!this.WebSocket) {
      throw new Error("WebSocket is not available. Pass a WebSocket implementation in options.");
    }

    return new Promise((resolve, reject) => {
      const socket = new this.WebSocket(relayEndpointURL(this.endpoint, "/relay"));
      let settled = false;
      const finish = (operation, value) => {
        if (settled) {
          return;
        }
        settled = true;
        clearTimeout(timeout);
        tryClose(socket);
        operation(value);
      };
      const timeout = setTimeout(() => {
        finish(reject, new Error("Relay WebSocket request timed out."));
      }, timeoutMs);

      socket.onopen = () => {
        try {
          socket.send(encodedRequest(request, this.policy.maxRequestBytes));
        } catch (error) {
          finish(reject, error);
        }
      };
      socket.onerror = () => {
        finish(reject, new Error("Relay WebSocket connection failed."));
      };
      socket.onclose = () => finish(reject, new Error("Relay WebSocket closed before returning a response."));
      socket.onmessage = async (event) => {
        try {
          const text = typeof event.data === "string"
            ? event.data
            : await blobLikeToText(event.data, this.policy.maxResponseBytes);
          if (stringExceedsUTF8ByteBudget(text, this.policy.maxResponseBytes)) {
            throw new Error("Relay response exceeds client size limit.");
          }
          finish(resolve, decodeRelayResponse(text, request));
        } catch (error) {
          finish(reject, error);
        }
      };
    });
  }

  withAuthToken(request) {
    if (request.authToken !== null || !this.authToken) {
      return request;
    }
    return { ...request, authToken: this.authToken };
  }

  validationCrypto(options) {
    const crypto = options.crypto ?? this.protocolCrypto;
    if (typeof crypto?.sha256 !== "function" || typeof crypto?.hmacSha256 !== "function") {
      throw new TypeError("Opaque route operations require SHA-256 and HMAC-SHA-256 primitives.");
    }
    return crypto;
  }

  netHostCrypto(options, randomnessRequired) {
    let crypto = options.crypto ?? this.protocolCrypto;
    if (!crypto) {
      crypto = new WebCryptoPrimitives();
    }
    if (typeof crypto.sha256 !== "function" ||
        (randomnessRequired && typeof crypto.randomBytes !== "function")) {
      throw new TypeError(
        randomnessRequired
          ? "Noctweave Net hosting requires SHA-256 and cryptographic randomness."
          : "Noctweave Net hosting requires SHA-256."
      );
    }
    return crypto;
  }

  verifyExpectedNetHostSigningKey(receipt, options) {
    if (options.expectedHostSigningPublicKey === undefined) {
      return;
    }
    const expected = bytes(
      options.expectedHostSigningPublicKey,
      "Expected Noctweave Net host signing public key"
    );
    if (base64(expected) !== receipt.signingPublicKey) {
      throw new TypeError("Noctweave Net hosting receipt is not bound to the expected relay key.");
    }
  }
}

function stringExceedsUTF8ByteBudget(value, maximumBytes) {
  let byteCount = 0;
  for (let index = 0; index < value.length; index += 1) {
    const unit = value.charCodeAt(index);
    if (unit <= 0x7f) {
      byteCount += 1;
    } else if (unit <= 0x7ff) {
      byteCount += 2;
    } else if (unit >= 0xd800 && unit <= 0xdbff &&
               index + 1 < value.length) {
      const next = value.charCodeAt(index + 1);
      if (next >= 0xdc00 && next <= 0xdfff) {
        byteCount += 4;
        index += 1;
      } else {
        byteCount += 3;
      }
    } else {
      // TextEncoder emits three replacement bytes for unpaired surrogates.
      byteCount += 3;
    }
    if (byteCount > maximumBytes) {
      return true;
    }
  }
  return false;
}

function requireOpaqueRouteResponse(response, key) {
  if (!response || typeof response !== "object" || Array.isArray(response) ||
      Object.keys(response).length !== 1 || !Object.hasOwn(response, key)) {
    throw new Error(`Relay returned an invalid opaque route ${key} response.`);
  }
  return response[key];
}

function requireRendezvousSyncResponse(response) {
  if (!response || typeof response !== "object" || Array.isArray(response) ||
      Object.keys(response).length !== 1 || !Object.hasOwn(response, "batch")) {
    throw new Error("Relay returned an invalid rendezvous sync response.");
  }
  return response.batch;
}

function decodeRelayResponse(text, request) {
  let value;
  try {
    value = parseExactJSON(text);
  } catch {
    throw new Error(`Relay returned invalid JSON: ${responseClassification(text)}`);
  }
  return validateRelayResponseEnvelopeV2(value, request);
}

async function boundedResponseText(response, maximumBytes) {
  const contentLength = Number(response.headers?.get?.("content-length") ?? 0);
  if (Number.isFinite(contentLength) && contentLength > maximumBytes) {
    throw new Error("Relay response exceeds client size limit.");
  }
  if (!response.body?.getReader) {
    throw new Error("Fetch implementation must expose a streaming response body for bounded relay reads.");
  }
  const reader = response.body.getReader();
  const decoder = new TextDecoder("utf-8", { fatal: true });
  let text = "";
  let byteCount = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) {
        text += decoder.decode();
        break;
      }
      byteCount += value.byteLength;
      if (byteCount > maximumBytes) {
        await reader.cancel("Relay response exceeds client size limit.");
        throw new Error("Relay response exceeds client size limit.");
      }
      text += decoder.decode(value, { stream: true });
    }
  } finally {
    reader.releaseLock();
  }
  if (byteCount > maximumBytes) {
    throw new Error("Relay response exceeds client size limit.");
  }
  return text;
}

function normalizedTimeout(value) {
  const timeout = Number(value);
  if (!Number.isFinite(timeout) || timeout <= 0 || timeout > MAX_TIMEOUT_MS) {
    throw new TypeError(`Relay timeout must be between 1 and ${MAX_TIMEOUT_MS} milliseconds.`);
  }
  return Math.ceil(timeout);
}

function normalizedPort(value) {
  const port = Number(value);
  if (!Number.isSafeInteger(port) || port < 1 || port > 65_535) {
    throw new TypeError("Relay client default TCP port must be between 1 and 65535.");
  }
  return port;
}

function normalizedByteBudget(value, label, absoluteMaximum) {
  const bytes = Number(value);
  if (!Number.isSafeInteger(bytes) || bytes < 1_024 || bytes > absoluteMaximum) {
    throw new TypeError(
      `Relay client ${label} budget must be between 1024 and ${absoluteMaximum} bytes.`
    );
  }
  return bytes;
}

function redactedHTTPError(prefix, status, text) {
  return `${prefix} HTTP ${status}: ${responseClassification(text)}`;
}

function responseClassification(text) {
  const byteCount = new TextEncoder().encode(text).byteLength;
  const trimmed = text.trim();
  if (trimmed.length === 0) {
    return "empty response";
  }
  if (looksLikeHTML(trimmed)) {
    return `html response (${byteCount} bytes)`;
  }
  if (looksLikeJSON(trimmed)) {
    return `json response (${byteCount} bytes)`;
  }
  return `non-json response (${byteCount} bytes)`;
}

function looksLikeHTML(text) {
  return /^<!doctype\s+html/i.test(text) || /^<html[\s>]/i.test(text);
}

function looksLikeJSON(text) {
  return /^[\[{]/.test(text);
}

async function blobLikeToText(data, maximumBytes = DEFAULT_MAX_RESPONSE_BYTES) {
  if (data == null) {
    return "";
  }
  if (typeof data.text === "function") {
    if (Number.isFinite(data.size) && data.size > maximumBytes) {
      throw new Error("Relay response exceeds client size limit.");
    }
    return data.text();
  }
  if (data instanceof ArrayBuffer) {
    if (data.byteLength > maximumBytes) {
      throw new Error("Relay response exceeds client size limit.");
    }
    return new TextDecoder("utf-8", { fatal: true }).decode(data);
  }
  if (ArrayBuffer.isView(data)) {
    if (data.byteLength > maximumBytes) {
      throw new Error("Relay response exceeds client size limit.");
    }
    return new TextDecoder("utf-8", { fatal: true }).decode(data);
  }
  return String(data);
}

function encodedRequest(request, maximumBytes) {
  const body = JSON.stringify(request);
  if (new TextEncoder().encode(body).byteLength > maximumBytes) {
    throw new Error("Relay request exceeds client size limit.");
  }
  return body;
}

function tryClose(socket) {
  try {
    socket.close?.();
  } catch {
    // Ignore close failures.
  }
}
