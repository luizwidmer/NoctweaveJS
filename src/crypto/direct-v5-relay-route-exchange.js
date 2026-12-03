import { createOpaqueRouteLeaseV2, createOpaqueRoutePolicyV2, makeOpaqueRouteCreateRequestV2 } from "../opaque-route-v2.js";
import { createLocalOpaqueReceiveRouteV2, createOpaqueSendRouteV2, validateOpaqueSendRouteV2 } from "../pairwise-opaque-route-v2.js";
import { cryptoRandomBytes, equalBytes, requireBase64, requireExactRecord } from "../private-v2.js";
import { NoctweaveRelayClient } from "../relay-client.js";
import { parseExactJSON } from "../strict-json.js";
import { directV5MessageRouteAccess } from "./direct-v5-message-session.js";
import { DirectV5RelayCarrier } from "./direct-v5-relay-carrier.js";
import { base64, canonicalJsonBytes, swiftISODate } from "./swift-canonical.js";
import { WebCryptoPrimitives } from "./webcrypto.js";

const TYPE = "nw.direct-v5.route-grant";
const SIGNATURE_BYTES = 4627;
const LEASE_SECONDS = 86_400;
const LEASE_POLICY = createOpaqueRoutePolicyV2({ paddingBucket: 4096, retentionBucket: 86_400, quotaBucket: 256 });
const BODY_FIELDS = ["type", "version", "profile", "generation", "relationshipId", "conversationId", "transcriptHash", "sender", "route"];
const LOOPBACK_HOSTS = ["127.0.0.1", "::1", "[::1]"];
const decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });
const constructionToken = Symbol("DirectV5RelayRouteExchange");
const inspection = Symbol.for("nodejs.util.inspect.custom");
const completions = new WeakMap();
const ADVANCED = Object.freeze({ type: "advanced" });
const WAITING = Object.freeze({ type: "waiting" });

/** Exchanges one receiver-owned opaque route per peer over the authenticated v5 routing carrier. */
export class DirectV5RelayRouteExchange {
  #binding;
  #relay;
  #endpoint;
  #carrier;
  #crypto;
  #assertUsable;
  #expiresAt;
  #externalSignal;
  #externalAbort;
  #abortController = new AbortController();
  #phase = "register";
  #advancing = false;
  #pendingCreate = null;
  #localReceiveRoute = null;
  #append = null;
  #completion = null;
  #stopped = false;
  #failure;

  constructor(token, options = {}) {
    if (token !== constructionToken) throw new TypeError("Use DirectV5RelayRouteExchange.create().");
    this.#binding = options.binding;
    this.#relay = options.relay;
    this.#endpoint = options.endpoint;
    this.#carrier = options.carrier;
    this.#crypto = options.webcrypto;
    this.#expiresAt = options.expiresAt * 1_000;
    this.#assertUsable = options.assertUsable;
    this.#externalSignal = options.signal;
    this.#externalAbort = () => this.discard(this.#externalSignal.reason);
    this.#externalSignal?.addEventListener("abort", this.#externalAbort, { once: true });
    if (this.#externalSignal?.aborted) this.#externalAbort();
  }

  static async create({
    session, expiresAt, relay, allowInsecureLoopback = false, assertUsable, signal, webcrypto = new WebCryptoPrimitives()
  }) {
    if (assertUsable !== undefined && typeof assertUsable !== "function") {
      throw new TypeError("Direct v5 route exchange requires a synchronous vault guard.");
    }
    requireUsableLease(assertUsable, signal);
    const client = checkedRelayClient(relay, allowInsecureLoopback, webcrypto);
    const endpoint = {
      ...client.endpoint, tlsCertificateFingerprintSHA256: null, directorySigningPublicKey: null
    };
    const binding = await directV5MessageRouteAccess(session);
    let carrier;
    try {
      if (binding.localRouteID === binding.peerRouteID) throw new TypeError("Direct v5 route IDs must be distinct.");
      carrier = await DirectV5RelayCarrier.create({
        invitationDigest: binding.invitationDigest, expiresAt, secret: binding.routingSeed, role: binding.role,
        webcrypto, mode: "routing"
      });
      binding.assertActive();
      requireUsableLease(assertUsable, signal);
      return new DirectV5RelayRouteExchange(constructionToken, {
        binding, relay: client, endpoint, carrier, webcrypto, expiresAt, assertUsable, signal
      });
    } catch (error) {
      carrier?.discard();
      throw error;
    } finally {
      binding.routingSeed.fill(0);
    }
  }

  async advance() {
    if (this.#advancing) throw new TypeError("Direct v5 route exchange advance is already in progress.");
    this.#requireUsable();
    if (this.#phase === "complete") return this.#authenticated();
    this.#advancing = true;
    try {
      switch (this.#phase) {
      case "register":
        await this.#relay.registerRendezvousTransportV2(this.#carrier.registrationRequest, this.#requestOptions());
        this.#requireUsable();
        this.#phase = "create";
        break;
      case "create":
        await this.#createRoute();
        this.#requireUsable();
        this.#phase = "append";
        break;
      case "append":
        await this.#relay.appendRendezvousTransportV2(this.#append, this.#requestOptions());
        this.#requireUsable();
        this.#phase = "sync";
        break;
      case "sync": {
        const peerSendRoute = await this.#receiveGrant();
        this.#requireUsable();
        if (peerSendRoute === null) return WAITING;
        const { clientCapabilities, payloadKey } = this.#localReceiveRoute;
        requireIndependentCredentials([
          ...Object.values(clientCapabilities), payloadKey, peerSendRoute.routeID, peerSendRoute.sendCapability, peerSendRoute.payloadKey
        ]);
        const { fields, invitationDigest, transcriptHash, role } = this.#binding;
        this.#completion = { evidence: {
          invitationDigest, relationshipId: fields.relationshipId, conversationId: fields.conversationId,
          transcriptHash, role, localReceiveRoute: this.#localReceiveRoute, peerSendRoute
        } };
        this.#phase = "complete";
        this.#carrier.discard();
        this.#append = null;
        this.#localReceiveRoute = null;
        return this.#authenticated();
      }
      }
      return ADVANCED;
    } catch (error) {
      this.#requireUsable();
      throw error;
    } finally {
      this.#advancing = false;
    }
  }

  discard(reason = new DOMException("Direct v5 route exchange was discarded.", "AbortError")) {
    if (this.#stopped) return;
    this.#stopped = true;
    this.#failure = reason;
    this.#externalSignal?.removeEventListener("abort", this.#externalAbort);
    this.#abortController.abort(reason);
    this.#carrier.discard();
    if (this.#completion !== null) this.#completion.evidence = null;
    this.#completion = null;
    this.#binding = null;
    this.#pendingCreate = null;
    this.#localReceiveRoute = null;
    this.#append = null;
  }

  async #createRoute() {
    if (this.#pendingCreate === null) {
      const pending = await prepareRoute(this.#crypto, this.#binding.localRouteID);
      this.#requireUsable();
      this.#pendingCreate = pending;
    }
    const { submission, clientCapabilities, payloadKey } = this.#pendingCreate;
    const route = await this.#relay.createOpaqueRoute(submission, this.#requestOptions());
    this.#requireUsable();
    if (!equalBytes(canonicalJsonBytes(route.lease), canonicalJsonBytes(submission.request.lease)) || route.status !== "active") {
      throw new TypeError("Direct v5 relay did not acknowledge the exact requested active lease.");
    }
    const parameters = { crypto: this.#crypto, relay: this.#endpoint, route, clientCapabilities, payloadKey };
    const localReceiveRoute = await createLocalOpaqueReceiveRouteV2(parameters);
    const sendRoute = await createOpaqueSendRouteV2(parameters);
    this.#requireUsable();
    const { fields, role } = this.#binding;
    const body = { type: TYPE, ...fields, sender: role, route: sendRoute };
    const endpointSignature = base64(this.#binding.sign(body));
    const grant = canonicalJsonBytes({ body, endpointSignature });
    try {
      const append = await this.#carrier.seal(grant, `${role}-route`);
      this.#requireUsable();
      this.#append = append;
      this.#localReceiveRoute = localReceiveRoute;
      this.#pendingCreate = null;
    } finally {
      grant.fill(0);
    }
  }

  async #receiveGrant() {
    const stage = `${this.#binding.peerRole}-route`;
    const request = this.#carrier.syncRequest(stage);
    const batch = await this.#relay.syncRendezvousTransportV2(request, this.#requestOptions());
    this.#requireUsable();
    if (batch.hasMore || batch.frames.length > 1 || batch.nextSequence !== batch.frames.length ||
        batch.highWatermark !== batch.frames.length) {
      throw new TypeError("Direct v5 route carrier returned an invalid grant batch.");
    }
    if (batch.frames.length === 0) return null;
    const wire = await this.#carrier.open(batch.frames[0], stage);
    try {
      this.#requireUsable();
      return verifyGrant(wire, this.#binding, this.#endpoint);
    } finally {
      wire.fill(0);
    }
  }

  #authenticated() {
    const result = structuredClone(this.#completion.evidence);
    Object.defineProperty(result, inspection, { value: () => "DirectV5RelayRouteCompletion(<redacted>)" });
    completions.set(result, this.#completion);
    return { type: "authenticated", result };
  }

  #requireUsable() {
    if (this.#stopped) throw this.#failure;
    try {
      requireUsableLease(this.#assertUsable, this.#abortController.signal);
      this.#binding.assertActive();
      if (this.#phase !== "complete" && Date.now() >= this.#expiresAt) {
        throw new TypeError("Direct v5 route exchange has expired.");
      }
    } catch (error) {
      this.discard(error);
      throw error;
    }
  }

  #requestOptions() {
    this.#requireUsable();
    return { timeoutMs: Math.min(this.#relay.timeoutMs, this.#expiresAt - Date.now()), signal: this.#abortController.signal };
  }
}

/** Internal vault boundary. Requires a genuine result and permits exact install retries. */
export function copyDirectV5RelayRouteCompletion(result) {
  const completion = completions.get(result);
  if (!completion?.evidence) throw new TypeError("Direct v5 vault installation requires a verified route exchange.");
  return structuredClone(completion.evidence);
}

async function prepareRoute(crypto, routeId) {
  const clientCapabilities = {
    routeID: { rawValue: routeId }, sendCapability: await randomCredential(crypto), readCredential: await randomCredential(crypto),
    renewCapability: await randomCredential(crypto), teardownCapability: await randomCredential(crypto)
  };
  const payloadKey = await randomCredential(crypto);
  requireIndependentCredentials([...Object.values(clientCapabilities), payloadKey]);
  const issuedAt = Math.floor(Date.now() / 1_000);
  const lease = createOpaqueRouteLeaseV2({
    issuedAt: swiftISODate(new Date(issuedAt * 1_000)), expiresAt: swiftISODate(new Date((issuedAt + LEASE_SECONDS) * 1_000)),
    policy: LEASE_POLICY
  });
  const request = await makeOpaqueRouteCreateRequestV2({
    crypto, capabilities: clientCapabilities, lease,
    idempotencyKey: await randomCredential(crypto), nonce: await randomCredential(crypto)
  });
  return { submission: { request, renewCapability: clientCapabilities.renewCapability }, clientCapabilities, payloadKey };
}

function verifyGrant(wire, binding, endpoint) {
  let grant;
  try {
    grant = parseExactJSON(decoder.decode(wire), { maximumDepth: 8, canonicalNumbers: true });
  } catch {
    throw new TypeError("Direct v5 route grant must use exact NCJ-1 encoding.");
  }
  requireExactRecord(grant, ["body", "endpointSignature"], [], "Direct v5 route grant");
  requireExactRecord(grant.body, BODY_FIELDS, [], "Direct v5 route grant body");
  const { body } = grant;
  if (!equalBytes(wire, canonicalJsonBytes(grant)) || body.type !== TYPE || body.sender !== binding.peerRole ||
      Object.entries(binding.fields).some(([key, value]) => body[key] !== value)) {
    throw new TypeError("Direct v5 route grant does not match the authenticated session.");
  }
  const endpointSignature = requireBase64(grant.endpointSignature, SIGNATURE_BYTES, "Direct v5 route grant endpoint signature");
  if (!binding.verify(body, endpointSignature)) throw new TypeError("Direct v5 route grant endpoint signature is invalid.");
  const route = validateOpaqueSendRouteV2(body.route);
  const issued = Date.parse(route.validFrom);
  const expires = Date.parse(route.expiresAt);
  const now = Date.now();
  requireIndependentCredentials([route.routeID, route.sendCapability, route.payloadKey]);
  if (!equalBytes(canonicalJsonBytes(body.route), canonicalJsonBytes(route)) ||
      !equalBytes(canonicalJsonBytes(route.relay), canonicalJsonBytes(endpoint)) ||
      !equalBytes(canonicalJsonBytes(route.policy), canonicalJsonBytes(LEASE_POLICY)) ||
      route.routeID.rawValue !== binding.peerRouteID || route.state !== "active" || route.routeRevision !== 0 ||
      route.priority !== 100 || route.testedAt !== route.validFrom ||
      expires - issued !== LEASE_SECONDS * 1_000 || issued > now || now >= expires) {
    throw new TypeError("Direct v5 peer route does not match the required initial lease and relay.");
  }
  return route;
}

function requireIndependentCredentials(credentials) {
  if (new Set(credentials.map(({ rawValue }) => rawValue)).size !== credentials.length) {
    throw new TypeError("Direct v5 route credentials and payload keys must be independent.");
  }
}

async function randomCredential(crypto) {
  const raw = new Uint8Array(await cryptoRandomBytes(crypto, 32));
  try {
    if (raw.every((byte) => byte === 0)) throw new TypeError("Direct v5 route randomness produced an invalid credential.");
    return { rawValue: base64(raw) };
  } finally {
    raw.fill(0);
  }
}

function requireUsableLease(assertUsable, signal) {
  signal?.throwIfAborted();
  const result = assertUsable?.();
  if (result !== undefined) {
    Promise.resolve(result).catch(() => {});
    throw new TypeError("Direct v5 vault guard must throw or return synchronously without a value.");
  }
}

function checkedRelayClient(relay, allowInsecureLoopback, crypto) {
  if (!(relay instanceof NoctweaveRelayClient)) throw new TypeError("Direct v5 route exchange requires a NoctweaveRelayClient.");
  const address = { ...relay.endpoint };
  if (address.transport !== "http" ||
      (!address.useTLS && !(allowInsecureLoopback === true && LOOPBACK_HOSTS.includes(address.host)))) {
    throw new TypeError("Direct v5 route exchange requires HTTPS or explicitly enabled HTTP numeric loopback.");
  }
  return new NoctweaveRelayClient(address, {
    policy: relay.policy, timeoutMs: relay.timeoutMs, authToken: relay.authToken, fetch: relay.fetch, crypto
  });
}
