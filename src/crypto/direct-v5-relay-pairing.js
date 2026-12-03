import { equalBytes } from "../private-v2.js";
import { NoctweaveRelayClient } from "../relay-client.js";
import { copyDirectV5BootstrapResult, DirectV5Bootstrap, revokeDirectV5MessageActivation } from "./direct-v5-bootstrap.js";
import { DirectV5Invitation } from "./direct-v5-invitation.js";
import { DirectV5MessageSession, disposeDirectV5MessageSessionState } from "./direct-v5-message-session.js";
import { DirectV5RelayCarrier } from "./direct-v5-relay-carrier.js";
import { DirectV5RelayRouteExchange } from "./direct-v5-relay-route-exchange.js";

const PUBLIC_KEY_BYTES = 2592;
const SECRET_KEY_BYTES = 4896;
const LOOPBACK_HOSTS = ["127.0.0.1", "::1", "[::1]"];
const ADVANCED = Object.freeze({ type: "advanced" });
const constructionToken = Symbol("DirectV5RelayPairing");

/** Drives one fresh v5 exchange. Awaitable journal callbacks run at the durability boundaries. */
export class DirectV5RelayPairing {
  #bootstrap;
  #carrier;
  #context;
  #role;
  #authority;
  #endpoint;
  #relay;
  #reserve;
  #record;
  #messageActivation;
  #assertUsable;
  #signal;
  #allowInsecureLoopback;
  #expiresAt;
  #phase = { type: "unreserved", next: null };
  #advancing = false;

  constructor(token, options = {}) {
    if (token !== constructionToken) throw new TypeError("Use DirectV5RelayPairing.create().");
    this.#bootstrap = options.bootstrap;
    this.#carrier = options.carrier;
    this.#context = options.context;
    this.#role = options.role;
    this.#authority = options.authority;
    this.#endpoint = options.endpoint;
    this.#relay = options.relay;
    this.#reserve = options.reserve;
    this.#record = options.record;
    this.#messageActivation = options.messageActivation;
    this.#assertUsable = options.assertUsable;
    this.#signal = options.signal;
    this.#allowInsecureLoopback = options.allowInsecureLoopback;
    this.#expiresAt = options.expiresAt * 1_000;
  }

  /**
   * The caller must durably reserve the invite with reserve(context, role).
   * record(evidence, confirmation, context) commits authentication evidence and
   * any exact responder confirmation bytes. Resolve each callback after commit.
   * With message activation enabled, stageSession replaces record and commits
   * the directional state. An installRouting hook also requires both delivery
   * routes to authenticate and commit before the runner returns proof metadata.
   */
  static async create({
    invitation, expectedDigest, initiatorAuthorityKey, responderAuthorityKey, carrierSecret,
    role, authority, endpoint, bootstrap, relay, reserve, record, assertUsable, signal,
    messagePQC, stageSession, promoteSession, installRouting,
    allowInsecureLoopback = false
  }) {
    if (role !== "initiator" && role !== "responder") throw new TypeError("Direct v5 relay pairing role is invalid.");
    if (!(bootstrap instanceof DirectV5Bootstrap)) throw new TypeError("Direct v5 relay pairing requires its explicit bootstrap provider.");
    if (typeof reserve !== "function" || typeof record !== "function") {
      throw new TypeError("Direct v5 relay pairing requires durable reserve and record callbacks.");
    }
    if (assertUsable !== undefined && typeof assertUsable !== "function") {
      throw new TypeError("Direct v5 relay pairing requires a synchronous vault guard.");
    }
    let messageActivation = null;
    if (messagePQC !== undefined || stageSession !== undefined || promoteSession !== undefined || installRouting !== undefined) {
      if (!messagePQC || typeof stageSession !== "function" || typeof promoteSession !== "function") {
        throw new TypeError("Direct v5 message activation requires the provider and both durable hooks.");
      }
      if (installRouting !== undefined && typeof installRouting !== "function") {
        throw new TypeError("Direct v5 routing requires a durable installation hook.");
      }
      messageActivation = { pqc: messagePQC, stageSession, promoteSession, installRouting };
    }
    requireUsableLease(assertUsable, signal);
    const client = checkedRelayClient(relay, allowInsecureLoopback);
    const secret = copyBytes(carrierSecret, 32, "carrier secret");
    let authoritySigner;
    let endpointSigner;
    try {
      authoritySigner = copySigner(authority, "authority");
      endpointSigner = copySigner(endpoint, "endpoint");
      const { context, expiresAt } = await DirectV5Invitation.authenticateWithExpiry({
        bytes: invitation, expectedDigest, initiatorAuthorityKey, responderAuthorityKey,
        now: Math.floor(Date.now() / 1_000)
      });
      requireUnexpired(expiresAt * 1_000);
      const localPin = role === "initiator" ? context.initiatorAuthorityKey : context.responderAuthorityKey;
      if (!equalBytes(authoritySigner.publicKey, localPin) ||
          equalBytes(endpointSigner.publicKey, context.initiatorAuthorityKey) ||
          equalBytes(endpointSigner.publicKey, context.responderAuthorityKey)) {
        throw new TypeError("Direct v5 relay pairing local identity does not match the invitation role.");
      }
      const carrier = await DirectV5RelayCarrier.create({ invitationDigest: context.invitationDigest, expiresAt, secret, role });
      requireUnexpired(expiresAt * 1_000);
      requireUsableLease(assertUsable, signal);
      return new DirectV5RelayPairing(constructionToken, {
        context, carrier, role, authority: authoritySigner, endpoint: endpointSigner,
        bootstrap, relay: client, reserve, record, expiresAt, assertUsable, signal, messageActivation, allowInsecureLoopback
      });
    } catch (error) {
      authoritySigner?.secretKey.fill(0);
      endpointSigner?.secretKey.fill(0);
      throw error;
    } finally {
      secret.fill(0);
    }
  }

  async advance() {
    if (this.#advancing) throw new TypeError("Direct v5 relay pairing advance is already in progress.");
    this.#requireUsable();
    if (this.#phase.type === "complete") return authenticated(this.#phase.result);
    this.#advancing = true;
    try {
      const phase = this.#phase;
      switch (phase.type) {
      case "unreserved":
        if (phase.next === null) {
          if (this.#role === "initiator") {
            const { offer, state } = await this.#bootstrap.createOffer(this.#localInputs());
            phase.next = { type: "register", outbound: send("offer", offer, receive("answer", state)) };
            this.#clearBootstrapSigners();
          } else {
            phase.next = receive("offer");
          }
        }
        this.#requireUsable();
        await this.#reserve(structuredClone(this.#context), this.#role);
        this.#requireUsable();
        this.#phase = phase.next;
        break;
      case "register":
        await this.#relay.registerRendezvousTransportV2(this.#carrier.registrationRequest, this.#requestOptions());
        this.#requireUsable();
        this.#phase = phase.outbound;
        break;
      case "send":
        if (phase.append === null) {
          phase.append = await this.#carrier.seal(phase.frame, phase.stage);
          phase.frame.fill(0);
          this.#requireUsable();
        }
        if (!phase.accepted) {
          await this.#relay.appendRendezvousTransportV2(phase.append, this.#requestOptions());
          phase.accepted = true;
        }
        this.#requireUsable();
        if (phase.publicationToken !== null) {
          await this.#messageActivation.promoteSession(phase.publicationToken, phase.append);
          this.#requireUsable();
        }
        this.#phase = phase.next;
        if (phase.next.type === "complete") return authenticated(phase.next.result);
        break;
      case "receive": {
        const wire = await this.#receive(phase.stage);
        try {
          this.#requireUsable();
          if (wire === null) return { type: "waiting", stage: phase.stage };
          await this.#process(wire, phase);
          this.#requireUsable();
        } finally {
          wire?.fill(0);
        }
        break;
      }
      case "record": {
        const publicationToken = await this.#recordAuthentication(phase);
        this.#requireUsable();
        const complete = {
          type: "complete",
          result: this.#messageActivation === null ? phase.result : releaseRoot(phase.result)
        };
        const next = this.#messageActivation?.installRouting === undefined ? complete : {
          type: "routing", complete, sessionState: phase.sessionState, exchange: null, completion: null
        };
        this.#phase = phase.confirmation === null ? next : send(
          "confirmation", phase.confirmation, next, phase.confirmationAppend, publicationToken
        );
        if (this.#phase.type === "complete") return authenticated(complete.result);
        break;
      }
      case "routing": {
        if (phase.exchange === null) {
          phase.exchange = await DirectV5RelayRouteExchange.create({
            session: phase.sessionState,
            expiresAt: Math.floor(this.#expiresAt / 1_000),
            relay: this.#relay,
            allowInsecureLoopback: this.#allowInsecureLoopback,
            assertUsable: this.#assertUsable,
            signal: this.#signal
          });
          this.#requireUsable();
        }
        if (phase.completion === null) {
          const progress = await phase.exchange.advance();
          this.#requireUsable();
          if (progress.type !== "authenticated") return progress;
          phase.completion = progress.result;
        }
        await this.#messageActivation.installRouting(phase.completion);
        this.#requireUsable();
        this.#discardRouting(phase);
        this.#phase = phase.complete;
        return authenticated(phase.complete.result);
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

  async #recordAuthentication(phase) {
    const confirmation = phase.confirmation === null ? null : new Uint8Array(phase.confirmation);
    const { sessionRoot, ...proof } = phase.result;
    const result = structuredClone(proof);
    const context = structuredClone(this.#context);
    if (this.#messageActivation === null) {
      await this.#record(result, confirmation, context);
      return null;
    }
    if (phase.sessionState === null) {
      phase.sessionState = await DirectV5MessageSession.start({
        result: phase.result, localEndpoint: this.#endpoint, pqc: this.#messageActivation.pqc
      });
      this.#clearSigners();
      this.#requireUsable();
    }
    if (confirmation !== null && phase.confirmationAppend === null) {
      phase.confirmationAppend = await this.#carrier.seal(confirmation, "confirmation");
      this.#requireUsable();
    }
    const publicationToken = await this.#messageActivation.stageSession({
      result, confirmation, context, sessionState: phase.sessionState, confirmationAppend: phase.confirmationAppend
    });
    if (confirmation !== null ? publicationToken == null : publicationToken !== null) {
      throw new TypeError("Direct v5 message activation returned an invalid publication token.");
    }
    if (this.#messageActivation.installRouting === undefined) {
      disposeDirectV5MessageSessionState(phase.sessionState);
      phase.sessionState = null;
    }
    return publicationToken;
  }

  async #process(wire, { stage, state }) {
    switch (stage) {
    case "offer": {
      const answer = await this.#bootstrap.answerOffer({ ...this.#localInputs(), offer: wire });
      this.#phase = send("answer", answer.answer, receive("finish", answer.state));
      this.#clearBootstrapSigners();
      break;
    }
    case "answer": {
      const finish = await this.#bootstrap.finishOffer({ state, answer: wire });
      this.#phase = send("finish", finish.finish, receive("confirmation", finish.state));
      break;
    }
    case "finish": {
      const { confirmation, result } = await this.#bootstrap.confirmFinish({ state, finish: wire });
      this.#phase = record(confirmation, result);
      break;
    }
    case "confirmation": {
      const result = await this.#bootstrap.acceptConfirmation({ state, confirmation: wire });
      this.#phase = record(null, result);
      break;
    }
    }
  }

  async #receive(stage) {
    const request = this.#carrier.syncRequest(stage);
    let batch;
    try {
      batch = await this.#relay.syncRendezvousTransportV2(request, this.#requestOptions());
    } catch (error) {
      if (stage === "offer" && error?.code === "not-found") return null;
      throw error;
    }
    this.#requireUsable();
    const expectedWatermark = request.afterSequence + batch.frames.length;
    if (batch.hasMore || batch.frames.length > 1 || batch.nextSequence !== expectedWatermark ||
        batch.highWatermark !== expectedWatermark) {
      throw new TypeError("Direct v5 relay pairing received an invalid stage batch.");
    }
    if (batch.frames.length === 0) return null;
    return this.#carrier.open(batch.frames[0], stage);
  }

  #localInputs() {
    return { context: this.#context, authority: this.#authority, endpoint: this.#endpoint };
  }

  #clearSigners() {
    this.#authority.secretKey.fill(0);
    this.#endpoint.secretKey.fill(0);
  }

  #clearBootstrapSigners() {
    this.#authority.secretKey.fill(0);
    if (this.#messageActivation === null) this.#endpoint.secretKey.fill(0);
  }

  #requireUsable() {
    if (this.#phase.type === "stopped") throw this.#phase.error;
    try {
      requireUsableLease(this.#assertUsable, this.#signal);
      if (this.#phase.type !== "complete") requireUnexpired(this.#expiresAt);
      return;
    } catch (error) {
      this.#stop(error);
    }
  }

  #stop(error) {
    this.#discardPhase(this.#phase);
    this.#clearSigners();
    this.#phase = { type: "stopped", error };
    throw error;
  }

  #discardPhase(phase) {
    if (phase === null) return;
    switch (phase.type) {
    case "unreserved": this.#discardPhase(phase.next); break;
    case "register": this.#discardPhase(phase.outbound); break;
    case "send":
      phase.frame.fill(0);
      this.#discardPhase(phase.next);
      break;
    case "receive": this.#bootstrap.discard(phase.state); break;
    case "record":
      if (phase.sessionState !== null) disposeDirectV5MessageSessionState(phase.sessionState);
      phase.confirmation?.fill(0);
      releaseRoot(phase.result);
      break;
    case "routing":
      this.#discardRouting(phase);
      break;
    case "complete":
      releaseRoot(phase.result);
      break;
    }
  }

  #discardRouting(phase) {
    phase.exchange?.discard();
    disposeDirectV5MessageSessionState(phase.sessionState);
    phase.exchange = null;
    phase.sessionState = null;
    phase.completion = null;
  }

  #requestOptions() {
    this.#requireUsable();
    return { timeoutMs: Math.min(this.#relay.timeoutMs, this.#expiresAt - Date.now()), signal: this.#signal };
  }
}

function receive(stage, state) {
  return { type: "receive", stage, state };
}

function send(stage, frame, next, append = null, publicationToken = null) {
  return { type: "send", stage, frame, next, append, publicationToken, accepted: false };
}

function record(confirmation, result) {
  return { type: "record", confirmation, result, confirmationAppend: null, sessionState: null };
}

function authenticated(result) {
  return {
    type: "authenticated",
    result: Object.hasOwn(result, "sessionRoot") ? copyDirectV5BootstrapResult(result) : structuredClone(result)
  };
}

function releaseRoot(result) {
  const { sessionRoot, ...proof } = result;
  if (sessionRoot !== undefined) {
    sessionRoot.fill(0);
    revokeDirectV5MessageActivation(result);
  }
  return proof;
}

function requireUsableLease(assertUsable, signal) {
  signal?.throwIfAborted();
  const result = assertUsable?.();
  if (result !== undefined) {
    Promise.resolve(result).catch(() => {});
    throw new TypeError("Direct v5 vault guard must throw or return synchronously without a value.");
  }
}

function checkedRelayClient(relay, allowInsecureLoopback) {
  if (!(relay instanceof NoctweaveRelayClient)) {
    throw new TypeError("Direct v5 relay pairing requires a NoctweaveRelayClient.");
  }
  const address = { ...relay.endpoint };
  if (address.transport !== "http" ||
      (address.useTLS !== true && !(allowInsecureLoopback === true && LOOPBACK_HOSTS.includes(address.host)))) {
    throw new TypeError("Direct v5 relay pairing requires HTTPS or explicitly enabled HTTP numeric loopback.");
  }
  return new NoctweaveRelayClient(address, {
    policy: relay.policy, timeoutMs: relay.timeoutMs, authToken: relay.authToken, fetch: relay.fetch,
    crypto: relay.protocolCrypto
  });
}

function requireUnexpired(expiresAt) {
  if (Date.now() >= expiresAt) throw new TypeError("Direct v5 relay pairing invitation has expired.");
}

function copySigner(value, label) {
  return {
    publicKey: copyBytes(value?.publicKey, PUBLIC_KEY_BYTES, `${label} public key`),
    secretKey: copyBytes(value?.secretKey, SECRET_KEY_BYTES, `${label} secret key`)
  };
}

function copyBytes(value, length, label) {
  if (!(value instanceof Uint8Array) || value.byteLength !== length) {
    throw new TypeError(`Direct v5 relay pairing ${label} must be ${length} bytes.`);
  }
  return new Uint8Array(value);
}
