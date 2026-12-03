import assert from "node:assert/strict";
import { createDecipheriv, hkdfSync } from "node:crypto";
import test from "node:test";
import {
  base64, canonicalJsonBytes, createOpaqueReceiveRouteV2, createOpaqueRouteIdempotencyKeyV2,
  createOpaqueRouteProofNonceV2, DirectV5RelayCarrier, DirectV5RelayRouteExchange, makeOpaqueRouteRenewRequestV2,
  NoctweaveRelayClient, renewOpaqueReceiveRouteV2, swiftISODate, WebCryptoPrimitives
} from "../src/index.js";
import { copyDirectV5RelayRouteCompletion } from "../src/crypto/direct-v5-relay-route-exchange.js";
import {
  directV5LeaseControlAccess, directV5MessageRouteAccess, directV5RouteLeaseControlType, exportDirectV5MessageSessionState
} from "../src/crypto/direct-v5-message-session.js";
import { acceptDirectV5RouteLeaseControl, createDirectV5RouteLeaseControl } from "../src/crypto/direct-v5-route-lease-control.js";
import { directV5SessionFixture } from "./helpers/direct-v5-session-fixture.js";

function success({ requestID, module, version, method }, body) {
  return Response.json({ requestID, module, version, method, status: "success", body, error: null });
}

function fakeRelay({ loseFirstResponse = false, replaceFirstLease = false } = {}) {
  const crypto = new WebCryptoPrimitives();
  const attempts = { register: [], create: [], append: [], sync: [] };
  const routes = new Map();
  const lanes = new Map();
  let registration;
  const relay = new NoctweaveRelayClient("https://relay.example", { fetch: async (_url, init) => {
    const request = JSON.parse(init.body);
    const { module, method, body } = request;
    attempts[method].push(body);
    if (module === "nw.opaque-route") {
      assert.equal(method, "create");
      const id = body.request.routeID.rawValue;
      const route = await createOpaqueReceiveRouteV2({
        crypto, request: body.request, presentedRenewCapability: body.renewCapability,
        existing: routes.get(id), confidentialTransport: true, receivedAt: swiftISODate()
      });
      routes.set(id, route);
      if (loseFirstResponse && attempts.create.length === 1) throw new Error("Lost create acknowledgement");
      if (replaceFirstLease && attempts.create.length === 1) {
        const expiresAt = swiftISODate(new Date(Date.parse(route.lease.expiresAt) + 3_600_000));
        return success(request, { route: { ...route, lease: { ...route.lease, expiresAt } } });
      }
      return success(request, { route });
    }
    assert.equal(module, "nw.rendezvous-transport");
    if (method === "register") {
      if (registration === undefined) {
        registration = body;
        for (const lane of body.lanes) lanes.set(lane.laneId.rawValue, { lane, frame: null });
        if (loseFirstResponse) throw new Error("Lost registration acknowledgement");
      } else {
        assert.deepEqual(body, registration);
      }
      return success(request, {});
    }
    const lane = lanes.get(body.laneId.rawValue);
    assert.deepEqual(body.routeCapability, registration.routeCapability);
    if (method === "append") {
      assert.deepEqual(body.publishCapability, lane.lane.publishCapability);
      assert.equal(body.frame.sequence, 1);
      if (lane.frame !== null) assert.deepEqual(body.frame, lane.frame);
      lane.frame = body.frame;
      if (loseFirstResponse && attempts.append.length === 1) throw new Error("Lost append acknowledgement");
      return success(request, {});
    }
    assert.equal(method, "sync");
    assert.deepEqual(body.readCapability, lane.lane.readCapability);
    assert.equal(body.afterSequence, 0);
    assert.equal(body.maxCount, 1);
    const frames = lane.frame === null ? [] : [lane.frame];
    return success(request, { batch: { frames, highWatermark: frames.length, nextSequence: frames.length, hasMore: false } });
  } });
  return { relay, attempts, replaceFrame: ({ laneId, frame }) => { lanes.get(laneId.rawValue).frame = frame; } };
}

function receiveOpaqueRouteGrant(session, record) {
  const snapshot = exportDirectV5MessageSessionState(session.sessionState);
  const routingSeed = hkdfSync("sha384", Buffer.concat([snapshot.sendChain, snapshot.receiveChain]),
    snapshot.transcriptHash, "nw.direct-v5.relay-route/key", 32);
  const invitationDigest = session.context.invitationDigest;
  const stage = "initiator-route";
  const derive = (name, length) => Buffer.from(hkdfSync("sha384", routingSeed, invitationDigest, `nw.direct-v5.relay-route/${name}`, length));
  assert.equal(record.routeCapability.rawValue, derive("route", 32).toString("base64"));
  assert.equal(record.frame.frameId.rawValue, derive(`${stage}/id`, 16).toString("base64"));
  const combined = Buffer.from(record.frame.ciphertext, "base64");
  assert.equal(combined.length, 65_536);
  const decipher = createDecipheriv("aes-256-gcm", derive(`${stage}/key`, 32), combined.subarray(0, 12));
  decipher.setAAD(canonicalJsonBytes({
    purpose: "nw.direct-v5.relay-route.frame", version: 5, stage, invitationDigest: base64(invitationDigest),
    routeCapability: record.routeCapability.rawValue, laneId: record.laneId.rawValue,
    frameId: record.frame.frameId.rawValue, sequence: 1
  }));
  decipher.setAuthTag(combined.subarray(-16));
  const plaintext = Buffer.concat([decipher.update(combined.subarray(12, -16)), decipher.final()]);
  const length = plaintext.readUInt32BE(0);
  const grant = JSON.parse(plaintext.subarray(4, 4 + length).toString("utf8"));
  assert.equal(grant.body.type, "nw.direct-v5.route-grant");
  assert.equal(grant.body.sender, "initiator");
  assert.equal(grant.body.route.routeID.rawValue, Buffer.from(hkdfSync("sha384", routingSeed,
    snapshot.transcriptHash, "nw.direct-v5.application-route/initiator", 32)).toString("base64"));
  return grant.body.route;
}

test("Direct v5 routing exchanges only peer send credentials and retries exact relay records", async () => {
  const fixture = await directV5SessionFixture();
  const { relay, attempts } = fakeRelay({ loseFirstResponse: true });
  const expiresAt = Math.floor(Date.now() / 1_000) + 300;
  const initiator = await DirectV5RelayRouteExchange.create({ session: fixture.initiator.sessionState, relay, expiresAt });
  const responder = await DirectV5RelayRouteExchange.create({ session: fixture.responder.sessionState, relay, expiresAt });
  try {
    await assert.rejects(initiator.advance(), /Lost registration acknowledgement/);
    assert.deepEqual(await initiator.advance(), { type: "advanced" });
    await responder.advance();
    await assert.rejects(initiator.advance(), /Lost create acknowledgement/);
    await initiator.advance();
    await responder.advance();
    await assert.rejects(initiator.advance(), /Lost append acknowledgement/);
    await initiator.advance();
    assert.deepEqual(await initiator.advance(), { type: "waiting" });
    await responder.advance();
    const received = await initiator.advance();
    const replied = await responder.advance();
    assert.equal(received.type, "authenticated");
    assert.equal(replied.type, "authenticated");
    assert.deepEqual(attempts.register[0], attempts.register[1]);
    assert.deepEqual(attempts.create[0], attempts.create[1]);
    assert.deepEqual(attempts.append[0], attempts.append[1]);

    const route = receiveOpaqueRouteGrant(fixture.initiator, attempts.append[0]);
    assert.deepEqual(route, replied.result.peerSendRoute);
    assert.equal(route.routeID.rawValue, received.result.localReceiveRoute.route.routeID.rawValue);
    assert.notEqual(received.result.peerSendRoute.routeID.rawValue, route.routeID.rawValue);
    const privateCapabilities = received.result.localReceiveRoute.clientCapabilities;
    assert.equal(route.sendCapability.rawValue, privateCapabilities.sendCapability.rawValue);
    const clearGrant = JSON.stringify(route);
    for (const field of ["readCredential", "renewCapability", "teardownCapability"]) {
      assert.ok(!clearGrant.includes(privateCapabilities[field].rawValue));
    }
    const trusted = copyDirectV5RelayRouteCompletion(received.result);
    assert.deepEqual(trusted.invitationDigest, fixture.context.invitationDigest);
    assert.deepEqual(trusted.peerSendRoute.routeID, replied.result.localReceiveRoute.route.routeID);
    received.result.transcriptHash.fill(0);
    assert.deepEqual(copyDirectV5RelayRouteCompletion(received.result), trusted);
    assert.throws(() => copyDirectV5RelayRouteCompletion(structuredClone(received.result)), /verified route exchange/);
    assert.equal(exportDirectV5MessageSessionState(fixture.initiator.sessionState).sendCounter, 0);
    assert.equal(exportDirectV5MessageSessionState(fixture.responder.sessionState).receiveCounter, 0);
    initiator.discard();
    assert.throws(() => copyDirectV5RelayRouteCompletion(received.result), /verified route exchange/);
  } finally {
    initiator.discard();
    responder.discard();
    fixture.dispose();
  }
});

test("Direct v5 routing checks the exact acknowledged lease before disclosing its own send grant", async () => {
  const fixture = await directV5SessionFixture();
  const { relay, attempts } = fakeRelay({ replaceFirstLease: true });
  const expiresAt = Math.floor(Date.now() / 1_000) + 300;
  const session = fixture.initiator.sessionState;
  const exchange = await DirectV5RelayRouteExchange.create({ session, expiresAt, relay });
  try {
    await exchange.advance();
    await assert.rejects(exchange.advance(), /exact requested active lease/);
    assert.equal(attempts.append.length, 0);
    await exchange.advance();
    assert.deepEqual(attempts.create[0], attempts.create[1]);
    await exchange.advance();
    assert.equal(attempts.append.length, 1);

    const sent = await session.seal(Uint8Array.of(1));
    await assert.rejects(DirectV5RelayRouteExchange.create({ session: sent.state, expiresAt, relay }), /initial application counters/);
    await assert.rejects(DirectV5RelayRouteExchange.create({ session: {}, expiresAt, relay }), /authenticated message session/);
  } finally {
    exchange.discard();
    fixture.dispose();
  }
});

test("Direct v5 routing rejects a correctly signed peer grant that reuses any local credential", async () => {
  const fixture = await directV5SessionFixture();
  const { relay, attempts, replaceFrame } = fakeRelay();
  const expiresAt = Math.floor(Date.now() / 1_000) + 300;
  const initiator = await DirectV5RelayRouteExchange.create({ session: fixture.initiator.sessionState, relay, expiresAt });
  const responder = await DirectV5RelayRouteExchange.create({ session: fixture.responder.sessionState, relay, expiresAt });
  const signing = await directV5MessageRouteAccess(fixture.responder.sessionState);
  const carrierOptions = { invitationDigest: fixture.context.invitationDigest, secret: signing.routingSeed, expiresAt, mode: "routing" };
  const opener = await DirectV5RelayCarrier.create({ ...carrierOptions, role: "initiator" });
  const sealer = await DirectV5RelayCarrier.create({ ...carrierOptions, role: "responder" });
  try {
    for (let phase = 0; phase < 3; phase += 1) {
      await initiator.advance();
      await responder.advance();
    }
    const stage = "responder-route";
    const original = attempts.append[1];
    const grant = JSON.parse(new TextDecoder().decode(await opener.open(original.frame, stage)));
    grant.body.route.payloadKey = attempts.create[0].renewCapability;
    grant.endpointSignature = base64(signing.sign(grant.body));
    replaceFrame(await sealer.seal(canonicalJsonBytes(grant), stage));
    await assert.rejects(initiator.advance(), /credentials and payload keys must be independent/);
    replaceFrame(original);
    assert.equal((await initiator.advance()).type, "authenticated");
  } finally {
    signing.routingSeed.fill(0);
    opener.discard();
    sealer.discard();
    initiator.discard();
    responder.discard();
    fixture.dispose();
  }
});

test("Direct v5 lease controls bind the predecessor, installed serial and endpoint role", async () => {
  const fixture = await directV5SessionFixture();
  const { relay } = fakeRelay();
  const expiresAt = Math.floor(Date.now() / 1_000) + 300;
  const sender = fixture.initiator.sessionState;
  const receiver = fixture.responder.sessionState;
  const initiator = await DirectV5RelayRouteExchange.create({ session: sender, relay, expiresAt });
  const responder = await DirectV5RelayRouteExchange.create({ session: receiver, relay, expiresAt });
  try {
    for (let phase = 0; phase < 3; phase += 1) {
      await initiator.advance();
      await responder.advance();
    }
    const { localReceiveRoute: localRoute } = copyDirectV5RelayRouteCompletion((await initiator.advance()).result);
    const { peerSendRoute: peerRoute } = copyDirectV5RelayRouteCompletion((await responder.advance()).result);
    const { route, clientCapabilities } = localRoute;
    const signing = directV5LeaseControlAccess(sender);
    const { crypto } = signing;
    const renewalTime = Date.parse(route.lease.lastRenewedAt) + 1_000;
    const authorizedAt = swiftISODate(new Date(renewalTime));
    const newExpiry = swiftISODate(new Date(renewalTime + 86_400_000));
    const request = await makeOpaqueRouteRenewRequestV2({
      crypto, capabilities: clientCapabilities, current: route, newExpiry, authorizedAt,
      idempotencyKey: await createOpaqueRouteIdempotencyKeyV2(crypto), nonce: await createOpaqueRouteProofNonceV2(crypto)
    });
    const renewedRoute = await renewOpaqueReceiveRouteV2({
      crypto, current: route, request, presentedCapability: clientCapabilities.renewCapability,
      confidentialTransport: true, receivedAt: authorizedAt
    });
    const wire = await createDirectV5RouteLeaseControl({ session: sender, localRoute, renewedRoute });
    const installed = await acceptDirectV5RouteLeaseControl({ wire, session: receiver, peerRoute });
    const installedBinding = { session: receiver, peerRoute: installed.route, lastControlDigest: installed.digest };
    assert.deepEqual(installed.route, { ...peerRoute, routeRevision: 1, expiresAt: newExpiry });
    assert.deepEqual(await acceptDirectV5RouteLeaseControl({ wire, ...installedBinding }), installed);

    const prefix = Buffer.from(`\0${directV5RouteLeaseControlType}\0`);
    const { body } = JSON.parse(Buffer.from(wire.subarray(prefix.length)).toString("utf8"));
    const predecessor = Buffer.from(body.previousRouteDigest, "base64");
    predecessor[0] ^= 1;
    const fork = { ...body, previousRouteDigest: base64(predecessor) };
    const forkWire = Buffer.concat([prefix, canonicalJsonBytes({ body: fork, endpointSignature: base64(signing.sign(fork)) })]);
    await assert.rejects(acceptDirectV5RouteLeaseControl({ wire: forkWire, session: receiver, peerRoute }), /transition or fork/);
    await assert.rejects(acceptDirectV5RouteLeaseControl({ wire: forkWire, ...installedBinding }), /transition or fork/);
    assert.throws(() => signing.sign({ ...body, sender: "responder" }), /local endpoint/);
    await assert.rejects(acceptDirectV5RouteLeaseControl({ wire, session: sender, peerRoute }), /signature or binding/);
  } finally {
    initiator.discard();
    responder.discard();
    fixture.dispose();
  }
});

test("Direct v5 routing discard aborts an already started HTTP request and forbids subsequent requests", { timeout: 5_000 }, async () => {
  const fixture = await directV5SessionFixture();
  let entered;
  let requests = 0;
  const requested = new Promise((resolve) => { entered = resolve; });
  const relay = new NoctweaveRelayClient("https://relay.example", { timeoutMs: 1_000, fetch: (_url, init) => {
    requests += 1;
    return new Promise((_, reject) => {
      init.signal.addEventListener("abort", () => reject(init.signal.reason), { once: true });
      entered(init.signal);
    });
  } });
  const exchange = await DirectV5RelayRouteExchange.create({ session: fixture.initiator.sessionState,
    relay, expiresAt: Math.floor(Date.now() / 1_000) + 300 });
  try {
    const cancelled = assert.rejects(exchange.advance(), { name: "AbortError" });
    const signal = await requested;
    exchange.discard();
    const immediatelyAborted = signal.aborted;
    await cancelled;
    assert.equal(immediatelyAborted, true);
    await assert.rejects(exchange.advance(), { name: "AbortError" });
    assert.equal(requests, 1);
  } finally {
    exchange.discard();
    fixture.dispose();
  }
});
