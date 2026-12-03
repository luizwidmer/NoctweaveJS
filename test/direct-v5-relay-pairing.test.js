import assert from "node:assert/strict";
import { existsSync } from "node:fs";
import test from "node:test";
import {
  DirectV5Bootstrap, DirectV5Invitation, DirectV5RelayPairing, NoctweaveOQSWasmAdapter, NoctweaveRelayClient
} from "../src/index.js";

const wasmModulePath = new URL("../wasm/dist/noctweave_oqs.js", import.meta.url);
const skip = !existsSync(wasmModulePath);

async function pairingInputs() {
  const factory = (await import(wasmModulePath)).default;
  const pqc = await NoctweaveOQSWasmAdapter.fromFactoryForProfile(factory, "ML-KEM-1024/ML-DSA-87");
  const initiatorAuthority = pqc.generateSigningKeypair();
  const responderAuthority = pqc.generateSigningKeypair();
  const initiatorEndpoint = pqc.generateSigningKeypair();
  const responderEndpoint = pqc.generateSigningKeypair();
  const initiatorAuthorityKey = initiatorAuthority.publicKey;
  const responderAuthorityKey = responderAuthority.publicKey;
  const issuedAt = Math.floor(Date.now() / 1_000);
  const expiresAt = issuedAt + 600;
  const { bytes: invitation, digest: expectedDigest } = await DirectV5Invitation.create({
    initiatorAuthorityKey, responderAuthorityKey, issuedAt, expiresAt
  });
  const context = { invitation, expectedDigest, initiatorAuthorityKey, responderAuthorityKey, carrierSecret: new Uint8Array(32).fill(0xa1) };
  return {
    expiresAt,
    initiator: {
      ...context, role: "initiator", authority: initiatorAuthority, endpoint: initiatorEndpoint,
      bootstrap: new DirectV5Bootstrap({ pqc })
    },
    responder: {
      ...context, role: "responder", authority: responderAuthority, endpoint: responderEndpoint,
      bootstrap: new DirectV5Bootstrap({ pqc })
    }
  };
}

function response({ requestID, module, version, method }, body, error = null) {
  return Response.json({ requestID, module, version, method, status: error === null ? "success" : "error", body, error });
}

function testRelay() {
  const events = [];
  const appendAttempts = [];
  const lanes = new Map();
  let route = null;
  const relay = new NoctweaveRelayClient("https://relay.example", { fetch: async (_url, init) => {
    const request = JSON.parse(init.body);
    assert.equal(request.module, "nw.rendezvous-transport");
    const { method, body } = request;
    events.push(method);
    if (method === "register") {
      assert.equal(route, null);
      route = body.routeCapability.rawValue;
      for (const lane of body.lanes) lanes.set(lane.laneId.rawValue, { registration: lane, frames: [] });
      return response(request, {});
    }
    if (route === null) return response(request, null, { code: "not-found", message: "Lane unavailable", retryable: false });
    assert.equal(body.routeCapability.rawValue, route);
    const lane = lanes.get(body.laneId.rawValue);
    assert.ok(lane);
    if (method === "append") {
      assert.deepEqual(body.publishCapability, lane.registration.publishCapability);
      appendAttempts.push(body);
      const index = body.frame.sequence - 1;
      if (index === lane.frames.length) {
        lane.frames.push(body.frame);
        if (appendAttempts.length === 1 || (lanes.size === 2 &&
            lane === [...lanes.values()][1] && body.frame.sequence === 2)) {
          throw new Error("response lost after durable append");
        }
      } else {
        assert.deepEqual(body.frame, lane.frames[index]);
      }
      return response(request, {});
    }
    assert.equal(method, "sync");
    assert.equal(body.maxCount, 1);
    assert.deepEqual(body.readCapability, lane.registration.readCapability);
    const frames = lane.frames.slice(body.afterSequence, body.afterSequence + body.maxCount);
    const nextSequence = body.afterSequence + frames.length;
    return response(request, { batch: {
      frames, highWatermark: lane.frames.length, nextSequence, hasMore: lane.frames.length > nextSequence
    } });
  } });
  return { relay, events, appendAttempts };
}

test("Direct v5 relay pairing journals both roles and retries exact append records after ambiguous responses", { skip }, async () => {
  const inputs = await pairingInputs();
  const { relay, events, appendAttempts } = testRelay();
  let enteredReserve;
  let finishReserve;
  let responderRecords = 0;
  let vaultLeaseIsCurrent = true;
  const revokedLease = new Error("Application vault lease was invalidated.");
  const reserveStarted = new Promise((resolve) => { enteredReserve = resolve; });
  const releaseReserve = new Promise((resolve) => { finishReserve = resolve; });
  const initiator = await DirectV5RelayPairing.create({
    ...inputs.initiator, relay,
    assertUsable: () => {
      if (!vaultLeaseIsCurrent) throw revokedLease;
    },
    reserve: async (context, role) => {
      assert.equal(role, "initiator");
      assert.deepEqual(context.invitationDigest, inputs.initiator.expectedDigest);
      events.push("reserve initiator");
      enteredReserve();
      await releaseReserve;
    },
    record: async (result, confirmation) => {
      assert.equal(result.role, "initiator");
      assert.equal(confirmation, null);
      events.push("record initiator");
    }
  });
  const responder = await DirectV5RelayPairing.create({
    ...inputs.responder, relay,
    reserve: async (context, role) => {
      assert.equal(role, "responder");
      assert.deepEqual(context.invitationDigest, inputs.responder.expectedDigest);
      events.push("reserve responder");
    },
    record: async (result, confirmation) => {
      assert.equal(result.role, "responder");
      assert.ok(confirmation.byteLength > 0);
      responderRecords += 1;
      events.push("record responder");
      confirmation.fill(0);
      if (responderRecords === 1) throw new Error("temporary journal failure");
    }
  });

  assert.deepEqual(await responder.advance(), { type: "advanced" });
  assert.deepEqual(await responder.advance(), { type: "waiting", stage: "offer" });
  const reserving = initiator.advance();
  await reserveStarted;
  await assert.rejects(initiator.advance(), /already in progress/);
  assert.deepEqual(events, ["reserve responder", "sync", "reserve initiator"]);
  finishReserve();
  assert.deepEqual(await reserving, { type: "advanced" });
  assert.deepEqual(await initiator.advance(), { type: "advanced" });
  await assert.rejects(initiator.advance(), /response lost after durable append/);
  assert.deepEqual(await initiator.advance(), { type: "advanced" });
  assert.deepEqual(appendAttempts[0], appendAttempts[1]);

  assert.deepEqual(await responder.advance(), { type: "advanced" });
  assert.deepEqual(await responder.advance(), { type: "advanced" });
  assert.deepEqual(await initiator.advance(), { type: "advanced" });
  assert.deepEqual(await initiator.advance(), { type: "advanced" });
  assert.deepEqual(await responder.advance(), { type: "advanced" });
  assert.equal(appendAttempts.length, 4);
  await assert.rejects(responder.advance(), /temporary journal failure/);
  assert.deepEqual(await initiator.advance(), { type: "waiting", stage: "confirmation" });
  assert.equal(appendAttempts.length, 4);
  assert.deepEqual(await responder.advance(), { type: "advanced" });
  await assert.rejects(responder.advance(), /response lost after durable append/);
  const responderResult = await responder.advance();
  assert.equal(responderResult.type, "authenticated");
  assert.deepEqual(appendAttempts[4], appendAttempts[5]);
  assert.equal(responderRecords, 2);

  assert.deepEqual(await initiator.advance(), { type: "advanced" });
  const initiatorResult = await initiator.advance();
  assert.equal(initiatorResult.type, "authenticated");
  assert.equal(initiatorResult.result.role, "initiator");
  assert.deepEqual(responderResult.result, { ...initiatorResult.result, role: "responder" });
  const originalRoot = initiatorResult.result.sessionRoot.slice();
  initiatorResult.result.sessionRoot.fill(0);
  assert.deepEqual((await initiator.advance()).result.sessionRoot, originalRoot);
  assert.equal(events.at(-1), "record initiator");

  const eventCount = events.length;
  vaultLeaseIsCurrent = false;
  await assert.rejects(initiator.advance(), (error) => error === revokedLease);
  vaultLeaseIsCurrent = true;
  await assert.rejects(initiator.advance(), (error) => error === revokedLease);
  assert.equal(events.length, eventCount);
});

test("Direct v5 relay pairing aborts an active HTTP request and stops future advances", { skip, timeout: 5_000 }, async () => {
  const { initiator } = await pairingInputs();
  const controller = new AbortController();
  const reason = new DOMException("The application vault was locked.", "AbortError");
  let fetchStarted;
  let abortEvents = 0;
  let reservations = 0;
  let requests = 0;
  const requestStarted = new Promise((resolve) => { fetchStarted = resolve; });
  const relay = new NoctweaveRelayClient("https://relay.example", { timeoutMs: 1_000, fetch: (_url, init) => {
    requests += 1;
    assert.equal(JSON.parse(init.body).method, "register");
    return new Promise((_, reject) => {
      init.signal.addEventListener("abort", () => {
        abortEvents += 1;
        reject(init.signal.reason);
      }, { once: true });
      fetchStarted(init.signal);
    });
  } });
  const options = {
    ...initiator, relay, signal: controller.signal,
    reserve: async () => { reservations += 1; },
    record: async () => assert.fail("An aborted pairing must not record a receipt.")
  };
  const runner = await DirectV5RelayPairing.create(options);
  assert.deepEqual(await runner.advance(), { type: "advanced" });
  const completion = assert.rejects(runner.advance(), (error) => error === reason);
  const activeSignal = await requestStarted;
  assert.equal(activeSignal.aborted, false);
  controller.abort(reason);
  const propagatedReason = activeSignal.reason;
  const immediatelyAborted = activeSignal.aborted;

  await completion;
  assert.equal(immediatelyAborted, true);
  assert.equal(propagatedReason, reason);
  assert.equal(abortEvents, 1);
  await assert.rejects(runner.advance(), (error) => error === reason);
  await assert.rejects(DirectV5RelayPairing.create(options), (error) => error === reason);
  assert.equal(requests, 1);
  assert.equal(reservations, 1);
});

test("Direct v5 relay pairing fails before transport on missing durability callbacks, insecure endpoints, and expiry", { skip }, async (t) => {
  const { initiator: inputs, responder, expiresAt } = await pairingInputs();
  const noFetch = async () => assert.fail("A relay request must not be sent.");
  const relay = new NoctweaveRelayClient("https://relay.example", { fetch: noFetch });
  await assert.rejects(DirectV5RelayPairing.create({ ...inputs, relay }), /durable reserve and record callbacks/);
  const options = { ...inputs, relay, reserve: async () => {}, record: async () => {} };
  await assert.rejects(DirectV5RelayPairing.create({
    ...options, assertUsable: async () => { throw new Error("stale lease"); }
  }), /vault guard must throw or return synchronously/);
  await assert.rejects(DirectV5RelayPairing.create({ ...options, authority: responder.authority }), /invitation role/);
  await assert.rejects(DirectV5RelayPairing.create({
    ...options, relay: new NoctweaveRelayClient("http://relay.example", { fetch: noFetch }), allowInsecureLoopback: true
  }), /requires HTTPS/);
  let openedSockets = 0;
  const WebSocket = class { constructor() { openedSockets += 1; } };
  for (const relayURL of ["wss://relay.example", "wss://127.0.0.1:9340", "ws://127.0.0.1:9340"]) {
    await assert.rejects(DirectV5RelayPairing.create({
      ...options, relay: new NoctweaveRelayClient(relayURL, { fetch: noFetch, WebSocket }), allowInsecureLoopback: true
    }), /requires HTTPS/);
  }
  assert.equal(openedSockets, 0);
  const loopback = new NoctweaveRelayClient("http://127.0.0.1:9340", { fetch: noFetch });
  await assert.rejects(DirectV5RelayPairing.create({ ...options, relay: loopback }), /requires HTTPS/);
  let clock = Date.now();
  t.mock.method(Date, "now", () => clock);
  const runner = await DirectV5RelayPairing.create({
    ...options, relay: loopback, allowInsecureLoopback: true,
    reserve: async () => { clock = expiresAt * 1_000; }
  });
  await assert.rejects(runner.advance(), /invitation has expired/);
  clock -= 1_000;
  await assert.rejects(runner.advance(), /invitation has expired/);
});
