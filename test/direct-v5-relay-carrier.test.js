import assert from "node:assert/strict";
import { createCipheriv, createDecipheriv, createHash, hkdfSync } from "node:crypto";
import test from "node:test";
import {
  canonicalJsonBytes,
  DirectV5RelayCarrier,
  validateAppendRendezvousTransportV2Request,
  validateDeleteRendezvousTransportV2Request,
  validateRegisterRendezvousTransportV2Request,
  validateSyncRendezvousTransportV2Request
} from "../src/index.js";

const now = 1_800_000_000;
const expiresAt = now + 600;
const secret = new Uint8Array(32).fill(0x35);
const invitationDigest = new Uint8Array(48).fill(0x62);
const options = { invitationDigest, expiresAt, secret, now };
const relayBucketBytes = 65_536;
const plaintextBytes = relayBucketBytes - 28;
const stageCoordinates = [
  ["offer", "nw.direct-v5.offer", "initiator", 1],
  ["answer", "nw.direct-v5.answer", "responder", 1],
  ["finish", "nw.direct-v5.finish", "initiator", 2],
  ["confirmation", "nw.direct-v5.confirm", "responder", 2]
];

function derive(label, length = 32, scope = "nw.direct-v5.relay") {
  return Buffer.from(hkdfSync("sha384", secret, invitationDigest, `${scope}/${label}`, length));
}

function opaque(label, length) {
  return { rawValue: derive(label, length).toString("base64") };
}

function authenticatedData({ stage, frameId, sequence, laneId, routeCapability, scope = "nw.direct-v5.relay" }) {
  return canonicalJsonBytes({
    purpose: `${scope}.frame`, version: 5, stage,
    invitationDigest: Buffer.from(invitationDigest).toString("base64"),
    frameId: frameId.rawValue, laneId: laneId.rawValue, routeCapability: routeCapability.rawValue, sequence
  });
}

function bootstrapBytes(stage, type, content = "example bootstrap bytes") {
  const body = { type, version: 5, content };
  return canonicalJsonBytes(stage === "confirmation" ? body : { body });
}

function offerWire(plaintext, append, aad = authenticatedData({ ...append, ...append.frame, stage: "offer" })) {
  const nonce = Buffer.alloc(12, 0x36);
  const cipher = createCipheriv("aes-256-gcm", derive("offer/key"), nonce);
  cipher.setAAD(aad);
  const ciphertext = Buffer.concat([nonce, cipher.update(plaintext), cipher.final(), cipher.getAuthTag()]);
  return { ...append.frame, ciphertext: ciphertext.toString("base64") };
}

test("Direct v5 relay carrier matches the independent derivation, framing, and relay wire in both directions", async () => {
  const initiator = await DirectV5RelayCarrier.create({ ...options, role: "initiator" });
  const responder = await DirectV5RelayCarrier.create({ ...options, role: "responder" });
  const registration = initiator.registrationRequest;
  assert.deepEqual(registration, responder.registrationRequest);
  assert.deepEqual(validateRegisterRendezvousTransportV2Request(registration), registration);
  assert.deepEqual(registration, {
    version: 2, expiresAt: new Date(expiresAt * 1000).toISOString().replace(".000Z", "Z"),
    routeCapability: opaque("route"),
    lanes: ["initiator", "responder"].map((sender) => ({
      laneId: opaque(`${sender}/lane`), publishCapability: opaque(`${sender}/publish`),
      readCapability: opaque(`${sender}/read`), deleteCapability: opaque(`${sender}/delete`)
    }))
  });
  assert.deepEqual(initiator.deletionRequests(), registration.lanes.map(({ laneId, deleteCapability }) =>
    ({ routeCapability: registration.routeCapability, laneId, deleteCapability })));
  assert.deepEqual(initiator.deletionRequests().map(validateDeleteRendezvousTransportV2Request), initiator.deletionRequests());

  const frameIDs = new Set();
  for (const [stage, type, sender, sequence] of stageCoordinates) {
    const outbound = sender === "initiator" ? initiator : responder;
    const inbound = sender === "initiator" ? responder : initiator;
    const payload = bootstrapBytes(stage, type);
    const append = await outbound.seal(payload, stage);
    const sync = inbound.syncRequest(stage);
    assert.deepEqual(append, validateAppendRendezvousTransportV2Request(append));
    assert.deepEqual(sync, validateSyncRendezvousTransportV2Request(sync));
    assert.deepEqual(sync, {
      routeCapability: registration.routeCapability, laneId: opaque(`${sender}/lane`),
      readCapability: opaque(`${sender}/read`), afterSequence: sequence - 1, maxCount: 1
    });
    assert.deepEqual(append.routeCapability, registration.routeCapability);
    assert.deepEqual(append.laneId, sync.laneId);
    assert.deepEqual(append.publishCapability, opaque(`${sender}/publish`));
    assert.deepEqual(append.frame.frameId, opaque(`${stage}/id`, 16));
    assert.equal(append.frame.sequence, sequence);
    frameIDs.add(append.frame.frameId.rawValue);
    const wire = Buffer.from(append.frame.ciphertext, "base64");
    assert.equal(wire.byteLength, relayBucketBytes);
    const decipher = createDecipheriv("aes-256-gcm", derive(`${stage}/key`), wire.subarray(0, 12));
    decipher.setAAD(authenticatedData({ ...append, ...append.frame, stage }));
    decipher.setAuthTag(wire.subarray(-16));
    const clear = Buffer.concat([decipher.update(wire.subarray(12, -16)), decipher.final()]);
    assert.equal(clear.byteLength, plaintextBytes);
    assert.equal(clear.readUInt32BE(0), payload.byteLength);
    assert.deepEqual(clear.subarray(4, 4 + payload.byteLength), Buffer.from(payload));
    assert.ok(clear.subarray(4 + payload.byteLength).every((byte) => byte === 0));
    assert.deepEqual(await inbound.open(append.frame, stage), payload);
  }
  assert.equal(frameIDs.size, stageCoordinates.length);
});

test("Direct v5 relay carrier rejects incorrect roles, frame coordinates, stages, and ciphertext", async () => {
  const initiator = await DirectV5RelayCarrier.create({ ...options, role: "initiator" });
  const responder = await DirectV5RelayCarrier.create({ ...options, role: "responder" });
  const offer = bootstrapBytes("offer", "nw.direct-v5.offer");
  const append = await initiator.seal(offer, "offer");
  const second = await initiator.seal(offer, "offer");
  assert.deepEqual(second.frame.frameId, append.frame.frameId);
  assert.notEqual(second.frame.ciphertext, append.frame.ciphertext);
  await assert.rejects(initiator.open(append.frame, "offer"), /role and direction/);
  await assert.rejects(responder.seal(offer, "offer"), /role and direction/);
  assert.throws(() => initiator.syncRequest("finish"), /role and direction/);
  await assert.rejects(responder.open(append.frame, "finish"), /ID or sequence/);
  await assert.rejects(responder.open({ ...append.frame, sequence: 2 }, "offer"), /ID or sequence/);
  await assert.rejects(responder.open({ ...append.frame, frameId: opaque("finish/id", 16) }, "offer"), /ID or sequence/);
  await assert.rejects(responder.open({ ...append.frame, ciphertext: Buffer.alloc(16_384).toString("base64") }, "offer"), /fixed ciphertext bucket/);
  await assert.rejects(initiator.seal(offer, "unknown"), /stage is invalid/);
  await assert.rejects(initiator.seal(offer, "finish"), /expected bootstrap stage/);
  const wire = Buffer.from(append.frame.ciphertext, "base64");
  wire[33] ^= 1;
  await assert.rejects(responder.open({ ...append.frame, ciphertext: wire.toString("base64") }, "offer"), /authentication failed/);
  const anotherResponder = await DirectV5RelayCarrier.create({
    ...options, role: "responder", invitationDigest: new Uint8Array(48).fill(0xC7)
  });
  await assert.rejects(anotherResponder.open(append.frame, "offer"), /ID or sequence/);
});

test("Direct v5 relay carrier requires exact NCJ-1 and valid lengths and padding even on authenticated frames", async () => {
  const initiator = await DirectV5RelayCarrier.create({ ...options, role: "initiator" });
  const responder = await DirectV5RelayCarrier.create({ ...options, role: "responder" });
  const offer = Buffer.from(bootstrapBytes("offer", "nw.direct-v5.offer"));
  const append = await initiator.seal(offer, "offer");
  await assert.rejects(initiator.seal(new Uint8Array(), "offer"), /encoding or size/);
  await assert.rejects(initiator.seal(new Uint8Array(plaintextBytes - 3), "offer"), /encoding or size/);
  const max = plaintextBytes - 4;
  const overhead = bootstrapBytes("offer", "nw.direct-v5.offer", "").byteLength;
  const largest = bootstrapBytes("offer", "nw.direct-v5.offer", "x".repeat(max - overhead));
  assert.equal(largest.byteLength, max);
  assert.deepEqual(await responder.open((await initiator.seal(largest, "offer")).frame, "offer"), largest);

  for (const payload of [
    Buffer.concat([Buffer.from(" "), offer]),
    Buffer.from(`{"body":null,${offer.toString("utf8").slice(1)}`),
    bootstrapBytes("offer", "nw.direct-v4.offer"),
    canonicalJsonBytes({ body: { type: "nw.direct-v5.offer", version: 4 } })
  ]) {
    await assert.rejects(initiator.seal(payload, "offer"));
    const plaintext = Buffer.alloc(plaintextBytes);
    plaintext.writeUInt32BE(payload.byteLength);
    plaintext.set(payload, 4);
    await assert.rejects(responder.open(offerWire(plaintext, append), "offer"));
  }
  const plaintext = Buffer.alloc(plaintextBytes);
  await assert.rejects(responder.open(offerWire(plaintext, append), "offer"), /invalid length/);
  plaintext.writeUInt32BE(plaintextBytes - 3);
  await assert.rejects(responder.open(offerWire(plaintext, append), "offer"), /invalid length/);
  plaintext.writeUInt32BE(offer.byteLength);
  plaintext.set(offer, 4);
  plaintext[4 + offer.byteLength] = 1;
  await assert.rejects(responder.open(offerWire(plaintext, append), "offer"), /invalid padding/);
  plaintext[4 + offer.byteLength] = 0;
  const wrongAAD = authenticatedData({ ...append, ...append.frame, stage: "finish" });
  await assert.rejects(responder.open(offerWire(plaintext, append, wrongAAD), "offer"), /authentication failed/);
});

test("Direct v5 relay carrier requires a scoped secret, known role, and live relay expiry", async () => {
  for (const overrides of [
    { role: "offerer" }, { secret: new Uint8Array(32) }, { secret: secret.slice(1) },
    { invitationDigest: invitationDigest.slice(1) }, { expiresAt: now }, { expiresAt: expiresAt + 1 },
    { expiresAt: Number.MAX_SAFE_INTEGER }, { expiresAt: now + 0.5 }
  ]) {
    await assert.rejects(DirectV5RelayCarrier.create({ ...options, role: "initiator", ...overrides }));
  }
});

test("Direct v5 recovery carrier uses shared vectors and authenticates both grants and ready frames", async () => {
  const scope = "nw.direct-v5.relay-recovery";
  const initiator = await DirectV5RelayCarrier.create({ ...options, mode: "recovery", role: "initiator" });
  const responder = await DirectV5RelayCarrier.create({ ...options, mode: "recovery", role: "responder" });
  const bootstrap = await DirectV5RelayCarrier.create({ ...options, role: "initiator" });
  const routing = await DirectV5RelayCarrier.create({ ...options, mode: "routing", role: "initiator" });
  const registration = initiator.registrationRequest;
  assert.deepEqual(registration, responder.registrationRequest);
  assert.equal(registration.routeCapability.rawValue, "Rlb0RxsNpzZ++kHjxr0Aaap0wyRPZjbjY6gkpwfCKGI=");
  assert.deepEqual(registration.lanes.map(({ laneId }) => laneId.rawValue), [
    "V0S5AOxld+ods28B/PySlmWt/dHysPTjr9dELPyDQXQ=", "BsfUDFu82TvyOhK2reZVwiXi9vvBv/ox9DPDAG5ezNw="
  ]);
  for (const other of [bootstrap, routing]) {
    assert.notDeepEqual(registration.routeCapability, other.registrationRequest.routeCapability);
  }

  const coordinates = [
    ["initiator-recovery-grant", 0, 1, "grant", "soM6urcs9JmRjoATlAe+yA=="],
    ["responder-recovery-grant", 1, 1, "grant", "uAEmyqxFXOsZg3GGD7Z27Q=="],
    ["initiator-recovery-ready", 0, 2, "ready", "NcKCnxSifWHaVHX7wfB6Qw=="],
    ["responder-recovery-ready", 1, 2, "ready", "iBVzp7/r0Y4NUt7JS8dAOA=="]
  ];
  for (const [stage, laneIndex, sequence, kind, frameId] of coordinates) {
    const [outbound, inbound] = laneIndex === 0 ? [initiator, responder] : [responder, initiator];
    const { laneId, publishCapability, readCapability } = registration.lanes[laneIndex];
    const payload = canonicalJsonBytes({ body: { type: `nw.direct-v5.route-recovery-${kind}`, version: 5 } });
    const append = await outbound.seal(payload, stage);
    assert.deepEqual(append.routeCapability, registration.routeCapability);
    assert.deepEqual(append.laneId, laneId);
    assert.deepEqual(append.publishCapability, publishCapability);
    assert.equal(append.frame.sequence, sequence);
    assert.equal(append.frame.frameId.rawValue, frameId);
    assert.deepEqual(inbound.syncRequest(stage), {
      routeCapability: registration.routeCapability, laneId, readCapability, afterSequence: sequence - 1, maxCount: 1
    });
    const wire = Buffer.from(append.frame.ciphertext, "base64");
    const decipher = createDecipheriv("aes-256-gcm", derive(`${stage}/key`, 32, scope), wire.subarray(0, 12));
    assert.equal(wire.byteLength, relayBucketBytes);
    decipher.setAAD(authenticatedData({ ...append, ...append.frame, stage, scope }));
    decipher.setAuthTag(wire.subarray(-16));
    const clear = Buffer.concat([decipher.update(wire.subarray(12, -16)), decipher.final()]);
    assert.equal(clear.readUInt32BE(0), payload.byteLength);
    assert.deepEqual(clear.subarray(4, 4 + payload.byteLength), Buffer.from(payload));
    assert.deepEqual(await inbound.open(append.frame, stage), payload);
    await outbound.validateRecoveryAppend(append, payload, stage);
    await assert.rejects(outbound.validateRecoveryAppend(append, Uint8Array.of(1), stage), /anchored wire/);
    await assert.rejects(inbound.validateRecoveryAppend(append, payload, stage), /role and direction/);
    await assert.rejects(inbound.seal(payload, stage), /role and direction/);
    assert.throws(() => outbound.syncRequest(stage), /role and direction/);
  }

  const grant = canonicalJsonBytes({ body: { type: "nw.direct-v5.route-recovery-grant", version: 5 } });
  await assert.rejects(initiator.seal(grant, "initiator-recovery-ready"), /expected recovery stage/);
  await assert.rejects(bootstrap.seal(grant, "initiator-recovery-grant"), /stage is invalid/);
  const append = await initiator.seal(grant, "initiator-recovery-grant");
  await assert.rejects(initiator.validateRecoveryAppend({
    ...append, publishCapability: registration.lanes[1].publishCapability
  }, grant, "initiator-recovery-grant"), /local carrier lane/);
  await assert.rejects(responder.open(append.frame, "initiator-recovery-ready"), /ID or sequence/);

  const stage = "initiator-recovery-ready";
  const ready = canonicalJsonBytes({ body: { type: "nw.direct-v5.route-recovery-ready", version: 5 } });
  const readyAppend = await initiator.seal(ready, stage);
  const clear = Buffer.alloc(plaintextBytes);
  clear.writeUInt32BE(ready.byteLength);
  clear.set(ready, 4);
  const nonce = Buffer.alloc(12, 0x29);
  const cipher = createCipheriv("aes-256-gcm", derive(`${stage}/key`, 32, scope), nonce);
  cipher.setAAD(authenticatedData({ ...readyAppend, ...readyAppend.frame, stage, scope }));
  const fixed = Buffer.concat([nonce, cipher.update(clear), cipher.final(), cipher.getAuthTag()]);
  assert.equal(createHash("sha384").update(fixed).digest("base64"),
    "W0kvmZHE+MvityznyAY9x2/G8hZQiFOyET2YHyyeODAxlFEZ1p9/RaK/GsRE1Y4I");
  assert.deepEqual(await responder.open({ ...readyAppend.frame, ciphertext: fixed.toString("base64") }, stage), ready);
});
