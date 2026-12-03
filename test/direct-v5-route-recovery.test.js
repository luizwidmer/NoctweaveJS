import assert from "node:assert/strict";
import { createHash, hkdfSync } from "node:crypto";
import test from "node:test";
import {
  base64, canonicalJsonBytes, createOpaqueReceiveRouteV2, createOpaqueRouteClientCapabilityMaterialV2,
  createOpaqueRouteIdempotencyKeyV2, createOpaqueRouteLeaseV2, createOpaqueRoutePayloadKeyV2, createOpaqueRoutePolicyV2,
  createOpaqueRouteProofNonceV2, createOpaqueSendRouteV2, makeOpaqueRouteCreateRequestV2, swiftISODate, WebCryptoPrimitives
} from "../src/index.js";
import { disposeDirectV5MessageSessionState, exportDirectV5MessageSessionState } from "../src/crypto/direct-v5-message-session.js";
import {
  copyDirectV5RecoveryCarrierSecret, createDirectV5RecoveryAbandonment, createDirectV5RecoveryGrant,
  createDirectV5RecoveryInvitation, createDirectV5RecoveryReady, discardDirectV5RecoveryInvitation,
  openDirectV5RecoveryAbandonment, openDirectV5RecoveryGrant, openDirectV5RecoveryInvitation, openDirectV5RecoveryReady,
  prepareDirectV5RecoveryPair
} from "../src/crypto/direct-v5-route-recovery.js";
import { directV5SessionFixture } from "./helpers/direct-v5-session-fixture.js";

const relay = { host: "relay.example", port: 443, useTLS: true, transport: "http" };
const binding = Object.freeze({
  recoveryGeneration: 1, relay,
  initiatorPreviousRouteID: { rawValue: base64(new Uint8Array(32).fill(1)) },
  responderPreviousRouteID: { rawValue: base64(new Uint8Array(32).fill(2)) }
});

test("Direct v5 abandonment authenticates the exact invitation digest and peer endpoint", async (t) => {
  const fixture = await directV5SessionFixture();
  const unrelated = await directV5SessionFixture();
  t.after(() => { fixture.dispose(); unrelated.dispose(); });
  const session = fixture.initiator.sessionState;
  const peer = fixture.responder.sessionState;
  const invitationDigest = base64(new Uint8Array(48).fill(7));
  const wire = createDirectV5RecoveryAbandonment({ session, invitationDigest });
  t.after(() => wire.fill(0));
  const signed = JSON.parse(new TextDecoder().decode(wire));
  assert.equal(signed.body.type, "nw.direct-v5.route-recovery-abandonment");
  assert.deepEqual(signed.body.payload, { invitationDigest });
  assert.deepEqual(openDirectV5RecoveryAbandonment({ wire, session: peer }), { sender: "initiator", invitationDigest });
  assert.throws(() => openDirectV5RecoveryAbandonment({ wire, session }), /signature or session binding/);
  assert.throws(() => openDirectV5RecoveryAbandonment({ wire, session: unrelated.responder.sessionState }),
    /signature or session binding/);
  assert.throws(() => openDirectV5RecoveryAbandonment({ wire: Buffer.concat([wire, Buffer.from(" ")]), session: peer }),
    /signature or session binding/);
  signed.body.payload.invitationDigest = base64(new Uint8Array(48).fill(8));
  const altered = canonicalJsonBytes(signed);
  t.after(() => altered.fill(0));
  assert.throws(() => openDirectV5RecoveryAbandonment({ wire: altered, session: peer }), /signature or session binding/);
});

test("Direct v5 recovery signs fresh routes and a matching pair for advanced sessions", async () => {
  const fixture = await directV5SessionFixture();
  const now = Math.floor(Date.now() / 1_000);
  let sent, opened, localInvitation, peerInvitation;
  try {
    sent = await fixture.initiator.sessionState.seal(Uint8Array.of(7));
    opened = await fixture.responder.sessionState.open(sent.wire);
    const initiator = sent.state;
    const responder = opened.state;
    const local = await createDirectV5RecoveryInvitation({ session: responder, binding, issuedAt: now, now });
    localInvitation = local.invitation;
    peerInvitation = await openDirectV5RecoveryInvitation({ wire: local.wire, session: initiator, binding, now });
    assert.deepEqual(peerInvitation, localInvitation);
    assert.equal(peerInvitation.sender, "responder");
    assert.equal(peerInvitation.invitationDigest, sha384(local.wire));
    const secret = copyDirectV5RecoveryCarrierSecret(peerInvitation);
    try {
      const salt = Buffer.from(peerInvitation.invitationDigest, "base64");
      for (const role of ["initiator", "responder"]) {
        const expected = hkdfSync("sha384", secret, salt, `nw.direct-v5.route-recovery/application-route/${role}`, 32);
        assert.equal(peerInvitation.routeIDs[role].rawValue, Buffer.from(expected).toString("base64"));
      }
    } finally {
      secret.fill(0);
      local.wire.fill(0);
    }
    assert.deepEqual(peerInvitation.relay, { ...relay, tlsCertificateFingerprintSHA256: null, directorySigningPublicKey: null });

    const initiatorRoute = await makeSendRoute(peerInvitation, "initiator", now);
    const responderRoute = await makeSendRoute(localInvitation, "responder", now);
    const first = await createDirectV5RecoveryGrant({
      session: initiator, invitation: peerInvitation, route: initiatorRoute, checkpoint: null, now
    });
    const checkpoint = { counter: 0, envelopeDigest: sha384(sent.wire) };
    await assert.rejects(createDirectV5RecoveryGrant({
      session: responder, invitation: localInvitation, route: responderRoute, checkpoint: null, now
    }), /committed receive counter/);
    const second = await createDirectV5RecoveryGrant({
      session: responder, invitation: localInvitation, route: responderRoute, checkpoint, now
    });
    const initiatorGrant = await openDirectV5RecoveryGrant({
      wire: first.wire, session: responder, invitation: localInvitation, now
    });
    const responderGrant = await openDirectV5RecoveryGrant({
      wire: second.wire, session: initiator, invitation: peerInvitation, now
    });
    assert.deepEqual(initiatorGrant, first.grant);
    assert.deepEqual(responderGrant, second.grant);
    const restoredLocalGrant = await openDirectV5RecoveryGrant({
      wire: first.wire, session: initiator, invitation: peerInvitation, author: "local", now
    });
    assert.deepEqual(restoredLocalGrant, first.grant);
    await assert.rejects(openDirectV5RecoveryGrant({
      wire: first.wire, session: initiator, invitation: peerInvitation, now
    }), /signature or session binding/);

    const initiatorPair = await prepareDirectV5RecoveryPair({
      session: initiator, invitation: peerInvitation, initiatorGrant: first.grant, responderGrant, now
    });
    const responderPair = await prepareDirectV5RecoveryPair({
      session: responder, invitation: localInvitation, initiatorGrant, responderGrant: second.grant, now
    });
    assert.deepEqual(initiatorPair, responderPair);
    assert.equal(initiatorPair.pairDigest, sha384(canonicalJsonBytes({
      purpose: "nw.direct-v5.route-recovery-pair", invitationDigest: peerInvitation.invitationDigest,
      initiatorGrantDigest: sha384(first.wire), responderGrantDigest: sha384(second.wire)
    })));
    const ready = createDirectV5RecoveryReady({ session: initiator, invitation: peerInvitation, pair: initiatorPair, now });
    assert.deepEqual(openDirectV5RecoveryReady({
      wire: ready.wire, session: responder, invitation: localInvitation, pair: responderPair, now
    }), ready.ready);
    await assert.rejects(prepareDirectV5RecoveryPair({
      session: responder, invitation: localInvitation, initiatorGrant: { ...initiatorGrant }, responderGrant, now
    }), /authenticated, role-ordered grants/);

    const fork = await createDirectV5RecoveryGrant({
      session: responder, invitation: localInvitation, checkpoint, now,
      route: { ...responderRoute, payloadKey: await createOpaqueRoutePayloadKeyV2(new WebCryptoPrimitives()) }
    });
    const forkPair = await prepareDirectV5RecoveryPair({
      session: responder, invitation: localInvitation, initiatorGrant, responderGrant: fork.grant, now
    });
    assert.throws(() => openDirectV5RecoveryReady({
      wire: ready.wire, session: responder, invitation: localInvitation, pair: forkPair, now
    }), /different route pair/);
    assert.equal(exportDirectV5MessageSessionState(initiator).sendCounter, 1);
    assert.equal(exportDirectV5MessageSessionState(responder).receiveCounter, 1);
    assert.equal(exportDirectV5MessageSessionState(responder).sendCounter, 0);
  } finally {
    discardDirectV5RecoveryInvitation(localInvitation);
    discardDirectV5RecoveryInvitation(peerInvitation);
    sent?.wire.fill(0);
    opened?.plaintext.fill(0);
    if (sent) disposeDirectV5MessageSessionState(sent.state);
    if (opened) disposeDirectV5MessageSessionState(opened.state);
    fixture.dispose();
  }
});

test("Direct v5 recovery rejects expired, substituted and noncanonical invitations", async () => {
  const fixture = await directV5SessionFixture();
  const unrelated = await directV5SessionFixture();
  const now = Math.floor(Date.now() / 1_000);
  const initiator = fixture.initiator.sessionState;
  const responder = fixture.responder.sessionState;
  const { wire, invitation } = await createDirectV5RecoveryInvitation({ session: initiator, binding, issuedAt: now, now });
  try {
    assert.equal(Object.hasOwn(invitation, "cause"), false);
    for (const cause of [null, "other"]) {
      await assert.rejects(createDirectV5RecoveryInvitation({
        session: initiator, binding, cause, issuedAt: now, now
      }), /invalid Direct v5 recovery invitation cause/i);
    }
    await assert.rejects(openDirectV5RecoveryInvitation({
      wire, session: responder, binding, now: now + 300
    }), /validity window/);
    await assert.rejects(createDirectV5RecoveryInvitation({
      session: initiator, binding, issuedAt: now, expiresAt: now + 301, now
    }), /validity window/);
    for (const pinned of [
      { ...binding, recoveryGeneration: 2 },
      { ...binding, relay: { ...relay, host: "elsewhere.example" } },
      { ...binding, initiatorPreviousRouteID: binding.responderPreviousRouteID,
        responderPreviousRouteID: binding.initiatorPreviousRouteID }
    ]) {
      await assert.rejects(openDirectV5RecoveryInvitation({ wire, session: responder, binding: pinned, now }), /committed route pair/);
    }
    await assert.rejects(openDirectV5RecoveryInvitation({
      wire, session: unrelated.responder.sessionState, binding, now
    }), /signature or session binding/);
    await assert.rejects(openDirectV5RecoveryInvitation({
      wire: Buffer.concat([wire, Buffer.from(" ")]), session: responder, binding, now
    }), /signature or session binding/);
    const tampered = JSON.parse(Buffer.from(wire).toString("utf8"));
    tampered.body.payload.cause = "retention-loss";
    const alteredCause = canonicalJsonBytes(tampered);
    try {
      await assert.rejects(openDirectV5RecoveryInvitation({
        wire: alteredCause, session: responder, binding, now
      }), /signature or session binding/);
    } finally {
      alteredCause.fill(0);
    }
    delete tampered.body.payload.cause;
    tampered.body.payload.carrierSecret = base64(new Uint8Array(32).fill(9));
    const alteredWire = canonicalJsonBytes(tampered);
    try {
      await assert.rejects(openDirectV5RecoveryInvitation({
        wire: alteredWire, session: responder, binding, now
      }), /signature or session binding/);
    } finally {
      alteredWire.fill(0);
    }
    discardDirectV5RecoveryInvitation(invitation);
    assert.throws(() => copyDirectV5RecoveryCarrierSecret(invitation), /authenticated invitation/);
  } finally {
    discardDirectV5RecoveryInvitation(invitation);
    wire.fill(0);
    unrelated.dispose();
    fixture.dispose();
  }
});

async function makeSendRoute(invitation, role, now) {
  const crypto = new WebCryptoPrimitives();
  const clientCapabilities = { ...await createOpaqueRouteClientCapabilityMaterialV2(crypto), routeID: invitation.routeIDs[role] };
  const issuedAt = swiftISODate(new Date(now * 1_000));
  const lease = createOpaqueRouteLeaseV2({
    issuedAt, expiresAt: swiftISODate(new Date((now + 86_400) * 1_000)),
    policy: createOpaqueRoutePolicyV2({ paddingBucket: 4096, retentionBucket: 86_400, quotaBucket: 256 })
  });
  const request = await makeOpaqueRouteCreateRequestV2({
    crypto, capabilities: clientCapabilities, lease,
    idempotencyKey: await createOpaqueRouteIdempotencyKeyV2(crypto), nonce: await createOpaqueRouteProofNonceV2(crypto)
  });
  const route = await createOpaqueReceiveRouteV2({
    crypto, request, presentedRenewCapability: clientCapabilities.renewCapability,
    confidentialTransport: true, receivedAt: issuedAt
  });
  return createOpaqueSendRouteV2({
    crypto, route, clientCapabilities, relay: invitation.relay, payloadKey: await createOpaqueRoutePayloadKeyV2(crypto)
  });
}

function sha384(bytes) { return createHash("sha384").update(bytes).digest("base64"); }
