import { disposeDirectV5MessageSessionState } from "../src/crypto/direct-v5-message-session.js";
import { DirectV5RelayCarrier } from "../src/crypto/direct-v5-relay-carrier.js";
import {
  copyDirectV5RecoveryCarrierSecret, createDirectV5RecoveryAbandonment, createDirectV5RecoveryGrant,
  createDirectV5RecoveryInvitation, createDirectV5RecoveryReady, createDirectV5RecoveryReadyReceipt,
  DirectV5RecoveryContinuationAuthenticationError, discardDirectV5RecoveryInvitation,
  maximumDirectV5RecoveryAbandonmentBytes, maximumDirectV5RecoveryContinuationBytes,
  openDirectV5RecoveryAbandonment, openDirectV5RecoveryContinuation, openDirectV5RecoveryGrant, openDirectV5RecoveryInvitation,
  openDirectV5RecoveryReady, openDirectV5RecoveryReadyReceipt, prepareDirectV5RecoveryPair, sealDirectV5RecoveryContinuation
} from "../src/crypto/direct-v5-route-recovery.js";
import { base64, canonicalJson, swiftISODate } from "../src/crypto/swift-canonical.js";
import { createOpaqueRoutePayloadKeyV2 } from "../src/opaque-route-packet-v2.js";
import {
  createOpaqueReceiveRouteV2, createOpaqueRouteClientCapabilityMaterialV2, createOpaqueRouteIdempotencyKeyV2,
  createOpaqueRouteLeaseV2, createOpaqueRoutePolicyV2, createOpaqueRouteProofNonceV2, makeOpaqueRouteCreateRequestV2
} from "../src/opaque-route-v2.js";
import { createLocalOpaqueReceiveRouteV2, createOpaqueSendRouteV2 } from "../src/pairwise-opaque-route-v2.js";
import { parseExactJSON } from "../src/strict-json.js";
import { decodeDeliveryBytes, maximumDirectV5RecoveryAbandonments } from "./direct-v5-messaging-state.js";

const leaseSeconds = 86_400;
const policy = createOpaqueRoutePolicyV2({ paddingBucket: 4_096, retentionBucket: leaseSeconds, quotaBucket: 256 });
const advanced = Object.freeze({ status: "advanced" });
const waiting = Object.freeze({ status: "waiting" });
const continuationRequired = Object.freeze({ status: "continuationRequired" });
const abandonmentRequired = Object.freeze({ status: "abandonmentRequired" });
const abandoned = Object.freeze({ status: "abandoned" });
const alreadyAbandoned = Object.freeze({ status: "alreadyAbandoned" });
const wireDecoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

export function openBrowserDirectV5RouteRecovery({
  client, crypto, lease, view, change, allowInsecureLoopback, restore, verifyDelivery, installDelivery
}) {
  let advancing = false;

  async function createRecoveryInvitation() {
    return change(async (entry, requireUnusedRouteIDs) => {
      const pending = entry.routeRecovery;
      if (pending !== undefined) {
        if (pending.author !== "local") throw new Error("A peer Direct v5 recovery invitation is already reserved.");
        return withRecovery(entry, false, () => ({ result: decodeDeliveryBytes(pending.invitationWire) }));
      }
      const cause = hasRetentionLoss(entry) ? "retention-loss" : undefined;
      requireRecoveryEligibility(entry, cause, "local");
      const binding = recoveryBinding(entry);
      const session = await restore(entry.snapshot);
      let created;
      try {
        created = await createDirectV5RecoveryInvitation({ session, binding, cause, allowInsecureLoopback });
        entry.routeRecovery = reserve({ entry, ...created, author: "local", requireUnusedRouteIDs });
        return { changed: true, result: created.wire };
      } catch (error) {
        created?.wire.fill(0);
        throw error;
      } finally {
        discardDirectV5RecoveryInvitation(created?.invitation);
        disposeDirectV5MessageSessionState(session);
      }
    });
  }

  async function acceptRecoveryInvitation(wire) {
    if (!(wire instanceof Uint8Array) || wire.byteLength < 1 || wire.byteLength > 8_192) {
      throw new TypeError("Invalid Direct v5 recovery invitation size.");
    }
    const exact = new Uint8Array(wire);
    try {
      return await change(async (entry, requireUnusedRouteIDs) => {
        const binding = recoveryBinding(entry);
        const session = await restore(entry.snapshot);
        let invitation;
        try {
          invitation = await openDirectV5RecoveryInvitation({ wire: exact, session, binding, allowInsecureLoopback });
          requireRecoveryEligibility(entry, invitation.cause, "peer");
          const pending = entry.routeRecovery;
          if (pending !== undefined) {
            if (pending.invitationWire !== base64(exact)) throw new Error("A competing Direct v5 recovery invitation is already reserved.");
            return { result: pending.generation };
          }
          entry.routeRecovery = reserve({ entry, wire: exact, invitation, author: "peer", requireUnusedRouteIDs });
          return { changed: true, result: invitation.recoveryGeneration };
        } finally {
          discardDirectV5RecoveryInvitation(invitation);
          disposeDirectV5MessageSessionState(session);
        }
      });
    } finally {
      exact.fill(0);
    }
  }

  async function exportReservedRecoveryInvitation() {
    const encoded = await view(async (entry) => {
      const pending = entry.routeRecovery;
      if (pending?.author !== "local") throw new Error("No locally authored Direct v5 recovery invitation is reserved.");
      if (Date.now() >= invitationExpiry(pending.invitationWire) * 1_000) {
        return withHistoricalRecovery(entry, pending, recoveryBinding(entry), () => pending.invitationWire);
      }
      return withRecovery(entry, false, () => pending.invitationWire);
    });
    return decodeDeliveryBytes(encoded);
  }

  async function advanceRouteRecovery() {
    if (advancing) throw new Error("Direct v5 recovery advancement is already in progress.");
    advancing = true;
    try {
      const entry = await view((current) => current);
      if (entry.routeRecovery === undefined) {
        const installed = entry.installedRouteRecovery;
        if (installed?.replacementRequired) return installedProgress(installed);
        return installed && !hasAbandonedRecoveryPendingRetry(entry) && routesUsable(entry.routes, Date.now())
          ? { status: "recovered", generation: installed.generation } : { status: "idle" };
      }
      if (entry.routeRecovery.continuation !== undefined || invitationExpiry(entry.routeRecovery.invitationWire) * 1_000 <= Date.now()) {
        if (entry.routeRecovery.continuation?.peerReadyReceiptWire) return await finishContinuation(entry);
        return entry.routeRecovery.localGrant === null ? abandonmentRequired : continuationRequired;
      }
      return await withRecovery(entry, true, (context) => advance(entry, context));
    } finally {
      advancing = false;
    }
  }

  async function abandonExpiredRecovery(invitationWire) {
    if (invitationWire !== undefined &&
        (!(invitationWire instanceof Uint8Array) || invitationWire.byteLength < 1 || invitationWire.byteLength > 8_192)) {
      throw new TypeError("Invalid Direct v5 recovery invitation size.");
    }
    const exact = invitationWire === undefined ? null : new Uint8Array(invitationWire);
    try {
      const encoded = await change(async (entry, requireUnusedRouteIDs) => {
        const pending = entry.routeRecovery;
        if (pending === undefined) {
          if (exact !== null) return abandonMissedRecovery(entry, exact, requireUnusedRouteIDs);
          const latest = entry.routeRecoveryAbandonments?.at(-1);
          if (!latest?.localWire || !hasAbandonedRecoveryPendingRetry(entry)) {
            throw new Error("No expired Direct v5 recovery without a staged local grant is reserved.");
          }
          return { result: latest.localWire };
        }
        if (exact !== null && pending.invitationWire !== base64(exact)) {
          throw new Error("The invitation does not match the reserved Direct v5 recovery.");
        }
        if (pending.localGrant !== null) throw new Error("Use continuation when a Direct v5 local recovery grant has been staged.");
        return withHistoricalRecovery(entry, pending, recoveryBinding(entry), (context) =>
          signAndRecordAbandonment(entry, pending, context));
      });
      return decodeDeliveryBytes(encoded);
    } finally {
      exact?.fill(0);
    }
  }

  async function abandonMissedRecovery(entry, wire, requireUnusedRouteIDs) {
    const invitationDigest = base64(await crypto.sha384(wire));
    const retired = entry.routeRecoveryAbandonments?.find((record) => record.invitationDigest === invitationDigest);
    if (retired) {
      if (!retired.localWire) throw new Error("The Direct v5 recovery was abandoned by the peer.");
      return { result: retired.localWire };
    }
    const record = { invitationDigest, invitationWire: base64(wire), author: "peer" };
    return withHistoricalRecovery(entry, record, recoveryBinding(entry), (context) => {
      const { invitation } = context;
      const freshRouteIDs = recoveryRouteIDs(invitation);
      requireUnusedRouteIDs(freshRouteIDs);
      return signAndRecordAbandonment(entry, {
        generation: invitation.recoveryGeneration, invitationDigest, freshRouteIDs
      }, context);
    });
  }

  async function exportRecoveryAbandonment() {
    const encoded = await view((entry) => {
      const record = entry.routeRecoveryAbandonments?.findLast(({ localWire }) => localWire !== null);
      if (!record) throw new Error("No locally anchored Direct v5 recovery abandonment certificate is available.");
      return record.localWire;
    });
    return decodeDeliveryBytes(encoded);
  }

  async function acceptRecoveryAbandonment(wire) {
    if (!(wire instanceof Uint8Array) || wire.byteLength < 1 || wire.byteLength > maximumDirectV5RecoveryAbandonmentBytes) {
      throw new TypeError("Invalid Direct v5 recovery abandonment certificate size.");
    }
    const exact = new Uint8Array(wire);
    try {
      return await change(async (entry) => {
        const session = await restore(entry.snapshot);
        let invitationDigest;
        try {
          ({ invitationDigest } = openDirectV5RecoveryAbandonment({ wire: exact, session }));
        } finally {
          disposeDirectV5MessageSessionState(session);
        }
        const retired = entry.routeRecoveryAbandonments?.find((record) => record.invitationDigest === invitationDigest);
        if (retired) return { result: alreadyAbandoned };
        const pending = entry.routeRecovery;
        if (pending?.invitationDigest !== invitationDigest) {
          throw new Error("Direct v5 abandonment does not match the reserved recovery invitation.");
        }
        if (pending.candidate !== null || pending.continuation !== undefined) {
          throw new Error("Direct v5 recovery already anchored the peer grant. Use the existing exchange.");
        }
        return withHistoricalRecovery(entry, pending, recoveryBinding(entry), () => {
          recordAbandonment(entry, pending, null);
          return { changed: true, result: abandoned };
        });
      });
    } finally {
      exact.fill(0);
    }
  }

  async function withRecovery(entry, needsCarrier, action) {
    const pending = entry.routeRecovery;
    const wire = decodeDeliveryBytes(pending.invitationWire);
    let session, invitation, carrier;
    try {
      session = await restore(entry.snapshot);
      invitation = await openDirectV5RecoveryInvitation({
        wire, session, binding: recoveryBinding(entry), author: pending.author, allowInsecureLoopback
      });
      requireRecoveryEligibility(entry, invitation.cause, pending.author);
      if (invitation.invitationDigest !== pending.invitationDigest ||
          canonicalJson(recoveryRouteIDs(invitation)) !== canonicalJson(pending.freshRouteIDs)) {
        throw new Error("Direct v5 recovery invitation differs from the anchored reservation.");
      }
      if (needsCarrier) {
        const secret = copyDirectV5RecoveryCarrierSecret(invitation);
        const invitationDigest = decodeDeliveryBytes(invitation.invitationDigest);
        try {
          carrier = await DirectV5RelayCarrier.create({
            invitationDigest, secret, role: entry.snapshot.role, expiresAt: invitation.expiresAt, mode: "recovery"
          });
        } finally {
          secret.fill(0);
          invitationDigest.fill(0);
        }
      }
      lease.assertUsable();
      return await action({ session, invitation, carrier });
    } finally {
      wire.fill(0);
      carrier?.discard();
      discardDirectV5RecoveryInvitation(invitation);
      if (session) disposeDirectV5MessageSessionState(session);
    }
  }

  async function withHistoricalRecovery(entry, record, binding, action) {
    const wire = decodeDeliveryBytes(record.invitationWire);
    let session, invitation;
    try {
      const expiresAt = invitationExpiryBytes(wire);
      if (Date.now() < expiresAt * 1_000) throw new Error("Use relay recovery while the invitation can still be used.");
      const now = expiresAt - 1;
      session = await restore(entry.snapshot);
      invitation = await openDirectV5RecoveryInvitation({
        wire, session, binding, author: record.author, allowInsecureLoopback, now
      });
      if (entry.routeRecovery?.invitationDigest === record.invitationDigest) {
        requireRecoveryEligibility(entry, invitation.cause, record.author);
      }
      if (invitation.invitationDigest !== record.invitationDigest ||
          (record.freshRouteIDs && canonicalJson(recoveryRouteIDs(invitation)) !== canonicalJson(record.freshRouteIDs))) {
        throw new Error("Direct v5 recovery continuation differs from the anchored invitation.");
      }
      lease.assertUsable();
      return await action({ session, invitation, now, role: entry.snapshot.role, peer: peerRole(entry.snapshot.role) });
    } finally {
      wire.fill(0);
      discardDirectV5RecoveryInvitation(invitation);
      if (session) disposeDirectV5MessageSessionState(session);
    }
  }

  async function exportRecoveryContinuation({ previousAttempt = false } = {}) {
    if (typeof previousAttempt !== "boolean") throw new TypeError("Invalid Direct v5 previous attempt selection.");
    return change(async (entry) => {
      const pending = entry.routeRecovery;
      const installed = entry.installedRouteRecovery;
      if (!previousAttempt && pending !== undefined && (pending.localGrant !== null || !installed?.evidence)) {
        if (pending.localGrant === null) throw new Error("Recovery continuation requires a previously staged local grant.");
        return withHistoricalRecovery(entry, pending, recoveryBinding(entry), async (context) => {
          await authenticateLocalGrant(pending, context);
          const { candidate, continuation } = pending;
          if (candidate !== null) {
            const { pair, localReadyWire } = await authenticateCandidate({ pending, ...context });
            try {
              if (continuation?.localReadyReceiptWire) await authenticateLocalReceipt(continuation, pair, context);
            } finally {
              localReadyWire.fill(0);
            }
          }
          const packet = await sealContinuation(context, pending.localGrant.wire, candidate?.readyWire,
            continuation?.localReadyReceiptWire);
          return { result: packet };
        });
      }
      if (!installed?.evidence) {
        throw new Error("No completed Direct v5 recovery proof is available.");
      }
      const { evidence } = installed;
      const record = { ...evidence, invitationDigest: installed.invitationDigest };
      return withHistoricalRecovery(entry, record, completedBinding(entry), async (context) => {
        const other = completeAsCandidate(installed, context.role);
        const { pair, localReadyWire } = await authenticateCandidate({ pending: other, ...context });
        const peerReadyWire = decodeDeliveryBytes(evidence.peerReadyWire);
        let receipt;
        try {
          requireCompletedPair(entry, pair);
          let changed = false;
          if (evidence.localReadyReceiptWire === null) {
            receipt = await createDirectV5RecoveryReadyReceipt({ ...context, pair, peerReadyWire });
            evidence.localReadyReceiptWire = base64(receipt);
            changed = true;
          } else {
            await authenticateLocalReceipt(evidence, pair, context);
          }
          return { changed, result: await sealContinuation(context, other.localGrant.wire, evidence.localReadyWire,
            evidence.localReadyReceiptWire) };
        } finally {
          localReadyWire.fill(0);
          peerReadyWire.fill(0);
          receipt?.fill(0);
        }
      });
    });
  }

  async function acceptRecoveryContinuation(wire) {
    if (!(wire instanceof Uint8Array) || wire.byteLength < 29 || wire.byteLength > maximumDirectV5RecoveryContinuationBytes) {
      throw new TypeError("Invalid Direct v5 recovery continuation size.");
    }
    const exact = new Uint8Array(wire);
    try {
      const result = await change(async (entry) => {
        const pending = entry.routeRecovery;
        if (pending === undefined) {
          return authenticateCompletedRetry(entry, exact);
        }
        const hasCompletedProof = Boolean(entry.installedRouteRecovery?.evidence);
        if (pending.localGrant === null) {
          if (hasCompletedProof) return authenticateCompletedRetry(entry, exact);
          throw new Error("Recovery continuation requires a previously staged local grant.");
        }
        if (hasCompletedProof && Date.now() < invitationExpiry(pending.invitationWire) * 1_000) {
          return authenticateCompletedRetry(entry, exact);
        }
        return withHistoricalRecovery(entry, pending, recoveryBinding(entry), async (context) => {
          const { peer } = context;
          let packet;
          try {
            packet = await openDirectV5RecoveryContinuation({ ...context, wire: exact });
          } catch (error) {
            if (!hasCompletedProof || !(error instanceof DirectV5RecoveryContinuationAuthenticationError)) throw error;
            return authenticateCompletedRetry(entry, exact);
          }
          let localReadyWire, localReceipt;
          try {
            await authenticateLocalGrant(pending, context);
            const peerGrantWire = base64(packet.grant);
            if (pending.candidate !== null && pending.candidate.peerGrantWire !== peerGrantWire) {
              throw new Error("Direct v5 recovery continuation cannot replace the anchored peer grant.");
            }
            const pair = await authenticatePair({ pending, peerWire: packet.grant, ...context });
            verifyFreshRouteCredentials(entry, pending.intent, pair, context.role);
            const expiredAtOpen = pending.continuation?.replacementRequired === true || recoveryPairRequiresReplacement(pair);
            await verifyDelivery(entry, selectGrant(pair, peer).checkpoint);
            let changed = pending.continuation === undefined;
            if (pending.candidate === null) {
              localReadyWire = createDirectV5RecoveryReady({ ...context, pair }).wire;
              pending.candidate = { peerGrantWire, pairDigest: pair.pairDigest, readyWire: base64(localReadyWire), readyAppend: null };
            } else {
              const authenticated = await authenticateCandidate({ pending, ...context });
              localReadyWire = authenticated.localReadyWire;
            }
            const proof = pending.continuation ??= { peerReadyWire: null, localReadyReceiptWire: null, peerReadyReceiptWire: null };
            if (packet.ready !== null) {
              openDirectV5RecoveryReady({ wire: packet.ready, ...context, pair });
              const encoded = base64(packet.ready);
              if (proof.peerReadyWire !== null && proof.peerReadyWire !== encoded) {
                throw new Error("Direct v5 recovery continuation cannot replace the anchored peer Ready.");
              }
              if (proof.peerReadyWire === null) {
                localReceipt = await createDirectV5RecoveryReadyReceipt({ ...context, pair, peerReadyWire: packet.ready });
                proof.peerReadyWire = encoded;
                proof.localReadyReceiptWire = base64(localReceipt);
                changed = true;
              } else {
                await authenticateLocalReceipt(proof, pair, context);
              }
            }
            if (packet.readyReceipt !== null) {
              await openDirectV5RecoveryReadyReceipt({ wire: packet.readyReceipt, ...context, pair, readyWire: localReadyWire });
              const encoded = base64(packet.readyReceipt);
              if (proof.peerReadyReceiptWire !== null && proof.peerReadyReceiptWire !== encoded) {
                throw new Error("Direct v5 recovery continuation cannot replace the anchored peer receipt.");
              }
              if (proof.peerReadyReceiptWire === null) {
                proof.peerReadyReceiptWire = encoded;
                changed = true;
              }
            }
            const replacementRequired = expiredAtOpen || recoveryPairRequiresReplacement(pair);
            if (replacementRequired && proof.peerReadyReceiptWire !== null) {
              const peerReadyWire = decodeDeliveryBytes(proof.peerReadyWire);
              try {
                return { changed: true, result: await installRecovery(entry, { ...context, pair, peerReadyWire,
                  peerReadyReceiptWire: proof.peerReadyReceiptWire, replacementRequired }) };
              } finally {
                peerReadyWire.fill(0);
              }
            }
            if (replacementRequired && !proof.replacementRequired) {
              proof.replacementRequired = true;
              changed = true;
            }
            return { changed, result: proof.peerReadyReceiptWire === null ? continuationRequired : { status: "readyToInstall" } };
          } finally {
            localReadyWire?.fill(0);
            localReceipt?.fill(0);
            clearContinuationPacket(packet);
          }
        });
      });
      return result.status === "readyToInstall" ? advanceRouteRecovery() : result;
    } finally {
      exact.fill(0);
    }
  }

  async function authenticateCompletedRetry(entry, exact) {
    const installed = entry.installedRouteRecovery;
    if (!installed?.evidence) {
      throw new Error("No Direct v5 recovery attempt accepts this continuation.");
    }
    const { evidence } = installed;
    return withHistoricalRecovery(entry, { ...evidence, invitationDigest: installed.invitationDigest }, completedBinding(entry),
      async (context) => {
        const packet = await openDirectV5RecoveryContinuation({ ...context, wire: exact });
        let localReadyWire;
        try {
          const authenticated = await authenticateCandidate({ pending: completeAsCandidate(installed, context.role), ...context });
          const { pair } = authenticated;
          localReadyWire = authenticated.localReadyWire;
          requireCompletedPair(entry, pair);
          if (!installed.replacementRequired) recoveryPairRequiresReplacement(pair);
          const expectedPeerGrant = context.peer === "initiator" ? evidence.initiatorGrantWire : evidence.responderGrantWire;
          if (base64(packet.grant) !== expectedPeerGrant ||
              (packet.ready !== null && base64(packet.ready) !== evidence.peerReadyWire)) {
            throw new Error("Direct v5 recovery continuation conflicts with installed evidence.");
          }
          if (packet.readyReceipt !== null) {
            await openDirectV5RecoveryReadyReceipt({ wire: packet.readyReceipt, ...context, pair, readyWire: localReadyWire });
            if (evidence.peerReadyReceiptWire !== null && base64(packet.readyReceipt) !== evidence.peerReadyReceiptWire) {
              throw new Error("Direct v5 recovery continuation conflicts with the installed peer receipt.");
            }
          }
          return { result: installedProgress(installed) };
        } finally {
          clearContinuationPacket(packet);
          localReadyWire?.fill(0);
        }
      });
  }

  async function finishContinuation(entry) {
    const pending = entry.routeRecovery;
    return withHistoricalRecovery(entry, pending, recoveryBinding(entry), async (context) => {
      const { pair, localReadyWire } = await authenticateCandidate({ pending, ...context });
      const { continuation } = pending;
      const peerReadyWire = decodeDeliveryBytes(continuation.peerReadyWire);
      const peerReceiptWire = decodeDeliveryBytes(continuation.peerReadyReceiptWire);
      try {
        await authenticateLocalReceipt(continuation, pair, context);
        await openDirectV5RecoveryReadyReceipt({ ...context, wire: peerReceiptWire, pair, readyWire: localReadyWire });
        return await change(async (current) => {
          requireRecoveryEligibility(current, context.invitation.cause, pending.author);
          assertSamePendingRecovery(current, entry);
          return { changed: true, result: await installRecovery(current, { ...context, pair, peerReadyWire,
            peerReadyReceiptWire: continuation.peerReadyReceiptWire,
            replacementRequired: continuation.replacementRequired === true || recoveryPairRequiresReplacement(pair) }) };
        });
      } finally {
        localReadyWire.fill(0);
        peerReadyWire.fill(0);
        peerReceiptWire.fill(0);
      }
    });
  }

  async function authenticateLocalGrant(pending, context) {
    const wire = decodeDeliveryBytes(pending.localGrant.wire);
    try {
      const grant = await openDirectV5RecoveryGrant({ ...context, wire, author: "local" });
      const { clientCapabilities, payloadKey } = pending.intent;
      const route = await createOpaqueSendRouteV2({ crypto, relay: context.invitation.relay, route: pending.localGrant.route,
        clientCapabilities, payloadKey });
      if (canonicalJson(grant.route) !== canonicalJson(route) || canonicalJson(grant.checkpoint) !== canonicalJson(pending.localCheckpoint)) {
        throw new Error("Direct v5 recovery grant differs from the anchored route or checkpoint.");
      }
      if (context.now === undefined) requireLiveRecoveryGrant(grant.route);
    } finally {
      wire.fill(0);
    }
  }

  async function advance(entry, { session, invitation, carrier }) {
    const pending = entry.routeRecovery;
    const role = entry.snapshot.role;
    const peer = role === "initiator" ? "responder" : "initiator";
    const transition = (mutate) => change(async (current) => {
      requireRecoveryEligibility(current, invitation.cause, pending.author);
      requireRemainingTime(invitation);
      assertSamePendingRecovery(current, entry);
      const result = await mutate(current, current.routeRecovery);
      requireRemainingTime(invitation);
      return { changed: true, result };
    });
    if (pending.intent === null) {
      await sendWithinInvitation(invitation, (options) => client.registerRendezvousTransportV2(carrier.registrationRequest, options));
      return transition(async (current, step) => {
        const intent = await createRouteIntent(crypto, invitation.routeIDs[role]);
        verifyDisjointCredentials(current, intent);
        step.intent = intent;
        return advanced;
      });
    }
    if (pending.localGrant === null) {
      const { submission, clientCapabilities, payloadKey } = pending.intent;
      const expected = await createOpaqueReceiveRouteV2({
        crypto, request: submission.request, presentedRenewCapability: submission.renewCapability,
        confidentialTransport: true, receivedAt: submission.request.lease.issuedAt
      });
      const route = await sendWithinInvitation(invitation, (options) => client.createOpaqueRoute(submission, options));
      if (canonicalJson(route) !== canonicalJson(expected)) throw new Error("Relay recovery route differs from the anchored intent.");
      return transition(async (_current, step) => {
        const sendRoute = await createOpaqueSendRouteV2({ crypto, relay: invitation.relay, route, clientCapabilities, payloadKey });
        const created = await createDirectV5RecoveryGrant({
          session, invitation, route: sendRoute, checkpoint: pending.localCheckpoint
        });
        try {
          step.localGrant = { wire: base64(created.wire), append: await carrier.seal(created.wire, `${role}-recovery-grant`), route };
          return advanced;
        } finally {
          created.wire.fill(0);
        }
      });
    }
    if (!pending.grantPublished) {
      await authenticateLocalGrant(pending, { session, invitation });
      const wire = decodeDeliveryBytes(pending.localGrant.wire);
      try {
        await carrier.validateRecoveryAppend(pending.localGrant.append, wire, `${role}-recovery-grant`);
      } finally {
        wire.fill(0);
      }
      await sendWithinInvitation(invitation, (options) => client.appendRendezvousTransportV2(pending.localGrant.append, options));
      return transition((_current, step) => { step.grantPublished = true; return advanced; });
    }
    if (pending.candidate === null) {
      const peerWire = await receive(carrier, `${peer}-recovery-grant`, invitation);
      if (peerWire === null) return waiting;
      try {
        const pair = await authenticatePair({ pending, peerWire, invitation, session, role });
        verifyFreshRouteCredentials(entry, pending.intent, pair, role);
        return await transition(async (current, step) => {
          await verifyDelivery(current, selectGrant(pair, peer).checkpoint);
          const ready = createDirectV5RecoveryReady({ session, invitation, pair });
          try {
            const readyAppend = await carrier.seal(ready.wire, `${role}-recovery-ready`);
            step.candidate = { peerGrantWire: base64(peerWire), pairDigest: pair.pairDigest,
              readyWire: base64(ready.wire), readyAppend };
            return advanced;
          } finally {
            ready.wire.fill(0);
          }
        });
      } finally {
        peerWire.fill(0);
      }
    }
    const { pair, localReadyWire } = await authenticateCandidate({ pending, invitation, session, role });
    if (!pending.readyPublished) {
      try {
        await carrier.validateRecoveryAppend(pending.candidate.readyAppend, localReadyWire, `${role}-recovery-ready`);
        await sendWithinInvitation(invitation, (options) => client.appendRendezvousTransportV2(pending.candidate.readyAppend, options));
        return transition((_current, step) => { step.readyPublished = true; return advanced; });
      } finally {
        localReadyWire.fill(0);
      }
    }
    localReadyWire.fill(0);
    const peerReadyWire = await receive(carrier, `${peer}-recovery-ready`, invitation);
    if (peerReadyWire === null) return waiting;
    try {
      openDirectV5RecoveryReady({ wire: peerReadyWire, session, invitation, pair });
      return await transition((current) => installRecovery(current, { invitation, pair, role, peer, peerReadyWire }));
    } finally {
      peerReadyWire.fill(0);
    }
  }

  async function installRecovery(current, { invitation, pair, role, peer, peerReadyWire, peerReadyReceiptWire = null,
    replacementRequired = false }) {
    const step = current.routeRecovery;
    verifyFreshRouteCredentials(current, step.intent, pair, role);
    if (!replacementRequired) requireLiveRecoveryPair(pair);
    const { clientCapabilities, payloadKey } = step.intent;
    const localReceiveRoute = await createLocalOpaqueReceiveRouteV2({
      crypto, relay: invitation.relay, route: step.localGrant.route, clientCapabilities, payloadKey
    });
    const { route: peerSendRoute, checkpoint } = selectGrant(pair, peer);
    await installDelivery(current, replacementRequired ? null : peerSendRoute, checkpoint);
    if (!replacementRequired) requireLiveRecoveryPair(pair);
    current.routes = { localReceiveRoute, peerSendRoute };
    delete current.routeLeaseMaintenance;
    delete current.peerLeaseControlDigest;
    delete current.observedReceiveLeaseSerial;
    current.installedRouteRecovery = {
      generation: step.generation, invitationDigest: step.invitationDigest, pairDigest: pair.pairDigest,
      ...(replacementRequired ? { replacementRequired } : {}),
      retiredRouteIDs: [...(current.installedRouteRecovery?.retiredRouteIDs ?? []),
        invitation.initiatorPreviousRouteID, invitation.responderPreviousRouteID],
      evidence: {
        author: step.author, invitationWire: step.invitationWire,
        initiatorGrantWire: role === "initiator" ? step.localGrant.wire : step.candidate.peerGrantWire,
        responderGrantWire: role === "responder" ? step.localGrant.wire : step.candidate.peerGrantWire,
        localReadyWire: step.candidate.readyWire, peerReadyWire: base64(peerReadyWire),
        localReadyReceiptWire: step.continuation?.localReadyReceiptWire ?? null, peerReadyReceiptWire
      }
    };
    delete current.routeRecovery;
    return installedProgress(current.installedRouteRecovery);
  }

  async function sendWithinInvitation(invitation, send) {
    lease.assertUsable();
    const timeoutMs = Math.min(requireRemainingTime(invitation), client.timeoutMs);
    const response = await send({ signal: lease.signal, timeoutMs });
    lease.assertUsable();
    requireRemainingTime(invitation);
    return response;
  }

  async function receive(carrier, stage, invitation) {
    const request = carrier.syncRequest(stage);
    const batch = await sendWithinInvitation(invitation, (options) => client.syncRendezvousTransportV2(request, options));
    const sequence = request.afterSequence + 1;
    const { highWatermark, nextSequence, hasMore, frames } = batch;
    if (highWatermark > 2 || nextSequence !== Math.min(highWatermark, sequence) ||
        hasMore !== (highWatermark > nextSequence) || frames.length !== (highWatermark < sequence ? 0 : 1)) {
      throw new Error("Direct v5 recovery relay batch does not match the requested stage.");
    }
    return frames.length === 0 ? null : carrier.open(frames[0], stage);
  }

  return Object.freeze({ createRecoveryInvitation, acceptRecoveryInvitation, advanceRouteRecovery,
    exportReservedRecoveryInvitation, exportRecoveryContinuation, acceptRecoveryContinuation,
    abandonExpiredRecovery, exportRecoveryAbandonment, acceptRecoveryAbandonment });
}

function requireRemainingTime(invitation) {
  const remaining = invitation.expiresAt * 1_000 - Date.now();
  if (remaining <= 0) throw new Error("Direct v5 recovery invitation expired.");
  return remaining;
}

function invitationExpiry(encoded) {
  const wire = decodeDeliveryBytes(encoded);
  try {
    return invitationExpiryBytes(wire);
  } finally {
    wire.fill(0);
  }
}

function invitationExpiryBytes(wire) {
  const body = parseExactJSON(wireDecoder.decode(wire), { maximumDepth: 8, canonicalNumbers: true })?.body;
  const expiresAt = body?.payload?.expiresAt;
  if (!Number.isSafeInteger(expiresAt) || expiresAt < 1 || expiresAt > 253_402_300_799) {
    throw new TypeError("Invalid Direct v5 recovery invitation expiry.");
  }
  return expiresAt;
}

function peerRole(role) {
  return role === "initiator" ? "responder" : "initiator";
}

function routesUsable({ localReceiveRoute: local, peerSendRoute: peer }, now) {
  return Date.parse(local.route.lease.issuedAt) <= now && now < Date.parse(local.route.lease.expiresAt) &&
    Date.parse(peer.validFrom) <= now && now < Date.parse(peer.expiresAt);
}

function requireLiveRecoveryGrant(route) {
  const now = Date.now();
  if (now < Date.parse(route.validFrom) || now >= Date.parse(route.expiresAt)) {
    throw new Error("Direct v5 recovery grant is outside its active lease.");
  }
}

function requireLiveRecoveryPair(pair) {
  requireLiveRecoveryGrant(pair.initiatorGrant.route);
  requireLiveRecoveryGrant(pair.responderGrant.route);
}

function recoveryPairRequiresReplacement(pair) {
  const now = Date.now();
  const routes = [pair.initiatorGrant.route, pair.responderGrant.route];
  if (routes.every(({ expiresAt }) => now >= Date.parse(expiresAt))) return true;
  if (routes.every(({ validFrom, expiresAt }) => Date.parse(validFrom) <= now && now < Date.parse(expiresAt))) return false;
  throw new Error("Direct v5 recovery continuation requires both replacement leases to be usable or both to have expired.");
}

function installedProgress({ generation, replacementRequired }) {
  return { status: replacementRequired ? "replacementRequired" : "recovered", generation };
}

function assertSamePendingRecovery(current, previous) {
  if (current.routeRecovery === undefined || canonicalJson(current.routeRecovery) !== canonicalJson(previous.routeRecovery) ||
      canonicalJson(current.snapshot) !== canonicalJson(previous.snapshot)) {
    throw new Error("Direct v5 recovery checkpoint changed. Retry from the committed stage.");
  }
}

function clearContinuationPacket({ grant, ready, readyReceipt }) {
  grant.fill(0);
  ready?.fill(0);
  readyReceipt?.fill(0);
}

async function sealContinuation(context, grantWire, readyWire, receiptWire) {
  const grant = decodeDeliveryBytes(grantWire);
  const ready = readyWire ? decodeDeliveryBytes(readyWire) : null;
  const readyReceipt = receiptWire ? decodeDeliveryBytes(receiptWire) : null;
  try {
    return await sealDirectV5RecoveryContinuation({ ...context, grant, ready, readyReceipt });
  } finally {
    clearContinuationPacket({ grant, ready, readyReceipt });
  }
}

async function authenticateLocalReceipt(proof, pair, context) {
  const peerReady = decodeDeliveryBytes(proof.peerReadyWire);
  const receipt = decodeDeliveryBytes(proof.localReadyReceiptWire);
  try {
    await openDirectV5RecoveryReadyReceipt({ wire: receipt, ...context, pair, readyWire: peerReady, author: "local" });
  } finally {
    peerReady.fill(0);
    receipt.fill(0);
  }
}

function completedBinding(entry) {
  const { generation, retiredRouteIDs } = entry.installedRouteRecovery;
  const [initiatorPreviousRouteID, responderPreviousRouteID] = retiredRouteIDs.slice(-2);
  return { recoveryGeneration: generation, relay: entry.routes.localReceiveRoute.relay,
    initiatorPreviousRouteID, responderPreviousRouteID };
}

function completedCurrentRouteID(entry, role) {
  return entry.snapshot.role === role ? entry.routes.localReceiveRoute.route.routeID.rawValue : entry.routes.peerSendRoute.routeID.rawValue;
}

function requireCompletedPair(entry, pair) {
  if (pair.initiatorGrant.route.routeID.rawValue !== completedCurrentRouteID(entry, "initiator") ||
      pair.responderGrant.route.routeID.rawValue !== completedCurrentRouteID(entry, "responder")) {
    throw new Error("Direct v5 recovery completion differs from the installed route pair.");
  }
}

function completeAsCandidate({ evidence, pairDigest }, role) {
  const initiates = role === "initiator";
  return {
    localGrant: { wire: initiates ? evidence.initiatorGrantWire : evidence.responderGrantWire },
    candidate: { readyWire: evidence.localReadyWire, pairDigest,
      peerGrantWire: initiates ? evidence.responderGrantWire : evidence.initiatorGrantWire }
  };
}

function recoveryRouteIDs(invitation) {
  return [invitation.routeIDs.initiator, invitation.routeIDs.responder];
}

function reserve({ entry, wire, invitation, author, requireUnusedRouteIDs }) {
  requireRemainingTime(invitation);
  if (entry.routeRecoveryAbandonments?.some(({ invitationDigest }) => invitationDigest === invitation.invitationDigest)) {
    throw new Error("This Direct v5 recovery invitation has been abandoned.");
  }
  const freshRouteIDs = recoveryRouteIDs(invitation);
  requireUnusedRouteIDs(freshRouteIDs);
  return {
    generation: invitation.recoveryGeneration, author, invitationWire: base64(wire), invitationDigest: invitation.invitationDigest,
    freshRouteIDs, localCheckpoint: entry.delivery?.receipts?.latestInbound ?? null,
    intent: null, localGrant: null, grantPublished: false, candidate: null, readyPublished: false
  };
}

function recordAbandonment(entry, pending, localWire) {
  const records = entry.routeRecoveryAbandonments ??= [];
  if (records.length >= maximumDirectV5RecoveryAbandonments) {
    throw new Error("Direct v5 recovery abandonment capacity is exhausted.");
  }
  const { generation, invitationDigest, freshRouteIDs } = pending;
  records.push({ generation, invitationDigest, freshRouteIDs, localWire });
  delete entry.routeRecovery;
}

function hasAbandonedRecoveryPendingRetry(entry) {
  return entry.routeRecoveryAbandonments?.at(-1)?.generation === (entry.installedRouteRecovery?.generation ?? 0) + 1;
}

function signAndRecordAbandonment(entry, record, { session, invitation }) {
  const wire = createDirectV5RecoveryAbandonment({ session, invitationDigest: invitation.invitationDigest });
  try {
    const localWire = base64(wire);
    recordAbandonment(entry, record, localWire);
    return { changed: true, result: localWire };
  } finally {
    wire.fill(0);
  }
}

function recoveryBinding(entry) {
  const { localReceiveRoute: local, peerSendRoute: peer } = entry.routes;
  const initiates = entry.snapshot.role === "initiator";
  return {
    recoveryGeneration: (entry.installedRouteRecovery?.generation ?? 0) + 1, relay: local.relay,
    initiatorPreviousRouteID: initiates ? local.route.routeID : peer.routeID,
    responderPreviousRouteID: initiates ? peer.routeID : local.route.routeID
  };
}

function hasRetentionLoss(entry) {
  const local = entry.routes.localReceiveRoute;
  const gap = local.gapState;
  return gap?.reason === "retentionExpired" && gap.expectedSequence === local.committedSequence &&
    gap.observedSequence === gap.retentionFloorSequence &&
    gap.retentionFloorSequence > local.committedSequence;
}

function requireRecoveryEligibility(entry, cause, author) {
  if (cause === "retention-loss") {
    if (author === "local" && !hasRetentionLoss(entry)) {
      throw new Error("Direct v5 retention recovery requires a committed local retention gap.");
    }
    return;
  }
  if (entry.installedRouteRecovery?.replacementRequired) return;
  const { localReceiveRoute: local, peerSendRoute: peer } = entry.routes;
  const now = Date.now();
  if (now < Date.parse(local.route.lease.expiresAt) || now < Date.parse(peer.expiresAt)) {
    throw new Error("Direct v5 recovery requires both current routes to have expired or a local retention gap.");
  }
}

async function createRouteIntent(crypto, routeID) {
  const clientCapabilities = { ...await createOpaqueRouteClientCapabilityMaterialV2(crypto), routeID };
  const payloadKey = await createOpaqueRoutePayloadKeyV2(crypto);
  const issued = Math.floor(Date.now() / 1_000);
  const lease = createOpaqueRouteLeaseV2({
    issuedAt: swiftISODate(new Date(issued * 1_000)), expiresAt: swiftISODate(new Date((issued + leaseSeconds) * 1_000)), policy
  });
  const request = await makeOpaqueRouteCreateRequestV2({
    crypto, capabilities: clientCapabilities, lease, idempotencyKey: await createOpaqueRouteIdempotencyKeyV2(crypto),
    nonce: await createOpaqueRouteProofNonceV2(crypto)
  });
  return { submission: { request, renewCapability: clientCapabilities.renewCapability }, clientCapabilities, payloadKey };
}

function selectGrant(pair, role) { return role === "initiator" ? pair.initiatorGrant : pair.responderGrant; }

async function authenticatePair({ pending, peerWire, invitation, session, role, now }) {
  const localWire = decodeDeliveryBytes(pending.localGrant.wire);
  try {
    const local = await openDirectV5RecoveryGrant({ wire: localWire, session, invitation, author: "local", now });
    const peer = await openDirectV5RecoveryGrant({ wire: peerWire, session, invitation, now });
    return prepareDirectV5RecoveryPair({
      session, invitation, initiatorGrant: role === "initiator" ? local : peer, responderGrant: role === "responder" ? local : peer, now
    });
  } finally {
    localWire.fill(0);
  }
}

async function authenticateCandidate({ pending, invitation, session, role, now }) {
  const peerWire = decodeDeliveryBytes(pending.candidate.peerGrantWire);
  const localReadyWire = decodeDeliveryBytes(pending.candidate.readyWire);
  try {
    const pair = await authenticatePair({ pending, peerWire, invitation, session, role, now });
    if (pair.pairDigest !== pending.candidate.pairDigest) throw new Error("Direct v5 recovery pair differs from its anchored digest.");
    openDirectV5RecoveryReady({ wire: localReadyWire, session, invitation, pair, author: "local", now });
    return { pair, localReadyWire };
  } catch (error) {
    localReadyWire.fill(0);
    throw error;
  } finally {
    peerWire.fill(0);
  }
}

function verifyFreshRouteCredentials(entry, intent, pair, role) {
  const local = selectGrant(pair, role).route;
  const peer = selectGrant(pair, role === "initiator" ? "responder" : "initiator").route;
  if (local.routeID.rawValue !== intent.clientCapabilities.routeID.rawValue ||
      local.sendCapability.rawValue !== intent.clientCapabilities.sendCapability.rawValue ||
      local.payloadKey.rawValue !== intent.payloadKey.rawValue) {
    throw new Error("Direct v5 recovery local grant differs from the anchored route intent.");
  }
  verifyDisjointCredentials(entry, intent, [peer.routeID, peer.sendCapability, peer.payloadKey]);
}

function verifyDisjointCredentials(entry, intent, peerCredentials = []) {
  const old = entry.routes;
  const abandonedHandles = entry.routeRecoveryAbandonments?.flatMap(({ freshRouteIDs }) => freshRouteIDs) ?? [];
  const credentials = [
    ...Object.values(old.localReceiveRoute.clientCapabilities), old.localReceiveRoute.payloadKey,
    old.peerSendRoute.routeID, old.peerSendRoute.sendCapability, old.peerSendRoute.payloadKey,
    ...(entry.installedRouteRecovery?.retiredRouteIDs ?? []), ...abandonedHandles,
    ...Object.values(intent.clientCapabilities), intent.payloadKey, ...peerCredentials
  ];
  if (new Set(credentials.map(({ rawValue }) => rawValue)).size !== credentials.length) {
    throw new Error("Direct v5 recovery requires credentials disjoint from the previous route pair.");
  }
}
