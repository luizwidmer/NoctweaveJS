import { NoctweaveWebClient } from "../src/client.js";
import {
  deriveDirectV5AttachmentBlobCapability, directV5AttachmentLimits, openDirectV5AttachmentChunk, verifyDirectV5AttachmentBytes
} from "../src/crypto/direct-v5-attachment.js";
import {
  isDirectV5DeliveryReceipt, openDirectV5DeliveryReceipt, sealDirectV5DeliveryReceipt
} from "../src/crypto/direct-v5-delivery-receipt.js";
import {
  directV5AuthenticatedReplayCounter,
  disposeDirectV5MessageSessionState,
  exportDirectV5MessageSessionState,
  restoreDirectV5MessageSessionState
} from "../src/crypto/direct-v5-message-session.js";
import {
  acceptDirectV5RouteLeaseControl,
  createDirectV5RouteLeaseControl,
  isDirectV5RouteLeaseControl
} from "../src/crypto/direct-v5-route-lease-control.js";
import { base64, canonicalJson, canonicalJsonBytes, swiftISODate } from "../src/crypto/swift-canonical.js";
import { normalizeRelayEndpoint } from "../src/endpoint.js";
import {
  opaqueRoutePacketSendAuthorizationExpiredV2,
  refreshOpaqueRoutePacketSendAuthorizationV2,
  sealOpaqueRouteBundleV2,
  validateOpaqueRouteSealedBundleV2
} from "../src/opaque-route-packet-v2.js";
import { makeOpaqueRouteSyncRequestV2 } from "../src/opaque-route-relay-v2.js";
import {
  createOpaqueRouteIdempotencyKeyV2,
  createOpaqueRouteProofNonceV2,
  makeOpaqueRouteRenewRequestV2,
  renewOpaqueReceiveRouteV2
} from "../src/opaque-route-v2.js";
import {
  markLocalOpaqueReceiveRouteGapV2, OpaqueRouteGapV2Error, updateLocalOpaqueReceiveRouteReassemblerV2
} from "../src/pairwise-opaque-route-v2.js";
import { NoctweaveRelayClient } from "../src/relay-client.js";
import { MemoryNoctweaveStore } from "../src/storage.js";
import {
  acceptDirectV5AttachmentChunkReceipt,
  acceptDirectV5AttachmentCreateReceipt,
  createDirectV5AttachmentUpload,
  directV5AttachmentCreateRequest,
  matchesDirectV5AttachmentUpload,
  nextDirectV5AttachmentUploadRequest
} from "./direct-v5-attachment-upload.js";
import {
  decodeDeliveryBytes,
  decodeStoredDirectV5Attachment,
  directV5AttachmentBinding,
  directV5PacketEpoch,
  directV5RouteLeaseDurationMs,
  emptyDirectV5Delivery,
  emptyDirectV5Receipts,
  maximumBrowserDirectV5AttachmentSendBytes,
  maximumDirectV5InboxEvents,
  maximumDirectV5PayloadBytes,
  maximumDirectV5ReceiptPackets,
  maximumDirectV5SendReceipts,
  maximumDirectV5UnconfirmedEnvelopes,
  packDirectV5SessionSnapshot,
  unpackDirectV5SessionSnapshot,
  wipeDirectV5SnapshotSecrets
} from "./direct-v5-messaging-state.js";
import { openBrowserDirectV5RouteRecovery } from "./direct-v5-route-recovery.js";

export { maximumBrowserDirectV5AttachmentSendBytes } from "./direct-v5-messaging-state.js";

const LOOPBACK_HOSTS = ["127.0.0.1", "::1", "[::1]"];
const UUID = /^[0-9A-F]{8}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{12}$/u;
const renewalWindowMs = 6 * 60 * 60 * 1_000;

export async function openBrowserDirectV5Messaging({
  relay, pqc, crypto, storageCrypto, allowInsecureLoopback, lease, read, update
}) {
  if (!(relay instanceof NoctweaveRelayClient)) throw new TypeError("Direct v5 delivery requires an explicit relay client.");
  const endpoint = { ...relay.endpoint };
  if (endpoint.transport !== "http" ||
      (!endpoint.useTLS && !(allowInsecureLoopback === true && LOOPBACK_HOSTS.includes(endpoint.host)))) {
    throw new TypeError("Direct v5 delivery requires HTTPS or explicitly enabled HTTP numeric loopback.");
  }
  const signature = pqc?.profile?.()?.signature;
  if (signature?.algorithm !== "ML-DSA-87" || signature.publicKeyLength !== 2_592 ||
      signature.secretKeyLength !== 4_896 || signature.signatureLength !== 4_627 ||
      typeof pqc.sign !== "function" || typeof pqc.verify !== "function") {
    throw new TypeError("Direct v5 delivery requires its explicit ML-DSA-87 provider.");
  }
  const client = new NoctweaveRelayClient(endpoint, {
    policy: relay.policy, timeoutMs: relay.timeoutMs, authToken: relay.authToken, fetch: relay.fetch, crypto
  });
  const opaque = new NoctweaveWebClient({
    relay: client, store: new MemoryNoctweaveStore(), stateKey: "direct-v5-delivery-transient", crypto
  });
  const network = { signal: lease.signal };
  const requireSameRelay = (entry) => {
    for (const stored of [entry.routes.localReceiveRoute.relay, entry.routes.peerSendRoute.relay]) {
      if (stored.tlsCertificateFingerprintSHA256 !== null || stored.directorySigningPublicKey !== null ||
          canonicalJson(normalizeRelayEndpoint(stored)) !== canonicalJson(endpoint)) {
        throw new TypeError("Direct v5 relay differs from the committed route endpoint.");
      }
    }
  };
  const view = (operation) => read((entry) => { requireSameRelay(entry); return operation(entry); });
  const change = (operation) => update((entry, requireUnusedRouteIDs) => {
    requireSameRelay(entry);
    return operation(entry, requireUnusedRouteIDs);
  });
  await view((entry) => validateUnconfirmedEnvelopes(entry.delivery, storageCrypto));
  const recovery = openBrowserDirectV5RouteRecovery({
    client, crypto, lease, view, change, allowInsecureLoopback, restore: (snapshot) => restore(snapshot, pqc),
    verifyDelivery: (entry, checkpoint) => verifyRecoveredDelivery(entry, checkpoint, storageCrypto),
    installDelivery: (entry, peerSendRoute, checkpoint) => installRecoveredDelivery(entry, peerSendRoute, checkpoint, crypto, storageCrypto)
  });

  const snapshot = () => view((entry) => publicDelivery(entry));
  let attachmentOperationInProgress = false;

  async function acknowledgeReceived(through) {
    if (!Number.isSafeInteger(through) || through < 0) throw new TypeError("Invalid Direct v5 inbox acknowledgement.");
    return change((entry) => {
      if (through > entry.snapshot.receiveCounter) throw new RangeError("Direct v5 inbox acknowledgement exceeds committed messages.");
      const acknowledged = entry.delivery?.acknowledgedThrough ?? 0;
      if (through <= acknowledged) return { result: acknowledged };
      entry.delivery.inbox = entry.delivery.inbox.slice(through - acknowledged);
      entry.delivery.acknowledgedThrough = through;
      return { changed: true, result: through };
    });
  }

  async function fetchAttachment({ counter } = {}) {
    if (!Number.isSafeInteger(counter) || counter < 1) throw new TypeError("Invalid Direct v5 attachment counter.");
    const opening = await view((entry) => lookupAttachment(entry, counter));
    const { descriptor, binding } = opening;
    const { metadata } = descriptor;
    const requireCurrent = async () => {
      await view((entry) => lookupAttachment(entry, counter, opening));
      lease.assertUsable();
    };
    const plaintext = new Uint8Array(metadata.byteCount);
    let capability;
    try {
      capability = await deriveDirectV5AttachmentBlobCapability({ crypto, binding, descriptor });
      const blobID = metadata.id.toLowerCase();
      const blobCapability = base64(capability);
      const { chunkSize } = directV5AttachmentLimits;
      const chunkCount = Math.ceil(metadata.byteCount / chunkSize);
      for (let chunkIndex = 0; chunkIndex < chunkCount; chunkIndex++) {
        await requireCurrent();
        const response = await client.fetchMediaBlob({ blobID, blobCapability, chunkIndex }, network);
        lease.assertUsable();
        const wire = decodeDeliveryBytes(response.payload);
        let clear;
        try {
          clear = await openDirectV5AttachmentChunk({ crypto, binding, descriptor, chunkIndex, wire });
          plaintext.set(clear, chunkIndex * chunkSize);
        } finally {
          wire.fill(0);
          clear?.fill(0);
        }
      }
      await verifyDirectV5AttachmentBytes({ crypto, descriptor, bytes: plaintext });
      await requireCurrent();
      return { attachment: metadata, bytes: plaintext };
    } catch (error) {
      plaintext.fill(0);
      throw error;
    } finally {
      capability?.fill(0);
    }
  }

  async function prepareSend({ messageId, payload }) {
    lease.assertUsable();
    if (typeof messageId !== "string" || messageId.length !== 36 || !UUID.test(messageId) ||
        !(payload instanceof Uint8Array) || payload.byteLength < 1 || payload.byteLength > maximumDirectV5PayloadBytes) {
      throw new TypeError("Direct v5 send requires an uppercase message UUID and a bounded payload.");
    }
    const clear = new Uint8Array(payload);
    try {
      const payloadDigest = await hash(clear, storageCrypto);
      return await change(async (entry) => {
        const delivery = entry.delivery ?? emptyDirectV5Delivery();
        const existing = outboundReplay(delivery, messageId, payloadDigest, false);
        if (existing) return { result: existing };
        requireRecoveryIdle(entry);
        requireNoPendingSend(delivery);
        if (delivery.attachmentUpload) {
          if (delivery.attachmentUpload.transactionId === messageId) throw conflictingOutbound();
          throw new Error("Direct v5 has an unfinished attachment upload. Resume or cancel it before preparing another message.");
        }
        return prepareOutbound(entry, delivery, { messageId, payloadDigest, payload: clear });
      });
    } finally {
      clear.fill(0);
    }
  }

  async function prepareOutbound(entry, delivery, { messageId, payloadDigest, payload, attachmentExpiresAt, attachmentBlobId }) {
    const route = requireOutboundCapacity(entry, delivery);
    const current = await restore(entry.snapshot, pqc);
    let sealed;
    try {
      sealed = attachmentExpiresAt === undefined ? await current.seal(payload) : await current.sealAttachment(payload);
      const bundle = await sealPacketBundle(crypto, route, sealed.wire);
      const counter = entry.snapshot.sendCounter;
      const envelopeDigest = await hash(sealed.wire, storageCrypto);
      requireRouteTime(route.validFrom, route.expiresAt);
      requireLiveAttachmentExpiry(attachmentExpiresAt);
      const attachment = attachmentBlobId === undefined ? {} : { attachmentBlobId, attachmentExpiresAt };
      entry.snapshot = packDirectV5SessionSnapshot(exportDirectV5MessageSessionState(sealed.state));
      delivery.pending = { messageId, payloadDigest, counter, envelopeDigest, bundle, nextPacketIndex: 0, ...attachment };
      const receipts = delivery.receipts ??= emptyDirectV5Receipts();
      receipts.unconfirmed.push({ counter, wire: base64(sealed.wire) });
      entry.delivery = delivery;
      return { changed: true, result: publicOutbound(delivery.pending, true) };
    } finally {
      sealed?.wire.fill(0);
      if (sealed) disposeDirectV5MessageSessionState(sealed.state);
      disposeDirectV5MessageSessionState(current);
    }
  }

  async function enqueueAttachment({ messageId, bytes, mimeType, ttlSeconds = directV5AttachmentLimits.defaultTTLSeconds } = {}) {
    requireAttachmentMessageId(messageId);
    const { minimumTTLSeconds, maximumTTLSeconds } = directV5AttachmentLimits;
    if (!(bytes instanceof Uint8Array) || bytes.byteLength < 1 || bytes.byteLength > maximumBrowserDirectV5AttachmentSendBytes ||
        typeof mimeType !== "string" || mimeType.length < 1 || mimeType.length > 128 ||
        !Number.isSafeInteger(ttlSeconds) || ttlSeconds < minimumTTLSeconds || ttlSeconds > maximumTTLSeconds) {
      throw new TypeError("Direct v5 browser attachment send requires 1 byte to 2 MiB, a MIME type, and a supported TTL.");
    }
    return await performAttachmentOperation(async () => {
      const clear = new Uint8Array(bytes);
      let prepared;
      try {
        const payloadDigest = await attachmentTransactionDigest({ byteCount: clear.byteLength, mimeType, ttlSeconds,
          sha384: await hash(clear, storageCrypto) }, storageCrypto);
        prepared = await change(async (entry) => {
          const delivery = entry.delivery ?? emptyDirectV5Delivery();
          const outbound = outboundReplay(delivery, messageId, payloadDigest, true);
          if (outbound) return { result: { outbound } };
          requireRecoveryIdle(entry);
          requireNoPendingSend(delivery);
          requireOutboundCapacity(entry, delivery);
          const binding = directV5AttachmentBinding(entry.snapshot);
          let intent = delivery.attachmentUpload;
          const changed = intent === undefined;
          if (intent) {
            if (intent.transactionId !== messageId) throw new Error("Direct v5 already has an unfinished attachment upload.");
            if (!await matchesDirectV5AttachmentUpload({ crypto, intent, binding, transactionId: messageId, bytes: clear,
              mimeType, ttlSeconds })) throw conflictingOutbound();
          } else {
            intent = await createDirectV5AttachmentUpload({ crypto, transactionId: messageId, binding, bytes: clear, mimeType, ttlSeconds });
            delivery.attachmentUpload = intent;
            entry.delivery = delivery;
          }
          const { descriptorWire } = intent;
          const { metadata: { id: attachmentBlobId } } = decodeStoredDirectV5Attachment(descriptorWire);
          return { changed, result: { payloadDigest, descriptorWire, attachmentBlobId } };
        });
      } finally {
        clear.fill(0);
      }
      return prepared.outbound ?? await driveAttachmentUpload({ messageId, ...prepared });
    });
  }

  async function retryAttachmentUpload({ messageId } = {}) {
    requireAttachmentMessageId(messageId);
    return await performAttachmentOperation(async () => {
      const prepared = await view(async (entry) => {
        const { existing, isPending } = findOutbound(entry.delivery, messageId);
        if (existing?.attachmentExpiresAt !== undefined) return { outbound: publicOutbound(existing, isPending) };
        const intent = requireAttachmentUpload(entry, messageId);
        const { metadata } = decodeStoredDirectV5Attachment(intent.descriptorWire);
        return { descriptorWire: intent.descriptorWire, attachmentBlobId: metadata.id,
          payloadDigest: await attachmentTransactionDigest(metadata, storageCrypto) };
      });
      return prepared.outbound ?? await driveAttachmentUpload({ messageId, ...prepared });
    });
  }

  async function cancelAttachmentUpload({ messageId } = {}) {
    requireAttachmentMessageId(messageId);
    return await performAttachmentOperation(() => change((entry) => {
      requireAttachmentUpload(entry, messageId);
      delete entry.delivery.attachmentUpload;
      return { changed: true };
    }));
  }

  async function performAttachmentOperation(operation) {
    lease.assertUsable();
    if (attachmentOperationInProgress) throw new Error("Direct v5 already has an attachment operation in progress.");
    attachmentOperationInProgress = true;
    try {
      return await operation();
    } finally {
      attachmentOperationInProgress = false;
    }
  }

  async function driveAttachmentUpload({ messageId, payloadDigest, descriptorWire, attachmentBlobId }) {
    while (true) {
      const step = await change(async (entry) => {
        const delivery = entry.delivery;
        const outbound = outboundReplay(delivery, messageId, payloadDigest, true, attachmentBlobId);
        if (outbound) return { result: { outbound } };
        requireRecoveryIdle(entry);
        const intent = requireAttachmentUpload(entry, messageId, descriptorWire);
        const route = requireOutboundCapacity(entry, delivery);
        const { validFrom, expiresAt } = route;
        const binding = directV5AttachmentBinding(entry.snapshot);
        if (intent.expiresAt === null) {
          const request = await directV5AttachmentCreateRequest({ crypto, intent, binding });
          return { result: { kind: "create", request, validFrom, expiresAt } };
        }
        const request = await nextDirectV5AttachmentUploadRequest({ crypto, intent, binding });
        if (request) return { result: { kind: "upload", request, validFrom, expiresAt, attachmentExpiresAt: intent.expiresAt } };
        const payload = decodeDeliveryBytes(descriptorWire);
        try {
          const prepared = await prepareOutbound(entry, delivery, { messageId, payloadDigest, payload,
            attachmentBlobId, attachmentExpiresAt: intent.expiresAt });
          delete delivery.attachmentUpload;
          return { changed: true, result: { outbound: prepared.result } };
        } finally {
          payload.fill(0);
        }
      });
      if (step.outbound) return step.outbound;
      lease.assertUsable();
      requireRouteTime(step.validFrom, step.expiresAt);
      requireLiveAttachmentExpiry(step.attachmentExpiresAt);
      const receipt = step.kind === "create" ? await client.createMediaBlob(step.request, network)
        : await client.uploadMediaBlob(step.request, network);
      await change(async (entry) => {
        if (outboundReplay(entry.delivery, messageId, payloadDigest, true, attachmentBlobId)) return {};
        requireRecoveryIdle(entry);
        const intent = requireAttachmentUpload(entry, messageId, descriptorWire);
        const route = entry.routes.peerSendRoute;
        requireRouteTime(route.validFrom, route.expiresAt);
        const binding = directV5AttachmentBinding(entry.snapshot);
        const next = step.kind === "create" ? await acceptDirectV5AttachmentCreateReceipt({ crypto, intent, binding, receipt })
          : acceptDirectV5AttachmentChunkReceipt({ intent, binding, receipt });
        if (next === intent) return {};
        entry.delivery.attachmentUpload = next;
        return { changed: true };
      });
    }
  }

  async function resumeSend({ messageId } = {}) {
    if (messageId !== undefined && (typeof messageId !== "string" || messageId.length !== 36 || !UUID.test(messageId))) {
      throw new TypeError("Direct v5 publication requires an uppercase message UUID.");
    }
    while (true) {
      const attempt = await change(async (entry) => {
        if (messageId !== undefined && entry.delivery?.sent.some((receipt) => receipt.messageId === messageId)) {
          return { result: { status: "relayAccepted", messageId } };
        }
        requireRecoveryIdle(entry);
        const candidate = entry.delivery?.pending;
        if (!candidate || (messageId !== undefined && messageId !== candidate.messageId)) {
          return { result: { status: "idle" } };
        }
        messageId = candidate.messageId;
        const route = entry.routes.peerSendRoute;
        requireRouteTime(route.validFrom, route.expiresAt);
        const index = candidate.nextPacketIndex;
        const { changed, packet } = await preparePendingPacket(crypto, route, candidate);
        return { changed, result: { messageId, packet, index, sendCapability: route.sendCapability,
          validFrom: route.validFrom, expiresAt: route.expiresAt } };
      });
      if (!attempt.packet) return attempt;
      lease.assertUsable();
      requireRouteTime(attempt.validFrom, attempt.expiresAt);
      const receipt = await client.enqueueOpaqueRoute({ packet: attempt.packet, sendCapability: attempt.sendCapability }, network);
      if (receipt.packetID.rawValue !== attempt.packet.packetID.rawValue) {
        throw new Error("Direct v5 relay acceptance does not match the pending packet.");
      }
      await change((entry) => {
        const delivery = entry.delivery;
        const candidate = delivery?.pending;
        if (candidate?.messageId !== attempt.messageId || candidate.nextPacketIndex > attempt.index) return {};
        requireRecoveryIdle(entry);
        const packet = candidate.bundle.packets[attempt.index];
        if (candidate.nextPacketIndex !== attempt.index || packet.packetID.rawValue !== attempt.packet.packetID.rawValue ||
            packet.sealedFrame !== attempt.packet.sealedFrame) {
          throw new Error("Direct v5 relay acceptance does not match the pending packet.");
        }
        if (attempt.index + 1 === candidate.bundle.packets.length) {
          completePendingSend(delivery);
        } else {
          candidate.nextPacketIndex += 1;
        }
        return { changed: true };
      });
    }
  }

  async function replayRecoveredMessages({ limit = 16 } = {}) {
    if (!Number.isSafeInteger(limit) || limit < 1 || limit > 64) throw new TypeError("Invalid Direct v5 recovery replay limit.");
    let published = 0;
    while (published < limit) {
      const attempt = await change(async (entry) => {
        requireNoPendingRouteRecovery(entry);
        const delivery = entry.delivery;
        const replay = delivery?.routeReplay;
        if (!replay) return { result: null };
        const route = entry.routes.peerSendRoute;
        requireRouteTime(route.validFrom, route.expiresAt);
        const counter = replay.nextCounter;
        let staged = false;
        if (replay.publication === null) {
          const bundle = delivery.pending?.counter === counter ? delivery.pending.bundle
            : await bundleRetainedEnvelope(delivery, counter, route, crypto, storageCrypto);
          replay.publication = { bundle, nextPacketIndex: 0 };
          staged = true;
        }
        const { changed, packet } = await preparePendingPacket(crypto, route, replay.publication);
        return { changed: changed || staged, result: {
          counter, packet, index: replay.publication.nextPacketIndex, sendCapability: route.sendCapability,
          validFrom: route.validFrom, expiresAt: route.expiresAt
        } };
      });
      if (attempt === null) return { status: "complete", packetsPublished: published };
      lease.assertUsable();
      requireRouteTime(attempt.validFrom, attempt.expiresAt);
      const receipt = await client.enqueueOpaqueRoute({ packet: attempt.packet, sendCapability: attempt.sendCapability }, network);
      if (receipt.packetID.rawValue !== attempt.packet.packetID.rawValue) throw new Error("Direct v5 recovery replay acknowledgment mismatch.");
      await change((entry) => {
        requireNoPendingRouteRecovery(entry);
        const delivery = entry.delivery;
        const replay = delivery?.routeReplay;
        if (entry.routes.peerSendRoute.routeID.rawValue !== attempt.packet.routeID.rawValue) {
          throw new Error("Direct v5 recovery replay route changed.");
        }
        if (!replay || replay.nextCounter > attempt.counter) return {};
        const publication = replay.publication;
        const packet = publication?.bundle.packets[attempt.index];
        if (replay.nextCounter !== attempt.counter || !packet || publication.nextPacketIndex < attempt.index ||
            packet.packetID.rawValue !== attempt.packet.packetID.rawValue || packet.sealedFrame !== attempt.packet.sealedFrame) {
          throw new Error("Direct v5 recovery replay does not match the anchored pending packet.");
        }
        if (publication.nextPacketIndex > attempt.index) return {};
        publication.nextPacketIndex += 1;
        if (publication.nextPacketIndex === publication.bundle.packets.length) {
          if (delivery.pending?.counter === attempt.counter) completePendingSend(delivery);
          advanceReplay(delivery, attempt.counter + 1, entry.snapshot.sendCounter);
        }
        return { changed: true };
      });
      published += 1;
    }
    return { status: await view((entry) => entry.delivery?.routeReplay ? "pending" : "complete"), packetsPublished: published };
  }

  async function publishPendingReceipt() {
    let counter;
    while (true) {
      const attempt = await change(async (entry) => {
        requireNoPendingRouteRecovery(entry);
        const route = entry.routes.peerSendRoute;
        const receipts = entry.delivery?.receipts;
        if (!receipts || receipts.latestInbound === null ||
            (counter !== undefined && receipts.publication?.counter !== counter)) {
          return { result: null };
        }
        let publication = receipts.publication;
        let staged = false;
        const checkpoint = receipts.latestInbound;
        if (publication === null && checkpoint.counter === receipts.publishedThrough) return { result: null };
        requireRouteTime(route.validFrom, route.expiresAt);
        if (publication === null) {
          const session = await restore(entry.snapshot, pqc);
          let wire;
          try {
            wire = sealDirectV5DeliveryReceipt({ checkpoint, session });
            const bundle = await sealPacketBundle(crypto, route, wire);
            if (bundle.packets.length > maximumDirectV5ReceiptPackets) throw new Error("Direct v5 delivery receipt bundle is too large.");
            publication = { counter: checkpoint.counter, bundle, nextPacketIndex: 0 };
            receipts.publication = publication;
            staged = true;
          } finally {
            wire?.fill(0);
            disposeDirectV5MessageSessionState(session);
          }
        }
        const index = publication.nextPacketIndex;
        const { changed, packet } = await preparePendingPacket(crypto, route, publication);
        return { changed: staged || changed, result: {
          counter: publication.counter, packet, index, sendCapability: route.sendCapability,
          peerValidFrom: route.validFrom, peerExpiresAt: route.expiresAt
        } };
      });
      if (attempt === null) return false;
      counter = attempt.counter;
      lease.assertUsable();
      requireRouteTime(attempt.peerValidFrom, attempt.peerExpiresAt);
      const receipt = await client.enqueueOpaqueRoute({ packet: attempt.packet, sendCapability: attempt.sendCapability }, network);
      if (receipt.packetID.rawValue !== attempt.packet.packetID.rawValue) {
        throw new Error("Direct v5 relay acceptance does not match the pending delivery receipt packet.");
      }
      const finished = await change((entry) => {
        requireNoPendingRouteRecovery(entry);
        if (entry.routes.peerSendRoute.routeID.rawValue !== attempt.packet.routeID.rawValue) {
          throw new Error("Direct v5 delivery receipt route changed.");
        }
        const receipts = entry.delivery?.receipts;
        const publication = receipts?.publication;
        if (publication?.counter !== counter || publication.nextPacketIndex > attempt.index) {
          return { result: (receipts?.publishedThrough ?? -1) >= counter };
        }
        const packet = publication.bundle.packets[attempt.index];
        if (publication.nextPacketIndex !== attempt.index || packet.packetID.rawValue !== attempt.packet.packetID.rawValue ||
            packet.sealedFrame !== attempt.packet.sealedFrame) {
          throw new Error("Direct v5 relay acceptance does not match the pending delivery receipt packet.");
        }
        if (attempt.index + 1 === publication.bundle.packets.length) {
          receipts.publishedThrough = counter;
          receipts.publication = null;
          return { changed: true, result: true };
        }
        publication.nextPacketIndex += 1;
        return { changed: true, result: false };
      });
      if (finished) return true;
    }
  }

  async function maintainReceiveRoute({ allowEarlyRenewal = false } = {}) {
    if (typeof allowEarlyRenewal !== "boolean") throw new TypeError("Direct v5 early route renewal must be a boolean.");
    const attempt = await change(async (entry) => {
      requireNoPendingRouteRecovery(entry);
      const local = entry.routes.localReceiveRoute;
      const routeID = local.route.routeID.rawValue;
      const installed = local.route.lease;
      const pending = entry.routeLeaseMaintenance;
      if (pending?.kind === "publish") return { result: { routeID, serial: installed.renewalSequence } };

      let request = pending?.request;
      if (request === undefined) {
        requireRouteTime(installed.issuedAt, installed.expiresAt);
        if (local.gapState !== null) throw new Error("Direct v5 receive route has an unresolved cursor gap.");
        const now = Date.now();
        const authorizedAt = Math.floor(now / 1_000) * 1_000;
        const newExpiry = authorizedAt + directV5RouteLeaseDurationMs;
        const oldExpiry = Date.parse(installed.expiresAt);
        if (newExpiry <= oldExpiry || (!allowEarlyRenewal && oldExpiry - now > renewalWindowMs)) {
          return { result: null };
        }
        request = await makeOpaqueRouteRenewRequestV2({
          crypto, capabilities: local.clientCapabilities, current: local.route,
          newExpiry: swiftISODate(new Date(newExpiry)), authorizedAt: swiftISODate(new Date(authorizedAt)),
          idempotencyKey: await createOpaqueRouteIdempotencyKeyV2(crypto),
          nonce: await createOpaqueRouteProofNonceV2(crypto)
        });
        entry.routeLeaseMaintenance = { kind: "renew", request };
      }
      const { renewCapability } = local.clientCapabilities;
      const expected = await renewOpaqueReceiveRouteV2({
        crypto, current: local.route, request, presentedCapability: renewCapability,
        confidentialTransport: true, receivedAt: request.authorizedAt
      });
      return {
        changed: pending === undefined,
        result: { routeID, serial: request.renewalSequence, submission: { request, renewCapability }, expected }
      };
    });
    if (attempt === null) return { status: "current" };
    if (attempt.submission) {
      const { authorizedAt, newExpiry } = attempt.submission.request;
      requireRouteTime(authorizedAt, newExpiry);
      lease.assertUsable();
      const received = await client.renewOpaqueRoute(attempt.submission, network);
      if (canonicalJson(received) !== canonicalJson(attempt.expected)) {
        throw new Error("Direct v5 relay did not acknowledge the exact requested renewal.");
      }
      await change(async (entry) => {
        const local = requireCurrentReceiveRoute(entry, attempt.routeID);
        requireRouteTime(authorizedAt, newExpiry);
        const pending = entry.routeLeaseMaintenance;
        if (pending?.kind !== "renew" ||
            pending.request.idempotencyKey.rawValue !== attempt.submission.request.idempotencyKey.rawValue) return {};
        const session = await restore(entry.snapshot, pqc);
        let wire;
        try {
          wire = await createDirectV5RouteLeaseControl({ session, localRoute: local, renewedRoute: attempt.expected });
          const bundle = await sealPacketBundle(crypto, entry.routes.peerSendRoute, wire);
          entry.routes.localReceiveRoute = { ...local, route: attempt.expected };
          entry.routeLeaseMaintenance = { kind: "publish", bundle, nextPacketIndex: 0 };
          return { changed: true };
        } finally {
          wire?.fill(0);
          disposeDirectV5MessageSessionState(session);
        }
      });
    }
    return publishReceiveLease(attempt.routeID, attempt.serial);
  }

  async function publishReceiveLease(routeID, serial) {
    while (true) {
      const attempt = await change(async (entry) => {
        const local = requireCurrentReceiveRoute(entry, routeID);
        const pending = entry.routeLeaseMaintenance;
        const localLease = local.route.lease;
        if (pending?.kind !== "publish" || localLease.renewalSequence !== serial) {
          return { result: null };
        }
        requireRouteTime(localLease.issuedAt, localLease.expiresAt);
        const route = entry.routes.peerSendRoute;
        if (!routeTimeIsActive(route.validFrom, route.expiresAt)) return { result: { status: "deferred" } };
        const { changed, packet } = await preparePendingPacket(crypto, route, pending);
        return { changed, result: { packet, index: pending.nextPacketIndex, route, localLease } };
      });
      if (attempt === null) return { status: "renewed" };
      if (attempt.status === "deferred" || !routeTimeIsActive(attempt.route.validFrom, attempt.route.expiresAt)) {
        return { status: "deferred" };
      }
      lease.assertUsable();
      requireRouteTime(attempt.localLease.issuedAt, attempt.localLease.expiresAt);
      await client.enqueueOpaqueRoute({ packet: attempt.packet, sendCapability: attempt.route.sendCapability }, network);
      await change((entry) => {
        const local = requireCurrentReceiveRoute(entry, routeID);
        const pending = entry.routeLeaseMaintenance;
        if (pending?.kind !== "publish" || local.route.lease.renewalSequence !== serial ||
            pending.nextPacketIndex > attempt.index) return {};
        const packet = pending.bundle.packets[pending.nextPacketIndex];
        if (pending.nextPacketIndex !== attempt.index || packet.packetID.rawValue !== attempt.packet.packetID.rawValue ||
            packet.sealedFrame !== attempt.packet.sealedFrame) {
          throw new Error("Direct v5 relay acceptance does not match the pending lease control packet.");
        }
        if (attempt.index + 1 === pending.bundle.packets.length) delete entry.routeLeaseMaintenance;
        else pending.nextPacketIndex += 1;
        return { changed: true };
      });
    }
  }

  async function syncReceive({ limit = 16 } = {}) {
    const { opening, observedSerial } = await view((entry) => {
      requireNoPendingRouteRecovery(entry);
      return { opening: structuredClone(entry.routes.localReceiveRoute), observedSerial: entry.observedReceiveLeaseSerial ?? 0 };
    });
    requireRouteTime(opening.route.lease.issuedAt, opening.route.lease.expiresAt);
    const checkpoint = canonicalJson(opening);
    const receivedWires = [];
    let received = [];
    const authorizedAt = swiftISODate();
    lease.assertUsable();
    const persistGap = ({ localReceiveRoute, batch }) => {
      if (localReceiveRoute.gapState.reason === "retentionExpired" && batch.startsAfterSequence !== batch.retentionFloorSequence) {
        throw new Error("Direct v5 relay batch begins beyond its reported retention floor.");
      }
      verifiedReceiveLeaseSerial(batch, opening, observedSerial);
      return change((entry) => {
        requireRouteTime(opening.route.lease.issuedAt, opening.route.lease.expiresAt);
        requireCheckpoint(entry, checkpoint, observedSerial);
        entry.routes.localReceiveRoute = localReceiveRoute;
        entry.delivery ??= emptyDirectV5Delivery();
        return { changed: true };
      });
    };
    let synced;
    try {
      synced = await opaque.syncOpaqueRoute(opening, { limit, authorizedAt, relayOptions: network, persistLocalState: persistGap });
    } catch (error) {
      if (error?.code !== "conflict" || opening.committedCursor === null) throw error;
      await view((entry) => requireCheckpoint(entry, checkpoint, observedSerial));
      const observation = await observeRetentionLoss(opening, observedSerial);
      if (observation === null) throw error;
      await persistGap(observation);
      const { localReceiveRoute } = observation;
      throw new OpaqueRouteGapV2Error(localReceiveRoute.gapState, localReceiveRoute);
    }
    const nextObservedSerial = verifiedReceiveLeaseSerial(synced.batch, opening, observedSerial);
    try {
      let local = opening;
      for (const record of synced.batch.packets) {
        lease.assertUsable();
        const consumed = await updateLocalOpaqueReceiveRouteReassemblerV2({
          crypto, localReceiveRoute: local,
          update: (reassembler) => reassembler.consume({
            crypto, packet: record.packet, payloadKey: local.payloadKey, routeRevision: directV5PacketEpoch
          })
        });
        local = consumed.localReceiveRoute;
        if (consumed.result.status === "complete") receivedWires.push(consumed.result.bundle.payload);
      }
      lease.assertUsable();
      const acknowledgement = await opaque.commitOpaqueRoute({
        localReceiveRoute: local,
        batch: synced.batch,
        persistLocalState: async ({ localReceiveRoute }) => {
          received = await change(async (entry) => {
            requireRouteTime(opening.route.lease.issuedAt, opening.route.lease.expiresAt);
            requireCheckpoint(entry, checkpoint, observedSerial);
            const changedRoute = canonicalJson(localReceiveRoute) !== checkpoint;
            if (!changedRoute && receivedWires.length === 0) return { result: [] };
            entry.delivery ??= emptyDirectV5Delivery();
            const events = await acceptReceivedWires(entry, receivedWires, pqc, storageCrypto);
            entry.routes.localReceiveRoute = localReceiveRoute;
            if (nextObservedSerial !== observedSerial) entry.observedReceiveLeaseSerial = nextObservedSerial;
            return { changed: true, result: events };
          });
          lease.assertUsable();
          requireRouteTime(opening.route.lease.issuedAt, opening.route.lease.expiresAt);
        }
      }, { authorizedAt, relayOptions: network });
      lease.assertUsable();
      return { received: received.map(publicEvent), hasMore: synced.batch.hasMore, relayCommit: acknowledgement.relayCommit };
    } finally {
      for (const wire of receivedWires) wire.fill(0);
    }
  }

  async function observeRetentionLoss(opening, observedSerial) {
    lease.assertUsable();
    requireRouteTime(opening.route.lease.issuedAt, opening.route.lease.expiresAt);
    try {
      const authorizedAt = swiftISODate();
      const request = await makeOpaqueRouteSyncRequestV2({
        crypto, capabilities: opening.clientCapabilities, after: null, limit: 1, authorizedAt
      });
      lease.assertUsable();
      const batch = await client.syncOpaqueRoute({ request, readCredential: opening.clientCapabilities.readCredential }, network);
      if (batch.startsAfterSequence !== batch.retentionFloorSequence || batch.retentionFloorSequence <= opening.committedSequence) {
        return null;
      }
      verifiedReceiveLeaseSerial(batch, opening, observedSerial);
      const localReceiveRoute = await markLocalOpaqueReceiveRouteGapV2({ crypto, localReceiveRoute: opening, batch, detectedAt: authorizedAt });
      return { localReceiveRoute, batch };
    } catch {
      return null;
    }
  }

  return Object.freeze({
    prepareSend, enqueueAttachment, retryAttachmentUpload, cancelAttachmentUpload, resumeSend, publishPendingReceipt,
    maintainReceiveRoute, syncReceive, snapshot, acknowledgeReceived, fetchAttachment,
    replayRecoveredMessages, ...recovery
  });
}

async function acceptReceivedWires(entry, wires, pqc, storageCrypto) {
  if (wires.length === 0) return [];
  const restored = await restore(entry.snapshot, pqc);
  const states = [restored];
  let current = restored;
  const events = [];
  const acknowledged = entry.delivery.acknowledgedThrough ?? 0;
  try {
    for (const wire of wires) {
      if (isDirectV5RouteLeaseControl(wire)) {
        const { route, digest } = await acceptDirectV5RouteLeaseControl({
          wire, session: current, peerRoute: entry.routes.peerSendRoute, lastControlDigest: entry.peerLeaseControlDigest
        });
        entry.routes.peerSendRoute = route;
        entry.peerLeaseControlDigest = digest;
        continue;
      }
      if (isDirectV5DeliveryReceipt(wire)) {
        acceptPeerReceipt(entry.delivery, openDirectV5DeliveryReceipt({ wire, session: current }));
        continue;
      }
      const wireDigest = await hash(wire, storageCrypto);
      let opened;
      try {
        opened = await current.openTyped(wire);
      } catch (error) {
        const replayCounter = directV5AuthenticatedReplayCounter(error);
        if (replayCounter !== null && (replayCounter < acknowledged ||
            entry.delivery.inbox[replayCounter - acknowledged]?.wireDigest === wireDigest)) continue;
        throw error;
      }
      current = opened.state;
      states.push(current);
      try {
        if (entry.delivery.inbox.length >= maximumDirectV5InboxEvents) throw new Error("Direct v5 inbox capacity is exhausted.");
        const event = { counter: entry.snapshot.receiveCounter + events.length, wireDigest, payload: base64(opened.plaintext),
          ...(opened.kind === "attachment" ? { kind: "attachment" } : {}) };
        entry.delivery.inbox.push(event);
        const receipts = entry.delivery.receipts ??= emptyDirectV5Receipts();
        receipts.latestInbound = { counter: event.counter, envelopeDigest: wireDigest };
        events.push(event);
      } finally {
        opened.plaintext.fill(0);
      }
    }
    if (events.length > 0) entry.snapshot = packDirectV5SessionSnapshot(exportDirectV5MessageSessionState(current));
    return events;
  } finally {
    for (const state of states) disposeDirectV5MessageSessionState(state);
  }
}

function completePendingSend(delivery) {
  const { messageId, payloadDigest, counter, envelopeDigest, attachmentExpiresAt, attachmentBlobId } = delivery.pending;
  delivery.sent.push({ messageId, payloadDigest, counter, ...(envelopeDigest === undefined ? {} : { envelopeDigest }),
    ...(attachmentBlobId === undefined ? {} : { attachmentBlobId, attachmentExpiresAt }) });
  delivery.pending = null;
}

function requireAttachmentMessageId(messageId) {
  if (typeof messageId !== "string" || messageId.length !== 36 || !UUID.test(messageId)) {
    throw new TypeError("Direct v5 attachment send requires an uppercase message UUID.");
  }
}

function conflictingOutbound() {
  return new Error("Direct v5 message ID already names a different payload.");
}

function outboundReplay(delivery, messageId, payloadDigest, isAttachment, attachmentBlobId) {
  const { existing, isPending } = findOutbound(delivery, messageId);
  if (!existing) return null;
  if (existing.payloadDigest !== payloadDigest || (existing.attachmentExpiresAt !== undefined) !== isAttachment) {
    throw conflictingOutbound();
  }
  if (attachmentBlobId !== undefined && existing.attachmentBlobId !== attachmentBlobId) throw staleAttachmentUpload();
  return publicOutbound(existing, isPending);
}

function findOutbound(delivery, messageId) {
  const pending = delivery?.pending;
  if (pending?.messageId === messageId) return { existing: pending, isPending: true };
  return { existing: delivery?.sent.find((receipt) => receipt.messageId === messageId), isPending: false };
}

function publicOutbound(receipt, isPending) {
  return { messageId: receipt.messageId, counter: receipt.counter + 1, status: isPending ? "prepared" : "relayAccepted",
    ...publicAttachmentExpiry(receipt) };
}

function requireNoPendingSend(delivery) {
  if (delivery.pending !== null) throw new Error("Direct v5 has one pending send. Resume it before preparing another.");
}

function requireOutboundCapacity(entry, delivery) {
  if (delivery.sent.length >= maximumDirectV5SendReceipts) throw new Error("Direct v5 send receipt capacity is exhausted.");
  if ((delivery.receipts?.unconfirmed.length ?? 0) >= maximumDirectV5UnconfirmedEnvelopes) {
    throw new Error("Direct v5 is waiting for a peer delivery receipt before preparing another message.");
  }
  const route = entry.routes.peerSendRoute;
  requireRouteTime(route.validFrom, route.expiresAt);
  return route;
}

function requireAttachmentUpload(entry, messageId, descriptorWire) {
  const intent = entry.delivery?.attachmentUpload;
  if (intent?.transactionId !== messageId || (descriptorWire !== undefined && intent.descriptorWire !== descriptorWire)) {
    throw staleAttachmentUpload();
  }
  return intent;
}

function staleAttachmentUpload() {
  return new Error("The unfinished Direct v5 attachment upload is no longer current.");
}

function requireLiveAttachmentExpiry(attachmentExpiresAt) {
  if (attachmentExpiresAt !== undefined && Date.parse(attachmentExpiresAt) <= Date.now()) {
    throw new Error("Direct v5 attachment upload has expired.");
  }
}

async function attachmentTransactionDigest({ byteCount, mimeType, sha384, ttlSeconds }, storageCrypto) {
  return hash(canonicalJsonBytes({ byteCount, mimeType, sha384, ttlSeconds }), storageCrypto);
}

function acceptPeerReceipt(delivery, { counter, envelopeDigest }) {
  const transaction = counter < delivery.sent.length ? delivery.sent[counter]
    : counter === delivery.sent.length ? delivery.pending : null;
  if (!transaction) throw new Error("Direct v5 delivery receipt names an unknown send counter.");
  if (transaction.envelopeDigest === undefined) return;
  if (transaction.envelopeDigest !== envelopeDigest) throw new Error("Direct v5 delivery receipt digest does not match sent envelope.");
  const receipts = delivery.receipts;
  if (counter <= (receipts.confirmedThrough ?? -1)) return;
  if (transaction === delivery.pending) completePendingSend(delivery);
  receipts.confirmedThrough = counter;
  receipts.unconfirmed = receipts.unconfirmed.filter((entry) => entry.counter > counter);
  if (delivery.routeReplay?.nextCounter <= counter) {
    advanceReplay(delivery, counter + 1, delivery.sent.length + (delivery.pending === null ? 0 : 1));
  }
}

async function verifyRecoveredDelivery(entry, checkpoint, storageCrypto) {
  const delivery = entry.delivery ?? emptyDirectV5Delivery();
  const receipts = delivery.receipts ?? emptyDirectV5Receipts();
  if (receipts.confirmedThrough !== null && (checkpoint === null || checkpoint.counter < receipts.confirmedThrough)) {
    throw new Error("Direct v5 recovery peer checkpoint rolls back authenticated delivery.");
  }
  if (checkpoint !== null) {
    const transaction = delivery.sent[checkpoint.counter] ??
      (delivery.pending?.counter === checkpoint.counter ? delivery.pending : null);
    if (!transaction?.envelopeDigest || transaction.envelopeDigest !== checkpoint.envelopeDigest) {
      throw new Error("Direct v5 recovery peer checkpoint does not match a committed envelope digest.");
    }
  }
  const first = (checkpoint?.counter ?? -1) + 1;
  const suffix = receipts.unconfirmed.filter(({ counter }) => counter >= first);
  if (suffix.length !== entry.snapshot.sendCounter - first || suffix.some(({ counter }, index) => counter !== first + index)) {
    throw new Error("Direct v5 recovery requires every unconfirmed exact envelope.");
  }
  await validateUnconfirmedEnvelopes(delivery, storageCrypto);
  return first;
}

async function installRecoveredDelivery(entry, route, checkpoint, crypto, storageCrypto) {
  const first = await verifyRecoveredDelivery(entry, checkpoint, storageCrypto);
  const delivery = entry.delivery ??= emptyDirectV5Delivery();
  const receipts = delivery.receipts ??= emptyDirectV5Receipts();
  if (checkpoint !== null) acceptPeerReceipt(delivery, checkpoint);
  if (delivery.pending !== null) {
    delivery.pending.bundle = route === null ? null
      : await bundleRetainedEnvelope(delivery, delivery.pending.counter, route, crypto, storageCrypto);
    delivery.pending.nextPacketIndex = 0;
  }
  receipts.publishedThrough = null;
  receipts.publication = null;
  if (route === null) delete delivery.routeReplay;
  else advanceReplay(delivery, first, entry.snapshot.sendCounter);
}

function requireRecoveryIdle(entry) {
  requireUsableRecoveryLineage(entry);
  if (entry.routeRecovery || entry.delivery?.routeReplay) {
    throw new Error("Direct v5 route recovery or retained envelope replay is in progress.");
  }
}

function requireNoPendingRouteRecovery(entry) {
  requireUsableRecoveryLineage(entry);
  if (entry.routeRecovery !== undefined) throw new Error("Direct v5 route recovery is in progress.");
}

function requireUsableRecoveryLineage(entry) {
  if (entry.installedRouteRecovery?.replacementRequired) {
    throw new Error("Direct v5 delivery requires a fresh recovery invitation to replace expired routes.");
  }
}

function requireCurrentReceiveRoute(entry, routeID) {
  requireNoPendingRouteRecovery(entry);
  const local = entry.routes.localReceiveRoute;
  if (local.route.routeID.rawValue !== routeID) throw new Error("Direct v5 receive route changed.");
  return local;
}

function advanceReplay(delivery, counter, sendCounter) {
  if (counter < sendCounter) delivery.routeReplay = { nextCounter: counter, publication: null };
  else delete delivery.routeReplay;
}

async function bundleRetainedEnvelope(delivery, counter, route, crypto, storageCrypto) {
  const retained = delivery.receipts?.unconfirmed.find((entry) => entry.counter === counter);
  const transaction = delivery.sent[counter] ?? delivery.pending;
  if (!retained || !transaction) throw new Error("Direct v5 recovery is missing a retained envelope.");
  const wire = decodeDeliveryBytes(retained.wire);
  try {
    if (await hash(wire, storageCrypto) !== transaction.envelopeDigest) {
      throw new Error("Direct v5 retained envelope does not match its committed digest.");
    }
    return await sealPacketBundle(crypto, route, wire);
  } finally {
    wire.fill(0);
  }
}

async function validateUnconfirmedEnvelopes(delivery, storageCrypto) {
  for (const { counter, wire } of delivery?.receipts?.unconfirmed ?? []) {
    const transaction = delivery.sent[counter] ?? delivery.pending;
    const envelope = decodeDeliveryBytes(wire);
    try {
      if (await hash(envelope, storageCrypto) !== transaction.envelopeDigest) {
        throw new Error("Direct v5 retained envelope does not match its committed digest.");
      }
    } finally {
      envelope.fill(0);
    }
  }
}

async function restore(stored, pqc) {
  const snapshot = unpackDirectV5SessionSnapshot(stored);
  try {
    return await restoreDirectV5MessageSessionState({ snapshot, pqc });
  } finally {
    wipeDirectV5SnapshotSecrets(snapshot);
  }
}

function publicDelivery({ snapshot, delivery, installedRouteRecovery }) {
  const pending = delivery?.pending;
  const upload = delivery?.attachmentUpload;
  return {
    relationshipId: snapshot.relationshipId, conversationId: snapshot.conversationId,
    sendCounter: snapshot.sendCounter, receiveCounter: snapshot.receiveCounter,
    ...(installedRouteRecovery?.replacementRequired ? { replacementRequired: true } : {}),
    peerReceivedThrough: (delivery?.receipts?.confirmedThrough ?? -1) + 1,
    acknowledgedThrough: delivery?.acknowledgedThrough ?? 0,
    pending: pending ? {
      messageId: pending.messageId, counter: pending.counter + 1,
      nextPacketIndex: pending.nextPacketIndex, packetCount: pending.bundle?.packets.length ?? 0,
      ...publicAttachmentExpiry(pending)
    } : null,
    ...(upload ? { attachmentUpload: { messageId: upload.transactionId, uploadedChunks: upload.uploadedChunks,
      chunkCount: upload.chunks.length, expiresAt: upload.expiresAt } } : {}),
    sent: (delivery?.sent ?? []).map((receipt) => ({ messageId: receipt.messageId, counter: receipt.counter + 1,
      ...publicAttachmentExpiry(receipt) })),
    inbox: (delivery?.inbox ?? []).map(publicEvent)
  };
}

function publicAttachmentExpiry({ attachmentExpiresAt }) {
  return attachmentExpiresAt === undefined ? {} : { attachmentExpiresAt };
}

function publicEvent({ counter, payload, kind }) {
  if (kind === "attachment") {
    return { counter: counter + 1, kind, attachment: decodeStoredDirectV5Attachment(payload).metadata };
  }
  return { counter: counter + 1, payload: decodeDeliveryBytes(payload) };
}

function lookupAttachment({ delivery, snapshot }, counter, opening) {
  const event = delivery?.inbox[counter - 1 - (delivery.acknowledgedThrough ?? 0)];
  if (event?.kind !== "attachment" || event.counter !== counter - 1) {
    throw new Error("The Direct v5 attachment is no longer in the protected inbox.");
  }
  const binding = directV5AttachmentBinding(snapshot, snapshot.role === "initiator" ? "responder" : "initiator");
  const { wireDigest, payload } = event;
  if (opening) {
    if (opening.wireDigest !== wireDigest || opening.payload !== payload || canonicalJson(opening.binding) !== canonicalJson(binding)) {
      throw new Error("The protected Direct v5 attachment changed during download.");
    }
    return;
  }
  return { binding, wireDigest, payload, descriptor: decodeStoredDirectV5Attachment(payload) };
}

function verifiedReceiveLeaseSerial(batch, localReceiveRoute, observedSerial) {
  const { renewalSequence: installedSerial, policy } = localReceiveRoute.route.lease;
  const encodedFrameLength = 4 * Math.ceil(policy.paddingBucket / 3);
  let serial = observedSerial;
  for (const { packet, routeRevision } of batch.packets) {
    if (packet.sealedFrame.length !== encodedFrameLength) {
      throw new Error("Direct v5 relay packet padding differs from the installed route policy.");
    }
    if (routeRevision > installedSerial) throw new Error("Direct v5 relay packet exceeds the installed route lease revision.");
    if (routeRevision < serial) throw new Error("Direct v5 relay packet rolls back the observed route lease revision.");
    serial = routeRevision;
  }
  return serial;
}

function requireCheckpoint(entry, checkpoint, observedSerial) {
  requireNoPendingRouteRecovery(entry);
  if (canonicalJson(entry.routes.localReceiveRoute) !== checkpoint || (entry.observedReceiveLeaseSerial ?? 0) !== observedSerial) {
    throw new Error("Direct v5 receive checkpoint changed. Retry sync from the committed cursor.");
  }
}

function requireRouteTime(validFrom, expiresAt) {
  if (!routeTimeIsActive(validFrom, expiresAt)) throw new Error("Direct v5 relay route is outside its active lease.");
}

function routeTimeIsActive(validFrom, expiresAt) {
  const now = Date.now();
  return Date.parse(validFrom) <= now && Date.parse(expiresAt) > now;
}

function sealPacketBundle(crypto, route, payload) {
  return sealOpaqueRouteBundleV2({
    crypto, payload, routeRevision: directV5PacketEpoch, paddingBucket: route.policy.paddingBucket,
    payloadKey: route.payloadKey, sendAuthority: { routeID: route.routeID, sendCapability: route.sendCapability }
  });
}

async function preparePendingPacket(crypto, route, pending) {
  const bundle = await validateOpaqueRouteSealedBundleV2({ crypto, bundle: pending.bundle });
  const index = pending.nextPacketIndex;
  let packet = bundle.packets[index];
  const authorizedAt = swiftISODate();
  if (!opaqueRoutePacketSendAuthorizationExpiredV2({ packet, at: authorizedAt })) {
    return { changed: false, packet };
  }
  packet = await refreshOpaqueRoutePacketSendAuthorizationV2({
    crypto, packet, authorizedAt, sendAuthority: { routeID: route.routeID, sendCapability: route.sendCapability }
  });
  pending.bundle.packets[index] = packet;
  return { changed: true, packet };
}

async function hash(bytes, crypto) {
  return base64(new Uint8Array(await crypto.subtle.digest("SHA-384", bytes)));
}
