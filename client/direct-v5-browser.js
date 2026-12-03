import { base64 } from "../src/index.js";
import { requireBase64 } from "../src/private-v2.js";
import {
  maximumDirectV5RecoveryAbandonmentBytes, maximumDirectV5RecoveryContinuationBytes
} from "../src/crypto/direct-v5-route-recovery.js";
import { createBrowserDirectV5PairingAttempt } from "./direct-v5-enrollment.js";
import { maximumBrowserDirectV5AttachmentSendBytes } from "./direct-v5-messaging-delivery.js";

export function mountDirectV5Browser({ document, vault, pqc, makeRelayClient, defaultRelay, onActivated }) {
  const get = (id) => document.getElementById(id);
  const pair = get("directV5Pairing");
  const chat = get("directV5Messaging");
  const role = get("directV5Role");
  const localAuthority = get("directV5LocalAuthority");
  const peerAuthority = get("directV5PeerAuthority");
  const enrollment = get("directV5Enrollment");
  const digest = get("directV5EnrollmentDigest");
  const generate = get("directV5GenerateAuthority");
  const prepare = get("directV5PrepareEnrollment");
  const start = get("directV5StartPairing");
  const pairingStatus = get("directV5PairingStatus");
  const threads = get("directV5Relationships");
  const messages = get("directV5Messages");
  const composer = get("directV5Text");
  const send = get("directV5Send");
  const attachmentFile = get("directV5AttachmentFile");
  const sendAttachment = get("directV5SendAttachment");
  const retryAttachment = get("directV5RetryAttachment");
  const cancelAttachment = get("directV5CancelAttachment");
  const attachmentProgress = get("directV5AttachmentProgress");
  const sync = get("directV5Sync");
  const retry = get("directV5RetrySend");
  const deliveryStatus = get("directV5DeliveryStatus");
  const recovery = get("directV5Recovery");
  const recoveryInvitation = get("directV5RecoveryInvitation");
  const createRecovery = get("directV5CreateRecovery");
  const exportRecoveryInvitation = get("directV5ExportRecoveryInvitation");
  const acceptRecovery = get("directV5AcceptRecovery");
  const resumeRecovery = get("directV5ResumeRecovery");
  const recoveryStatus = get("directV5RecoveryStatus");
  const recoveryContinuation = get("directV5RecoveryContinuation");
  const exportContinuation = get("directV5ExportContinuation");
  const exportPreviousContinuation = get("directV5ExportPreviousContinuation");
  const acceptContinuation = get("directV5AcceptContinuation");
  const recoveryAbandonment = get("directV5RecoveryAbandonment");
  const abandonRecovery = get("directV5AbandonRecovery");
  const exportAbandonment = get("directV5ExportAbandonment");
  const acceptAbandonment = get("directV5AcceptAbandonment");
  const scope = new AbortController();
  const listen = { signal: scope.signal };
  let attempt;
  let runner;
  let timer;
  let pairingBusy = false;
  let deliveryBusy = false;
  let replacementRequired = false;
  let prepared = false;
  let currentThreads = [];
  let pendingSend;
  let attachmentUpload;

  function clearPairing() {
    clearTimeout(timer);
    attempt?.close();
    attempt = undefined;
    runner = undefined;
    prepared = false;
    for (const input of [localAuthority, peerAuthority, enrollment, digest]) input.value = "";
  }

  function renderPairing() {
    const initiates = role.value === "initiator";
    prepare.hidden = !initiates;
    prepare.disabled = pairingBusy || !attempt || Boolean(runner) || prepared;
    start.disabled = pairingBusy || !attempt || (initiates && !prepared);
    start.textContent = runner ? "Retry pairing" : "Start pairing";
    enrollment.readOnly = initiates;
    digest.readOnly = initiates;
    role.disabled = pairingBusy;
    generate.disabled = pairingBusy;
  }

  async function runPairing(operation) {
    if (pairingBusy || scope.signal.aborted) return;
    pairingBusy = true;
    renderPairing();
    try {
      await operation();
    } catch (error) {
      if (!scope.signal.aborted) pairingStatus.textContent = error.message;
    } finally {
      pairingBusy = false;
      if (!scope.signal.aborted) renderPairing();
    }
  }

  function decodeField(field, size, label) {
    const value = field.value.trim();
    if (value.length > field.maxLength) throw new Error(`${label} exceeds the allowed length.`);
    return requireBase64(value, size, label);
  }

  role.addEventListener("change", () => {
    clearPairing();
    pairingStatus.textContent = "Generate your fresh authority to begin.";
    renderPairing();
  }, listen);

  generate.addEventListener("click", () => void runPairing(async () => {
    clearPairing();
    attempt = createBrowserDirectV5PairingAttempt({ vault, pqc, role: role.value, signal: scope.signal });
    localAuthority.value = base64(attempt.publicKey);
    pairingStatus.textContent = "Exchange your public authorities through an authenticated channel.";
  }), listen);

  prepare.addEventListener("click", () => void runPairing(async () => {
    const peerAuthorityKey = decodeField(peerAuthority, 2_592, "Peer authority");
    const artifact = await attempt.createEnrollment(peerAuthorityKey);
    try {
      scope.signal.throwIfAborted();
      enrollment.value = base64(artifact.bytes);
      digest.value = base64(artifact.digest);
      prepared = true;
      pairingStatus.textContent = "Send the private enrollment confidentially. Authenticate its digest over a separate channel.";
    } finally {
      artifact.bytes.fill(0);
    }
  }), listen);

  start.addEventListener("click", () => {
    clearTimeout(timer);
    void runPairing(async () => {
      if (!runner) {
        const relay = defaultRelay().trim();
        if (!relay) throw new Error("Choose the shared HTTPS relay in relay settings.");
        const responding = role.value === "responder";
        const peerAuthorityKey = decodeField(peerAuthority, 2_592, "Peer authority");
        const expectedDigest = responding ? decodeField(digest, 48, "Enrollment digest") : undefined;
        const privateBytes = responding ? decodeField(enrollment, undefined, "Private enrollment") : undefined;
        try {
          runner = await attempt.connect({ relay: makeRelayClient(relay), peerAuthorityKey, enrollment: privateBytes, expectedDigest });
          scope.signal.throwIfAborted();
        } finally {
          privateBytes?.fill(0);
        }
      }
      await advancePairing();
    });
  }, listen);

  async function advancePairing() {
    let result = await runner.advance();
    while (result.type === "advanced") result = await runner.advance();
    scope.signal.throwIfAborted();
    if (result.type === "authenticated") {
      const relationship = result.result.relationshipId;
      clearPairing();
      pairingStatus.textContent = "This Direct v5 relationship is ready.";
      await runDelivery(async () => {
        await refreshRelationships(relationship);
        await readSelectedInbox();
      });
      if (!scope.signal.aborted) onActivated?.(relationship);
      return;
    }
    pairingStatus.textContent = "Waiting for the other device to finish pairing.";
    timer = setTimeout(() => void runPairing(advancePairing), 1_000);
  }

  async function refreshRelationships(selected = threads.value) {
    const installed = await vault.listDirectV5Relationships();
    scope.signal.throwIfAborted();
    currentThreads = installed;
    threads.replaceChildren(...installed.map(({ relationshipId }) => {
      const option = document.createElement("option");
      option.value = relationshipId;
      option.textContent = relationshipId;
      return option;
    }));
    if (installed.some(({ relationshipId }) => relationshipId === selected)) threads.value = selected;
  }

  async function openSelected() {
    const relationship = currentThreads.find(({ relationshipId }) => relationshipId === threads.value);
    if (!relationship) return null;
    return vault.openDirectV5Messaging({
      relationshipId: relationship.relationshipId,
      relay: makeRelayClient(relationship.relayEndpoint),
      pqc
    });
  }

  function renderDelivery() {
    const ready = !deliveryBusy && currentThreads.length > 0;
    const canDeliver = ready && !replacementRequired;
    const canPrepare = canDeliver && !pendingSend && !attachmentUpload;
    threads.disabled = !ready;
    composer.disabled = !canDeliver;
    sync.disabled = !canDeliver;
    send.disabled = !canPrepare;
    retry.disabled = !canDeliver || !pendingSend;
    attachmentFile.disabled = !canPrepare;
    sendAttachment.disabled = !canPrepare || !validAttachmentFile(attachmentFile.files?.[0]);
    retryAttachment.disabled = !canDeliver || !attachmentUpload;
    cancelAttachment.disabled = !ready || !attachmentUpload;
    retryAttachment.hidden = cancelAttachment.hidden = attachmentProgress.hidden = !attachmentUpload;
    attachmentProgress.textContent = attachmentUpload
      ? `${attachmentUpload.uploadedChunks} of ${attachmentUpload.chunkCount} chunks uploaded.` : "";
    recovery.hidden = currentThreads.length === 0;
    recoveryInvitation.disabled = !ready;
    createRecovery.disabled = !ready;
    exportRecoveryInvitation.disabled = !ready;
    acceptRecovery.disabled = !ready || !recoveryInvitation.value.trim();
    resumeRecovery.disabled = !ready;
    recoveryContinuation.disabled = !ready;
    exportContinuation.disabled = !ready;
    exportPreviousContinuation.disabled = !ready;
    acceptContinuation.disabled = !ready || !recoveryContinuation.value.trim();
    recoveryAbandonment.disabled = !ready;
    abandonRecovery.disabled = !ready;
    exportAbandonment.disabled = !ready;
    acceptAbandonment.disabled = !ready || !recoveryAbandonment.value.trim();
  }

  async function readSelectedInbox(client) {
    const relationship = threads.value;
    const delivery = client ?? await openSelected();
    const snapshot = delivery ? await delivery.snapshot() : null;
    try {
      scope.signal.throwIfAborted();
      if (threads.value !== relationship) return;
      pendingSend = snapshot?.pending ?? null;
      attachmentUpload = snapshot?.attachmentUpload ?? null;
      replacementRequired = snapshot?.replacementRequired === true;
      if (replacementRequired) {
        recovery.open = true;
        if (!recoveryStatus.textContent) recoveryStatus.textContent = replacementMessage;
      }
      const decoder = new TextDecoder();
      const records = (snapshot?.inbox ?? []).map(({ counter, kind, attachment, payload }) => {
        if (kind === "attachment") {
          const button = document.createElement("button");
          button.type = "button";
          button.className = "subtle";
          button.dataset.attachmentCounter = String(counter);
          button.textContent = `Download attachment (${attachment.byteCount.toLocaleString()} bytes)`;
          return button;
        }
        const message = document.createElement("p");
        message.textContent = decoder.decode(payload);
        return message;
      });
      messages.replaceChildren(...records);
    } finally {
      for (const { payload } of snapshot?.inbox ?? []) payload?.fill(0);
    }
  }

  async function runDelivery(operation, status = deliveryStatus) {
    if (deliveryBusy || scope.signal.aborted) return;
    deliveryBusy = true;
    renderDelivery();
    try {
      await operation();
    } catch (error) {
      if (!scope.signal.aborted) status.textContent = error.message;
    } finally {
      deliveryBusy = false;
      if (!scope.signal.aborted) renderDelivery();
    }
  }

  threads.addEventListener("change", () => {
    composer.value = "";
    attachmentFile.value = "";
    attachmentUpload = undefined;
    messages.replaceChildren();
    deliveryStatus.textContent = "";
    clearRecovery();
    void runDelivery(() => readSelectedInbox());
  }, listen);

  messages.addEventListener("click", (event) => {
    const counter = Number(event.target?.dataset?.attachmentCounter);
    if (!Number.isSafeInteger(counter) || counter < 1) return;
    const relationship = threads.value;
    const canExport = () => !scope.signal.aborted && !document.hidden && threads.value === relationship;
    void runDelivery(async () => {
      const delivery = await openSelected();
      if (!delivery || !canExport()) return;
      const { attachment, bytes } = await delivery.fetchAttachment({ counter });
      let objectURL;
      try {
        if (!canExport()) return;
        const mimeType = "application/octet-stream";
        const desktopExport = globalThis.__noctweaveDesktopExportAttachment;
        if (typeof desktopExport === "function") {
          const saved = await desktopExport({ bytes, mimeType, sha384: attachment.sha384, signal: scope.signal });
          if (canExport()) deliveryStatus.textContent = saved.saved ? `Attachment saved as ${saved.fileName}.` : "Attachment save canceled.";
        } else {
          objectURL = URL.createObjectURL(new Blob([bytes], { type: mimeType }));
          const link = document.createElement("a");
          link.href = objectURL;
          link.download = "attachment.bin";
          link.click();
          deliveryStatus.textContent = "Verified attachment sent to downloads.";
        }
      } finally {
        if (objectURL !== undefined) setTimeout(() => URL.revokeObjectURL(objectURL), 30_000);
        bytes.fill(0);
      }
    });
  }, listen);

  sync.addEventListener("click", () => void runDelivery(async () => {
    const delivery = await openSelected();
    if (!delivery) return;
    try {
      const page = await delivery.syncReceive();
      for (const { payload } of page.received) payload?.fill(0);
      const maintenance = await delivery.maintainReceiveRoute();
      await delivery.publishPendingReceipt();
      scope.signal.throwIfAborted();
      if (page.hasMore) deliveryStatus.textContent = "More messages are available. Sync again to continue.";
      else deliveryStatus.textContent = maintenance.status === "deferred"
        ? "Inbox synced. Your renewed route update is awaiting the peer’s live route."
        : "Inbox synced.";
    } catch (error) {
      if (error?.code !== "routeGapDetected" || error.gapState?.reason !== "retentionExpired") throw error;
      scope.signal.throwIfAborted();
      deliveryStatus.textContent = "The relay's retained history has a gap.";
      recovery.open = true;
      recoveryStatus.textContent = "Create a private recovery invitation and share it with your peer.";
    } finally {
      if (!scope.signal.aborted) await readSelectedInbox(delivery);
    }
  }), listen);

  function publish({ messageId, prepareMessage = false }) {
    return runDelivery(async () => {
      const delivery = await openSelected();
      if (!delivery) return;
      try {
        const failure = "Message publication could not be confirmed.";
        let prepared;
        if (prepareMessage) {
          const payload = new TextEncoder().encode(composer.value);
          try {
            prepared = await delivery.prepareSend({ messageId, payload });
            scope.signal.throwIfAborted();
            if (prepared.messageId !== messageId) throw new Error(failure);
            composer.value = "";
          } finally {
            payload.fill(0);
          }
        }
        const result = prepared?.status === "relayAccepted" ? prepared : await delivery.resumeSend({ messageId });
        scope.signal.throwIfAborted();
        if (result.status !== "relayAccepted" || result.messageId !== messageId) throw new Error(failure);
        deliveryStatus.textContent = "Message accepted by the relay.";
      } finally {
        if (!scope.signal.aborted) await readSelectedInbox(delivery);
      }
    });
  }

  send.addEventListener("click", () => void publish({
    messageId: globalThis.crypto.randomUUID().toUpperCase(), prepareMessage: true
  }), listen);
  retry.addEventListener("click", () => {
    if (pendingSend) void publish({ messageId: pendingSend.messageId });
  }, listen);

  function validAttachmentFile(file) {
    return Number.isSafeInteger(file?.size) && file.size > 0 && file.size <= maximumBrowserDirectV5AttachmentSendBytes;
  }

  function runAttachmentDelivery(operation) {
    const relationship = threads.value;
    const isCurrent = () => !scope.signal.aborted && threads.value === relationship;
    const canContinue = () => isCurrent() && !document.hidden;
    return runDelivery(async () => {
      if (!canContinue()) return;
      let delivery;
      try {
        delivery = await openSelected();
        if (delivery && canContinue()) await operation(delivery, canContinue);
      } catch (error) {
        if (canContinue()) throw error;
      } finally {
        if (delivery && canContinue()) await readSelectedInbox(delivery);
      }
    });
  }

  async function publishAttachment(delivery, messageId, prepared, canContinue) {
    if (!canContinue()) return;
    const failure = "Attachment publication could not be confirmed.";
    if (prepared.messageId !== messageId) throw new Error(failure);
    const result = prepared.status === "prepared" ? await delivery.resumeSend({ messageId }) : prepared;
    if (!canContinue()) return;
    if (result.status !== "relayAccepted" || result.messageId !== messageId) throw new Error(failure);
    deliveryStatus.textContent = "Attachment accepted by the relay.";
  }

  attachmentFile.addEventListener("change", () => {
    if (attachmentFile.disabled) return;
    const file = attachmentFile.files?.[0];
    if (file && !validAttachmentFile(file)) {
      attachmentFile.value = "";
      deliveryStatus.textContent = "Choose a nonempty attachment no larger than 2 MiB.";
    } else {
      deliveryStatus.textContent = file ? `File selected (${file.size.toLocaleString()} bytes).` : "";
    }
    renderDelivery();
  }, listen);

  sendAttachment.addEventListener("click", () => {
    const file = attachmentFile.files?.[0];
    if (sendAttachment.disabled || document.hidden || !validAttachmentFile(file)) return;
    attachmentFile.value = "";
    const messageId = globalThis.crypto.randomUUID().toUpperCase();
    void runAttachmentDelivery(async (delivery, canContinue) => {
      deliveryStatus.textContent = "Preparing encrypted attachment…";
      let bytes;
      let prepared;
      try {
        const buffer = await file.arrayBuffer().catch(() => { throw new Error("Unable to read the selected file."); });
        bytes = new Uint8Array(buffer);
        if (!canContinue()) return;
        if (bytes.byteLength !== file.size) throw new Error("The attachment size changed. Choose the file again.");
        prepared = await delivery.enqueueAttachment({ messageId, bytes, mimeType: "application/octet-stream" });
      } finally {
        bytes?.fill(0);
      }
      await publishAttachment(delivery, messageId, prepared, canContinue);
    });
  }, listen);

  retryAttachment.addEventListener("click", () => {
    if (retryAttachment.disabled || !attachmentUpload) return;
    const { messageId } = attachmentUpload;
    void runAttachmentDelivery(async (delivery, canContinue) => {
      deliveryStatus.textContent = "Retrying encrypted upload…";
      const prepared = await delivery.retryAttachmentUpload({ messageId });
      await publishAttachment(delivery, messageId, prepared, canContinue);
    });
  }, listen);

  cancelAttachment.addEventListener("click", () => {
    if (cancelAttachment.disabled || !attachmentUpload) return;
    const { messageId } = attachmentUpload;
    void runAttachmentDelivery(async (delivery, canContinue) => {
      await delivery.cancelAttachmentUpload({ messageId });
      if (canContinue()) deliveryStatus.textContent = "Staged attachment discarded.";
    });
  }, listen);

  function clearRecovery() {
    recoveryInvitation.value = "";
    recoveryContinuation.value = "";
    recoveryAbandonment.value = "";
    recoveryStatus.textContent = "";
    recovery.open = false;
  }

  function runRecovery(operation) {
    return runDelivery(async () => {
      const delivery = await openSelected();
      if (!delivery) return;
      await operation(delivery);
    }, recoveryStatus);
  }

  recoveryInvitation.addEventListener("input", renderDelivery, listen);
  recoveryContinuation.addEventListener("input", renderDelivery, listen);
  recoveryAbandonment.addEventListener("input", renderDelivery, listen);

  const replacementMessage = "The expired routes are recorded. Share a reply package if the other device needs it, then create or accept a fresh recovery invitation.";

  function showRecoveryInvitation(invitation, message) {
    try {
      scope.signal.throwIfAborted();
      recoveryInvitation.value = base64(invitation);
      recoveryStatus.textContent = message;
    } finally {
      invitation.fill(0);
    }
  }

  createRecovery.addEventListener("click", () => void runRecovery(async (delivery) => {
    showRecoveryInvitation(await delivery.createRecoveryInvitation(),
      "Share this invitation confidentially. Both devices need to resume recovery within five minutes.");
  }), listen);
  exportRecoveryInvitation.addEventListener("click", () => void runRecovery(async (delivery) => {
    showRecoveryInvitation(await delivery.exportReservedRecoveryInvitation(),
      "Share this exact invitation privately. If it expired before your peer accepted it, they can use it to create an abandonment proof.");
  }), listen);
  acceptRecovery.addEventListener("click", () => void runRecovery(async (delivery) => {
    const invitation = decodeField(recoveryInvitation, undefined, "Private recovery invitation");
    try {
      await delivery.acceptRecoveryInvitation(invitation);
      scope.signal.throwIfAborted();
      recoveryInvitation.value = "";
      recoveryStatus.textContent = "Invitation accepted. Resume recovery on both devices.";
    } finally {
      invitation.fill(0);
    }
  }), listen);
  resumeRecovery.addEventListener("click", () => void runRecovery(async (delivery) => {
    let progress = await delivery.advanceRouteRecovery();
    while (progress.status === "advanced") progress = await delivery.advanceRouteRecovery();
    scope.signal.throwIfAborted();
    if (progress.status === "waiting") {
      recoveryStatus.textContent = "Waiting for the other device. Resume again after it catches up.";
      return;
    }
    if (progress.status === "idle") {
      recoveryStatus.textContent = "Create or accept a recovery invitation first.";
      return;
    }
    if (progress.status === "continuationRequired") {
      recoveryInvitation.value = "";
      recoveryStatus.textContent = "The invitation expired. Exchange continuation packages if both grants were staged, or accept the peer’s private abandonment proof if their grant was never staged.";
      return;
    }
    if (progress.status === "abandonmentRequired") {
      recoveryInvitation.value = "";
      recoveryContinuation.value = "";
      recoveryStatus.textContent = "The invitation expired before your grant was staged. Abandon the expired attempt and share the signed proof with your peer.";
      return;
    }
    if (progress.status === "replacementRequired") {
      recoveryStatus.textContent = replacementMessage;
      await readSelectedInbox(delivery);
      return;
    }
    recoveryInvitation.value = "";
    const replay = await delivery.replayRecoveredMessages();
    scope.signal.throwIfAborted();
    recoveryStatus.textContent = replay.status === "complete"
      ? "Delivery routes recovered."
      : "Routes recovered. Resume again to finish sending the queued messages.";
    await readSelectedInbox(delivery);
  }), listen);
  function exportContinuationPackage({ previousAttempt }) {
    return runRecovery(async (delivery) => {
      const packet = await delivery.exportRecoveryContinuation({ previousAttempt });
      try {
        scope.signal.throwIfAborted();
        recoveryContinuation.value = base64(packet);
        recoveryStatus.textContent = "Share the package privately with the other device.";
      } finally {
        packet.fill(0);
      }
    });
  }

  exportContinuation.addEventListener("click", () => void exportContinuationPackage({ previousAttempt: false }), listen);
  exportPreviousContinuation.addEventListener("click", () => void exportContinuationPackage({ previousAttempt: true }), listen);
  acceptContinuation.addEventListener("click", () => void runRecovery(async (delivery) => {
    if (recoveryContinuation.value.trim().length > 4 * Math.ceil(maximumDirectV5RecoveryContinuationBytes / 3)) {
      throw new Error("Recovery continuation package is too large.");
    }
    const packet = decodeField(recoveryContinuation, undefined, "Private continuation package");
    try {
      const progress = await delivery.acceptRecoveryContinuation(packet);
      scope.signal.throwIfAborted();
      recoveryContinuation.value = "";
      if (progress.status === "replacementRequired") recoveryStatus.textContent = replacementMessage;
      else if (progress.status === "recovered") {
        recoveryStatus.textContent = "Routes recovered. Export a package for the other device, or resume recovery to send queued messages.";
      } else recoveryStatus.textContent = "Package accepted. Export a reply package for the other device.";
      await readSelectedInbox(delivery);
    } finally {
      packet.fill(0);
    }
  }), listen);

  function showAbandonmentProof(proof) {
    scope.signal.throwIfAborted();
    if (proof.byteLength === 0 || proof.byteLength > maximumDirectV5RecoveryAbandonmentBytes) {
      throw new Error("Private abandonment proof is outside the allowed length.");
    }
    recoveryAbandonment.value = base64(proof);
    recoveryStatus.textContent = "Share this proof privately. After your peer accepts it, create or accept a fresh recovery invitation.";
  }

  abandonRecovery.addEventListener("click", () => void runRecovery(async (delivery) => {
    const invitation = recoveryInvitation.value.trim()
      ? decodeField(recoveryInvitation, undefined, "Private recovery invitation") : undefined;
    let proof;
    try {
      proof = await delivery.abandonExpiredRecovery(invitation);
      scope.signal.throwIfAborted();
      recoveryInvitation.value = "";
      recoveryContinuation.value = "";
      showAbandonmentProof(proof);
    } finally {
      invitation?.fill(0);
      proof?.fill(0);
    }
  }), listen);
  exportAbandonment.addEventListener("click", () => void runRecovery(async (delivery) => {
    const proof = await delivery.exportRecoveryAbandonment();
    try {
      showAbandonmentProof(proof);
    } finally {
      proof.fill(0);
    }
  }), listen);
  acceptAbandonment.addEventListener("click", () => void runRecovery(async (delivery) => {
    const proof = decodeField(recoveryAbandonment, undefined, "Private abandonment proof");
    try {
      if (proof.byteLength === 0 || proof.byteLength > maximumDirectV5RecoveryAbandonmentBytes) {
        throw new Error("Private abandonment proof is outside the allowed length.");
      }
      const outcome = await delivery.acceptRecoveryAbandonment(proof);
      scope.signal.throwIfAborted();
      recoveryAbandonment.value = "";
      if (outcome.status === "alreadyAbandoned") {
        recoveryStatus.textContent = "This recovery attempt was already abandoned.";
        return;
      }
      recoveryInvitation.value = "";
      recoveryContinuation.value = "";
      recoveryStatus.textContent = "Proof accepted. Create or accept a fresh recovery invitation.";
    } finally {
      proof.fill(0);
    }
  }), listen);

  pair.hidden = false;
  chat.hidden = false;
  renderPairing();
  void runDelivery(async () => {
    await refreshRelationships();
    await readSelectedInbox();
  });

  return Object.freeze({
    close() {
      scope.abort();
      clearPairing();
      currentThreads = [];
      pendingSend = undefined;
      attachmentUpload = undefined;
      role.value = "initiator";
      pairingStatus.textContent = "Generate your fresh authority to begin.";
      threads.replaceChildren();
      messages.replaceChildren();
      composer.value = "";
      attachmentFile.value = "";
      deliveryStatus.textContent = "";
      clearRecovery();
      renderDelivery();
      pair.hidden = true;
      chat.hidden = true;
    }
  });
}
