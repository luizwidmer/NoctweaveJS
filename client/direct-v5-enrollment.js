import {
  DirectV5Bootstrap,
  DirectV5RelayEnrollment,
  DirectV5RelayPairing
} from "../src/index.js";

/**
 * Binds a fresh enrollment to the current unlocked application vault.
 * The authority pins and expected digest come from authenticated channels.
 */
export async function createBrowserDirectV5RelayPairing({
  vault, pqc, relay, role, authority, initiatorAuthorityKey, responderAuthorityKey,
  enrollment, expectedDigest, signal, allowInsecureLoopback = false
}) {
  const journal = vault.directV5BootstrapJournalHooks();
  const pairingSignal = signal === undefined ? journal.signal : AbortSignal.any([journal.signal, signal]);
  pairingSignal.throwIfAborted();
  const verified = await DirectV5RelayEnrollment.authenticate({
    bytes: enrollment,
    expectedDigest,
    initiatorAuthorityKey,
    responderAuthorityKey,
    now: Math.floor(Date.now() / 1_000)
  });
  let endpoint;
  try {
    journal.assertUsable();
    pairingSignal.throwIfAborted();
    endpoint = pqc.generateSigningKeypair();
    return await DirectV5RelayPairing.create({
      ...journal,
      signal: pairingSignal,
      invitation: verified.invitation,
      expectedDigest: verified.invitationDigest,
      initiatorAuthorityKey: verified.context.initiatorAuthorityKey,
      responderAuthorityKey: verified.context.responderAuthorityKey,
      carrierSecret: verified.carrierSecret,
      role,
      authority,
      endpoint,
      bootstrap: new DirectV5Bootstrap({ pqc }),
      messagePQC: pqc,
      relay,
      allowInsecureLoopback
    });
  } finally {
    endpoint?.secretKey.fill(0);
    verified.carrierSecret.fill(0);
  }
}

/** Holds one fresh relationship authority in memory for a single browser pairing attempt. */
export function createBrowserDirectV5PairingAttempt({ vault, pqc, role, signal }) {
  if (role !== "initiator" && role !== "responder") throw new TypeError("Choose a Direct v5 pairing role.");
  if (pqc?.profile?.()?.signature?.algorithm !== "ML-DSA-87") {
    throw new TypeError("Direct v5 pairing requires the ML-DSA-87 provider.");
  }
  const cancel = new AbortController();
  const pairingSignal = signal === undefined ? cancel.signal : AbortSignal.any([cancel.signal, signal]);
  pairingSignal.throwIfAborted();
  const authority = pqc.generateSigningKeypair();
  const pinnedKeys = (peerAuthorityKey) => role === "initiator"
    ? { initiatorAuthorityKey: authority.publicKey, responderAuthorityKey: peerAuthorityKey }
    : { initiatorAuthorityKey: peerAuthorityKey, responderAuthorityKey: authority.publicKey };
  let preparing = false;
  let connecting = false;
  let prepared;
  let runner;

  function clear() {
    authority.secretKey.fill(0);
    prepared?.bytes.fill(0);
    prepared = undefined;
  }
  pairingSignal.addEventListener("abort", clear, { once: true });

  return Object.freeze({
    publicKey: authority.publicKey.slice(),
    async createEnrollment(peerAuthorityKey) {
      pairingSignal.throwIfAborted();
      if (role !== "initiator" || preparing || prepared || connecting) {
        throw new Error("Generate a fresh initiator authority to create another enrollment.");
      }
      preparing = true;
      const issuedAt = Math.floor(Date.now() / 1_000);
      try {
        const result = await DirectV5RelayEnrollment.create({
          ...pinnedKeys(peerAuthorityKey), issuedAt, expiresAt: issuedAt + 600
        });
        if (pairingSignal.aborted) {
          result.bytes.fill(0);
          pairingSignal.throwIfAborted();
        }
        prepared = result;
        return { bytes: result.bytes.slice(), digest: result.digest.slice() };
      } finally {
        preparing = false;
      }
    },
    async connect({ relay, peerAuthorityKey, enrollment, expectedDigest }) {
      pairingSignal.throwIfAborted();
      if (connecting || runner) throw new Error("This Direct v5 pairing has already started.");
      const artifact = role === "initiator" ? prepared : { bytes: enrollment, digest: expectedDigest };
      if (!artifact?.bytes || !artifact.digest) throw new Error("Provide the private enrollment and its authenticated digest.");
      connecting = true;
      try {
        runner = await createBrowserDirectV5RelayPairing({
          vault, pqc, relay, role, authority, ...pinnedKeys(peerAuthorityKey),
          enrollment: artifact.bytes, expectedDigest: artifact.digest, signal: pairingSignal
        });
        clear();
        if (pairingSignal.aborted) {
          void runner.advance().catch(() => {});
          pairingSignal.throwIfAborted();
        }
        return runner;
      } finally {
        connecting = false;
      }
    },
    close() {
      cancel.abort();
      // Drive cancellation once when the runner is idle so it also wipes its copies.
      if (runner) void runner.advance().catch(() => {});
    }
  });
}
