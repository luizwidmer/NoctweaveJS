import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import {
  CallMediaReceiverV2,
  CallMediaSenderV2,
  CallStateMachineV2,
  CallV2Error,
  NoctweaveCryptoSuite,
  NoctweaveOQSWasmAdapter,
  WebCryptoPrimitives,
  acceptCallAnswerV2,
  answerCallOfferV2,
  base64,
  callCodecV2,
  callMediaKeyV2,
  callOfferDigestV2,
  createCallSignalEncodedContentV2,
  createEncodedContent,
  createPendingCallOfferV2,
  createProtocolCapabilityManifest,
  decodeCallSignalEncodedContentV2,
  deriveCallKeyMaterialV2,
  deriveCallRelationshipBindingV2,
  enableCallV2,
  noctweaveCallV2,
  openCallMediaFrameV2,
  sealCallMediaFrameV2,
  standardContentTypes,
  supportsCallV2,
  validateCallAnswerV2,
  validateCallOfferV2,
  validateCallSignalV2,
  validateSealedCallMediaFrameV2
} from "../src/index.js";
import createOQSWasm from "../wasm/dist/noctweave_oqs.js";
import { directV5SessionFixture } from "./helpers/direct-v5-session-fixture.js";

const vector = JSON.parse(readFileSync(
  new URL("./fixtures/protocol/call_v2.json", import.meta.url),
  "utf8"
));

const callID = "7D5A399D-D3B1-487A-9BDD-2D2F04B93476";
const candidateID = "2566A7F0-E735-4E4A-B0EB-2AF080EAA024";
const createdAt = "2031-02-27T13:46:40Z";
const answerAt = "2031-02-27T13:46:41Z";
const relationshipBinding = base64(new Uint8Array(48).fill(0x35));

test("call-v2 performs ML-KEM setup and exchanges fixed-bucket media", async () => {
  const crypto = testCrypto();
  const pending = await pendingOffer(crypto);
  const responder = await answerCallOfferV2({
    crypto,
    offerSignal: pending.offerSignal,
    tracks: [{ trackID: 1, codecIdentifier: "opus" }],
    selectedCandidateID: candidateID,
    at: answerAt
  });
  const initiator = await acceptCallAnswerV2({
    crypto,
    pending,
    answerSignal: responder.answerSignal,
    at: answerAt
  });

  assert.deepEqual(initiator.keyMaterial, responder.keyMaterial);
  assert.equal(Buffer.from(initiator.keyMaterial.rootKey, "base64").byteLength, noctweaveCallV2.rootKeyBytes);

  const frame = {
    trackID: 1,
    timestamp: 960,
    flags: 0,
    payload: new TextEncoder().encode("authenticated audio")
  };
  const sender = new CallMediaSenderV2({
    material: initiator.keyMaterial,
    role: "initiator"
  });
  const receiver = new CallMediaReceiverV2({
    material: responder.keyMaterial,
    remoteRole: "initiator"
  });
  const sealed = await sender.seal({ crypto, frame, targetByteCount: 512 });
  const opened = await receiver.open({ crypto, sealed });

  assert.equal(Buffer.from(sealed.ciphertext, "base64").byteLength, 512);
  assert.equal(opened.trackID, frame.trackID);
  assert.equal(opened.timestamp, frame.timestamp);
  assert.deepEqual(opened.payload, frame.payload);
  await assert.rejects(
    () => receiver.open({ crypto, sealed }),
    (error) => error instanceof CallV2Error && error.code === "replay"
  );
});

test("call-v2 matches the shared Swift canonical KDF and media vector", async () => {
  const crypto = new WebCryptoPrimitives();
  assert.equal(await deriveCallRelationshipBindingV2(
    crypto, Buffer.from(vector.directTranscriptHashBase64, "base64"), vector.initiatorDirectRole
  ), vector.relationshipBindingBase64);
  const offer = validateCallOfferV2({
    initiatorAgreementPublicKey: base64(
      new Uint8Array(vector.offerPublicKeyBytes).fill(vector.offerPublicKeyRepeatedByte)
    ),
    tracks: [{
      trackID: 1,
      mediaKind: "audio",
      direction: "sendReceive",
      codecs: [callCodecV2.opus]
    }],
    candidates: [{
      candidateID: vector.candidateID,
      kind: "relayWebSocket",
      privacy: "relayMediated",
      priority: 100,
      descriptor: base64(new TextEncoder().encode(vector.descriptor))
    }],
    maximumDurationSeconds: 14_400
  });
  const offerSignal = validateCallSignalV2({
    version: 2,
    callID: vector.callID,
    relationshipBinding: vector.relationshipBindingBase64,
    senderRole: "initiator",
    sequence: 1,
    kind: "offer",
    createdAt: vector.createdAt,
    expiresAt: vector.expiresAt,
    offer,
    answer: null,
    candidate: null,
    terminationReason: null
  });
  const offerDigest = await callOfferDigestV2(crypto, offer);
  assert.equal(base64(offerDigest), vector.expectedOfferDigestBase64);
  const answer = validateCallAnswerV2({
    offerDigest: base64(offerDigest),
    kemCiphertext: base64(
      new Uint8Array(vector.kemCiphertextBytes).fill(vector.kemCiphertextRepeatedByte)
    ),
    tracks: [{ trackID: 1, codecIdentifier: "opus" }],
    selectedCandidateID: vector.candidateID,
    responderCandidates: []
  });
  const answerSignal = validateCallSignalV2({
    version: 2,
    callID: vector.callID,
    relationshipBinding: vector.relationshipBindingBase64,
    senderRole: "responder",
    sequence: 1,
    kind: "answer",
    createdAt: vector.answerAt,
    expiresAt: vector.expiresAt,
    offer: null,
    answer,
    candidate: null,
    terminationReason: null
  });
  const material = await deriveCallKeyMaterialV2({
    crypto,
    offerSignal,
    answerSignal,
    sharedSecret: new Uint8Array(vector.sharedSecretBytes).fill(vector.sharedSecretRepeatedByte)
  });
  assert.equal(material.transcriptDigest, vector.expectedTranscriptDigestBase64);
  assert.equal(material.rootKey, vector.expectedRootKeyBase64);
  assert.equal(base64(await callMediaKeyV2({
    crypto,
    material,
    senderRole: "initiator",
    epoch: 0
  })), vector.expectedInitiatorMediaKeyEpoch0Base64);
  const sealed = await sealCallMediaFrameV2({
    crypto,
    frame: {
      trackID: vector.mediaFrame.trackID,
      timestamp: vector.mediaFrame.timestamp,
      flags: vector.mediaFrame.flags,
      payload: Buffer.from(vector.mediaFrame.payloadBase64, "base64")
    },
    material,
    senderRole: "initiator",
    epoch: 0,
    sequence: 1,
    targetByteCount: vector.mediaFrame.targetByteCount,
    deterministicPadding: new Uint8Array(479).fill(vector.mediaFrame.paddingRepeatedByte)
  });
  assert.equal(sealed.ciphertext, vector.mediaFrame.expectedCiphertextBase64);
});

test("call-v2 rejects media tampering and the wrong sender direction", async () => {
  const crypto = testCrypto();
  const material = fixedMaterial();
  const frame = { trackID: 1, timestamp: 20, flags: 0, payload: Uint8Array.of(1, 2, 3) };
  const sealed = await sealCallMediaFrameV2({
    crypto,
    frame,
    material,
    senderRole: "initiator",
    epoch: 0,
    sequence: 1,
    targetByteCount: 512,
    deterministicPadding: new Uint8Array(479).fill(0xA5)
  });
  const corrupted = { ...sealed };
  const ciphertext = Buffer.from(corrupted.ciphertext, "base64");
  ciphertext[0] ^= 0x80;
  corrupted.ciphertext = ciphertext.toString("base64");

  await assert.rejects(
    () => openCallMediaFrameV2({ crypto, sealed: corrupted, material, senderRole: "initiator" }),
    (error) => error.code === "authenticationFailed"
  );
  await assert.rejects(
    () => openCallMediaFrameV2({ crypto, sealed, material, senderRole: "responder" }),
    (error) => error.code === "authenticationFailed"
  );
});

test("call-v2 capability and content type remain explicit opt-ins", () => {
  const baseline = createProtocolCapabilityManifest();
  assert.equal(supportsCallV2(baseline), false);
  assert.equal(baseline.contentTypes.some(({ authority }) => authority === "org.noctweave.call"), false);

  const enabled = enableCallV2(baseline);
  assert.equal(supportsCallV2(enabled), true);
  assert.equal(enabled.modules.find(({ module }) => module === "nw.call").status, "experimental");
  assert.deepEqual(enabled.modules.find(({ module }) => module === "nw.call").versions, [2]);
  assert.equal(enabled.contentTypes.some(({ authority, name }) =>
    authority === "org.noctweave.call" && name === "signal"), true);
});

test("call-v2 signal content is canonical, exact, and silent", async () => {
  const pending = await pendingOffer(testCrypto());
  const content = createCallSignalEncodedContentV2(pending.offerSignal);

  assert.deepEqual(content.type, standardContentTypes.callSignal);
  assert.equal(content.disposition, "silent");
  assert.deepEqual(decodeCallSignalEncodedContentV2(content), pending.offerSignal);

  const object = JSON.parse(Buffer.from(content.payload, "base64").toString("utf8"));
  object.futureField = true;
  const unknown = createEncodedContent({
    type: standardContentTypes.callSignal,
    payload: new TextEncoder().encode(JSON.stringify(object)),
    fallbackText: null,
    disposition: "silent"
  });
  assert.throws(
    () => decodeCallSignalEncodedContentV2(unknown),
    /exactly its current protocol fields/
  );

  delete object.futureField;
  const pretty = createEncodedContent({
    type: standardContentTypes.callSignal,
    payload: new TextEncoder().encode(JSON.stringify(object, null, 2)),
    fallbackText: null,
    disposition: "silent"
  });
  assert.throws(
    () => decodeCallSignalEncodedContentV2(pretty),
    (error) => error.code === "nonCanonicalSignal"
  );
});

test("call-v2 state detects signal forks and accepts both connected acknowledgements", async () => {
  const crypto = testCrypto();
  const pending = await pendingOffer(crypto);
  const state = await CallStateMachineV2.create({ crypto, offerSignal: pending.offerSignal, at: createdAt });
  const ringing = signal({ role: "responder", sequence: 1, kind: "ringing", at: answerAt });
  assert.equal(await state.apply(ringing, answerAt), "applied");
  assert.equal(await state.apply(ringing, answerAt), "exactReplay");

  const fork = signal({
    role: "responder",
    sequence: 1,
    kind: "candidate",
    at: answerAt,
    candidate: candidate()
  });
  await assert.rejects(() => state.apply(fork, answerAt), (error) => error.code === "signalFork");

  const answer = await answerCallOfferV2({
    crypto,
    offerSignal: pending.offerSignal,
    tracks: [{ trackID: 1, codecIdentifier: "opus" }],
    selectedCandidateID: candidateID,
    sequence: 2,
    at: "2031-02-27T13:46:42Z"
  });
  assert.equal(await state.apply(answer.answerSignal, "2031-02-27T13:46:42Z"), "applied");
  assert.equal(state.phase, "connecting");
  assert.equal(await state.apply(signal({
    role: "initiator", sequence: 2, kind: "connected", at: "2031-02-27T13:46:43Z"
  }), "2031-02-27T13:46:43Z"), "applied");
  assert.equal(await state.apply(signal({
    role: "responder", sequence: 3, kind: "connected", at: "2031-02-27T13:46:43Z"
  }), "2031-02-27T13:46:43Z"), "applied");
  assert.equal(state.phase, "active");
});

test("call-v2 rejects unavailable or mismatched post-quantum suites", async () => {
  await assert.rejects(
    () => pendingOffer(new WebCryptoPrimitives()),
    (error) => error.code === "pqcUnavailable"
  );
  const crypto = testCrypto();
  crypto.profile = () => ({ kem: { algorithm: "ML-KEM-768" } });
  await assert.rejects(
    () => pendingOffer(crypto),
    (error) => error.code === "pqcUnavailable"
  );
});

test("call-v2 rejects legacy signal and media versions", async () => {
  const { offerSignal } = await pendingOffer(testCrypto());
  const content = createCallSignalEncodedContentV2(offerSignal);
  assert.throws(() => decodeCallSignalEncodedContentV2({ ...content, type: { ...content.type, major: 1 } }),
    (error) => error.code === "invalidSignal");
  assert.throws(() => validateCallSignalV2({ ...offerSignal, version: 1 }),
    (error) => error.code === "invalidSignal");
  const sealed = await sealCallMediaFrameV2({
    crypto: testCrypto(),
    frame: { trackID: 1, timestamp: 0, flags: 0, payload: Uint8Array.of(1) },
    material: fixedMaterial(), senderRole: "initiator", epoch: 0, sequence: 1, targetByteCount: 512
  });
  assert.throws(() => validateSealedCallMediaFrameV2({ ...sealed, version: 1 }),
    (error) => error.code === "invalidMediaFrame");
});

test("call-v2 exchanges fresh real WASM keys in either Direct v5 peer direction", async (t) => {
  const pair = await directV5SessionFixture();
  const foreign = await directV5SessionFixture();
  t.after(() => { pair.dispose(); foreign.dispose(); });
  const pqc = await NoctweaveOQSWasmAdapter.fromFactoryForProfile(createOQSWasm, "ML-KEM-1024/ML-DSA-87");
  const crypto = new NoctweaveCryptoSuite({ pqc });

  for (const initiatorRole of ["initiator", "responder"]) {
    const responderRole = initiatorRole === "initiator" ? "responder" : "initiator";
    const initiator = pair[initiatorRole].sessionState;
    const responder = pair[responderRole].sessionState;
    const binding = await initiator.callRelationshipBinding(initiatorRole);
    assert.equal(binding, await responder.callRelationshipBinding(initiatorRole));
    assert.notEqual(binding, await initiator.callRelationshipBinding(responderRole));
    const pending = await pendingOffer(crypto, binding);
    const fresh = await pendingOffer(crypto, binding);
    assert.notEqual(pending.offerSignal.offer.initiatorAgreementPublicKey,
      fresh.offerSignal.offer.initiatorAgreementPublicKey);
    await assert.rejects(() => responder.sealCallSignal(pending.offerSignal, initiatorRole),
      (error) => error.code === "relationshipBindingMismatch");
    const sentOffer = await initiator.sealCallSignal(pending.offerSignal, initiatorRole);
    await assert.rejects(() => responder.open(sentOffer.wire), (error) => error.code === "payloadTypeMismatch");
    await assert.rejects(() => responder.openCallSignal(sentOffer.wire, responderRole),
      (error) => error.code === "relationshipBindingMismatch");
    await assert.rejects(() => foreign[responderRole].sessionState.openCallSignal(sentOffer.wire, initiatorRole),
      (error) => error.code === "bindingMismatch");
    const receivedOffer = await responder.openCallSignal(sentOffer.wire, initiatorRole);
    const answer = await answerCallOfferV2({
      crypto, offerSignal: receivedOffer.signal,
      tracks: [{ trackID: 1, codecIdentifier: "opus" }], selectedCandidateID: candidateID, at: answerAt
    });
    const sentAnswer = await receivedOffer.state.sealCallSignal(answer.answerSignal, initiatorRole);
    const receivedAnswer = await sentOffer.state.openCallSignal(sentAnswer.wire, initiatorRole);
    const accepted = await acceptCallAnswerV2({ crypto, pending, answerSignal: receivedAnswer.signal, at: answerAt });
    assert.deepEqual(accepted.keyMaterial, answer.keyMaterial);
    await assert.rejects(() => receivedOffer.state.openCallSignal(sentOffer.wire, initiatorRole),
      (error) => error.code === "replay");
  }
});

test("call-v2 enforces payload and epoch bounds before decryption", async () => {
  const crypto = testCrypto();
  const material = fixedMaterial();
  await assert.rejects(
    () => sealCallMediaFrameV2({
      crypto,
      frame: {
        trackID: 1,
        timestamp: 0,
        flags: 0,
        payload: new Uint8Array(noctweaveCallV2.maximumMediaPayloadBytes + 1)
      },
      material,
      senderRole: "initiator",
      epoch: 0,
      sequence: 1
    }),
    (error) => error.code === "invalidMediaFrame"
  );

  const receiver = new CallMediaReceiverV2({ material, remoteRole: "initiator" });
  const skipped = await sealCallMediaFrameV2({
    crypto,
    frame: { trackID: 1, timestamp: 1, flags: 0, payload: Uint8Array.of(1) },
    material,
    senderRole: "initiator",
    epoch: 1,
    sequence: 1,
    targetByteCount: 512,
    deterministicPadding: new Uint8Array(481)
  });
  await assert.rejects(
    () => receiver.open({ crypto, sealed: skipped }),
    (error) => error.code === "invalidEpoch"
  );
});

test("call-v2 reserves unique nonces and drops duplicate concurrent opens", async () => {
  const crypto = testCrypto();
  const material = fixedMaterial();
  const sender = new CallMediaSenderV2({ material, role: "initiator" });
  const receiver = new CallMediaReceiverV2({ material, remoteRole: "initiator" });
  const frame = { trackID: 1, timestamp: 1, flags: 0, payload: Uint8Array.of(1) };
  const send = () => sender.seal({ crypto, frame, targetByteCount: 512 });
  const first = send();
  const second = send();
  sender.rotateEpoch();
  const third = send();
  const frames = await Promise.all([first, second, third]);
  assert.deepEqual(frames.map(({ epoch, sequence }) => [epoch, sequence]), [[0, 1], [0, 2], [1, 1]]);
  const open = (sealed) => receiver.open({ crypto, sealed });
  const results = await Promise.allSettled([open(frames[0]), open(frames[0]), open(frames[1])]);
  assert.equal(results.filter(({ status }) => status === "fulfilled").length, 2);
  assert.equal(results.find(({ status }) => status === "rejected")?.reason.code, "replay");
  await assert.rejects(() => open(frames[0]), (error) => error.code === "replay");
  await assert.rejects(() => open(frames[1]), (error) => error.code === "replay");
  assert.deepEqual(await open(frames[2]), frame);
});

async function pendingOffer(crypto, binding = relationshipBinding) {
  return createPendingCallOfferV2({
    crypto,
    callID,
    relationshipBinding: binding,
    tracks: [{
      trackID: 1,
      mediaKind: "audio",
      direction: "sendReceive",
      codecs: [callCodecV2.opus]
    }],
    candidates: [candidate()],
    createdAt
  });
}

function candidate() {
  return {
    candidateID,
    kind: "relayWebSocket",
    privacy: "relayMediated",
    priority: 100,
    descriptor: base64(new TextEncoder().encode("wss://relay.example/call/opaque-route"))
  };
}

function fixedMaterial() {
  return {
    callID,
    transcriptDigest: base64(new Uint8Array(noctweaveCallV2.digestBytes).fill(0x11)),
    rootKey: base64(new Uint8Array(noctweaveCallV2.rootKeyBytes).fill(0x22))
  };
}

function signal({ role, sequence, kind, at, candidate: transportCandidate = null }) {
  const created = new Date(at);
  return validateCallSignalV2({
    version: 2,
    callID,
    relationshipBinding,
    senderRole: role,
    sequence,
    kind,
    createdAt: at,
    expiresAt: new Date(created.getTime() + 300_000).toISOString().replace(".000Z", "Z"),
    offer: null,
    answer: null,
    candidate: transportCandidate,
    terminationReason: null
  });
}

function testCrypto() {
  const webcrypto = new WebCryptoPrimitives();
  let randomSequence = 1;
  return {
    webcrypto,
    profile() {
      return {
        kem: {
          algorithm: "ML-KEM-1024",
          publicKeyLength: 1_568,
          secretKeyLength: 3_168,
          ciphertextLength: 1_568,
          sharedSecretLength: 32
        }
      };
    },
    randomBytes(length) {
      const result = new Uint8Array(length);
      for (let index = 0; index < length; index += 1) {
        result[index] = ((randomSequence + index) % 255) + 1;
      }
      randomSequence += 1;
      return result;
    },
    sha384: (data) => webcrypto.sha384(data),
    hkdfSha384: (input) => webcrypto.hkdfSha384(input),
    aesGcmEncrypt: (input) => webcrypto.aesGcmEncrypt(input),
    aesGcmDecrypt: (input) => webcrypto.aesGcmDecrypt(input),
    generateKemKeypair() {
      return {
        publicKey: new Uint8Array(1_568).fill(0x31),
        secretKey: new Uint8Array(3_168).fill(0x32)
      };
    },
    encapsulate(publicKey) {
      assert.equal(publicKey.byteLength, 1_568);
      return {
        ciphertext: new Uint8Array(1_568).fill(0x33),
        sharedSecret: new Uint8Array(32).fill(0x34)
      };
    },
    decapsulate(ciphertext, secretKey) {
      assert.equal(ciphertext.byteLength, 1_568);
      assert.equal(secretKey.byteLength, 3_168);
      return new Uint8Array(32).fill(0x34);
    }
  };
}
