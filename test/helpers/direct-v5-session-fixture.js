import { DirectV5Bootstrap, DirectV5RelayCarrier, NoctweaveOQSWasmAdapter } from "../../src/index.js";
import {
  DirectV5MessageSession,
  disposeDirectV5MessageSessionState
} from "../../src/crypto/direct-v5-message-session.js";
import createOQSWasm from "../../wasm/dist/noctweave_oqs.js";

export async function directV5SessionFixture() {
  const pqc = await NoctweaveOQSWasmAdapter.fromFactoryForProfile(createOQSWasm, "ML-KEM-1024/ML-DSA-87");
  const initiatorAuthority = pqc.generateSigningKeypair();
  const responderAuthority = pqc.generateSigningKeypair();
  const initiatorEndpoint = pqc.generateSigningKeypair();
  const responderEndpoint = pqc.generateSigningKeypair();
  const context = {
    invitationDigest: globalThis.crypto.getRandomValues(new Uint8Array(48)),
    relationshipId: globalThis.crypto.randomUUID().toUpperCase(),
    conversationId: globalThis.crypto.randomUUID().toUpperCase(),
    initiatorAuthorityKey: initiatorAuthority.publicKey,
    responderAuthorityKey: responderAuthority.publicKey
  };
  const bootstrap = new DirectV5Bootstrap({ pqc });
  let initiatorSession, responderSession;
  try {
    const offer = await bootstrap.createOffer({ context, authority: initiatorAuthority, endpoint: initiatorEndpoint });
    const answer = await bootstrap.answerOffer({
      context, authority: responderAuthority, endpoint: responderEndpoint, offer: offer.offer
    });
    const finish = await bootstrap.finishOffer({ state: offer.state, answer: answer.answer });
    const { confirmation, result: responderResult } = await bootstrap.confirmFinish({ state: answer.state, finish: finish.finish });
    const initiatorResult = await bootstrap.acceptConfirmation({ state: finish.state, confirmation });
    initiatorSession = await DirectV5MessageSession.start({ result: initiatorResult, localEndpoint: initiatorEndpoint, pqc });
    responderSession = await DirectV5MessageSession.start({ result: responderResult, localEndpoint: responderEndpoint, pqc });
    const { sessionRoot: initiatorRoot, ...initiatorEvidence } = initiatorResult;
    const { sessionRoot: responderRoot, ...responderEvidence } = responderResult;
    initiatorRoot.fill(0);
    responderRoot.fill(0);
    const carrier = await DirectV5RelayCarrier.create({
      invitationDigest: context.invitationDigest,
      expiresAt: Math.floor(Date.now() / 1_000) + 600,
      secret: globalThis.crypto.getRandomValues(new Uint8Array(32)),
      role: "responder"
    });
    return {
      context,
      initiator: { result: initiatorEvidence, confirmation: null, context, sessionState: initiatorSession, confirmationAppend: null },
      responder: {
        result: responderEvidence, confirmation, context, sessionState: responderSession,
        confirmationAppend: await carrier.seal(confirmation, "confirmation")
      },
      alternateAppend: () => carrier.seal(confirmation, "confirmation"),
      dispose() {
        disposeDirectV5MessageSessionState(initiatorSession);
        disposeDirectV5MessageSessionState(responderSession);
      }
    };
  } catch (error) {
    if (initiatorSession) disposeDirectV5MessageSessionState(initiatorSession);
    if (responderSession) disposeDirectV5MessageSessionState(responderSession);
    throw error;
  } finally {
    for (const key of [initiatorAuthority, responderAuthority, initiatorEndpoint, responderEndpoint]) key.secretKey.fill(0);
  }
}
