import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import test from "node:test";
import { base64, canonicalJsonBytes, DirectV5RelayEnrollment, WebCryptoPrimitives } from "../src/index.js";

const issuedAt = 1_800_000_000;
const expiresAt = issuedAt + 300;
const initiatorAuthorityKey = new Uint8Array(2592).fill(0x35);
const responderAuthorityKey = new Uint8Array(2592).fill(0x56);
const authorityKeys = { initiatorAuthorityKey, responderAuthorityKey };
const encoder = new TextEncoder();
const decoder = new TextDecoder();

function digest(bytes) {
  return new Uint8Array(createHash("sha384").update(bytes).digest());
}

function create(overrides = {}) {
  return DirectV5RelayEnrollment.create({ ...authorityKeys, issuedAt, expiresAt, ...overrides });
}

function authenticate(bytes, expectedDigest, overrides = {}) {
  return DirectV5RelayEnrollment.authenticate({ bytes, expectedDigest, ...authorityKeys, now: issuedAt, ...overrides });
}

test("Direct v5 relay enrollment commits exact invitation bytes and an independently drawn secret", async () => {
  const webcrypto = new WebCryptoPrimitives();
  const draws = [];
  const { bytes, digest: expectedDigest } = await create({ webcrypto: {
    sha384: webcrypto.sha384.bind(webcrypto),
    randomBytes(length) {
      const bytes = webcrypto.randomBytes(length);
      draws.push(new Uint8Array(bytes));
      return bytes;
    }
  } });
  const artifact = JSON.parse(decoder.decode(bytes));
  const invitation = new Uint8Array(Buffer.from(artifact.invitation, "base64"));
  const invitationBody = JSON.parse(decoder.decode(invitation));
  assert.equal(draws.length, 2);
  assert.equal(invitationBody.nonce, base64(draws[0]));
  assert.equal(artifact.carrierSecret, base64(draws[1]));
  assert.deepEqual(Object.keys(artifact), ["carrierSecret", "invitation", "type", "version"]);
  assert.equal(artifact.type, "nw.direct-v5.relay-enrollment");
  assert.equal(artifact.version, 5);
  assert.deepEqual(bytes, canonicalJsonBytes(artifact));
  assert.deepEqual(expectedDigest, digest(bytes));
  assert.ok(bytes.byteLength <= 2048);

  const verified = await authenticate(bytes, expectedDigest);
  const invitationDigest = digest(invitation);
  assert.deepEqual(verified, {
    invitation, invitationDigest, carrierSecret: draws[1], expiresAt,
    context: {
      invitationDigest, relationshipId: invitationBody.relationshipId, conversationId: invitationBody.conversationId,
      ...authorityKeys
    }
  });
});

test("Direct v5 relay enrollment verifies the independent digest, ordered pins, and validity window", async () => {
  const { bytes, digest: expected } = await create();
  const artifact = JSON.parse(decoder.decode(bytes));
  const other = JSON.parse(decoder.decode((await create()).bytes));
  for (const edit of [{ carrierSecret: other.carrierSecret }, { invitation: other.invitation }]) {
    await assert.rejects(authenticate(canonicalJsonBytes({ ...artifact, ...edit }), expected), /authenticated digest/);
  }
  await assert.rejects(authenticate(bytes, expected.slice(1)), /authenticated digest must be 48 bytes/);
  await assert.rejects(authenticate(bytes, expected, {
    initiatorAuthorityKey: responderAuthorityKey, responderAuthorityKey: initiatorAuthorityKey
  }), /different authority keys/);
  await assert.rejects(authenticate(bytes, expected, { responderAuthorityKey: new Uint8Array(2592).fill(0xf2) }));
  await authenticate(bytes, expected, { now: expiresAt - 1 });
  for (const now of [issuedAt - 1, expiresAt, expiresAt + 0.5]) {
    await assert.rejects(authenticate(bytes, expected, { now }), /invalid, expired/);
  }
});

test("Direct v5 relay enrollment requires exact NCJ-1, bounded invitations, and canonical base64", async () => {
  const { bytes } = await create();
  const text = decoder.decode(bytes);
  const artifact = JSON.parse(text);
  const invitationText = Buffer.from(artifact.invitation, "base64").toString("utf8");
  for (const wire of [
    new Uint8Array(),
    new Uint8Array(2049),
    encoder.encode(` ${text}`),
    encoder.encode(`\uFEFF${text}`),
    encoder.encode(text.replace('"version":5', '"version":5.0')),
    encoder.encode(`{"version":5,${text.slice(1)}`),
    canonicalJsonBytes({ ...artifact, extra: null }),
    canonicalJsonBytes({ ...artifact, type: "nw.direct-v5.invitation" }),
    canonicalJsonBytes({ ...artifact, version: 4 }),
    canonicalJsonBytes({ ...artifact, carrierSecret: artifact.carrierSecret.slice(0, -1) }),
    canonicalJsonBytes({ ...artifact, carrierSecret: base64(new Uint8Array(32)) }),
    canonicalJsonBytes({ ...artifact, carrierSecret: base64(new Uint8Array(31).fill(1)) }),
    canonicalJsonBytes({ ...artifact, invitation: `${artifact.invitation} ` }),
    canonicalJsonBytes({ ...artifact, invitation: base64(new Uint8Array(1025)) }),
    canonicalJsonBytes({ ...artifact, invitation: base64(encoder.encode(` ${invitationText}`)) }),
    canonicalJsonBytes({ type: artifact.type, version: 5, invitation: artifact.invitation })
  ]) {
    await assert.rejects(authenticate(wire, digest(wire)), { name: "TypeError" });
  }
  const webcrypto = new WebCryptoPrimitives();
  await assert.rejects(create({ webcrypto: {
    randomBytes: (length) => new Uint8Array(length), sha384: webcrypto.sha384.bind(webcrypto)
  } }), /carrier secret must be nonzero/);
});

test("Direct v5 relay enrollment snapshots caller bytes before asynchronous verification", async () => {
  const { bytes, digest: expectedDigest } = await create();
  const initiator = new Uint8Array(initiatorAuthorityKey);
  const responder = new Uint8Array(responderAuthorityKey);
  const webcrypto = new WebCryptoPrimitives();
  let unblockHash;
  const gate = new Promise((resolve) => { unblockHash = resolve; });
  const verification = authenticate(bytes, expectedDigest, {
    initiatorAuthorityKey: initiator, responderAuthorityKey: responder, webcrypto: {
      async sha384(input) {
        await gate;
        return webcrypto.sha384(input);
      }
    }
  });
  for (const value of [bytes, expectedDigest, initiator, responder]) value.fill(0);
  unblockHash();

  const { context } = await verification;
  assert.deepEqual(context.initiatorAuthorityKey, initiatorAuthorityKey);
  assert.deepEqual(context.responderAuthorityKey, responderAuthorityKey);
});

test("Direct v5 relay enrollment errors redact private JSON and provider exceptions", async () => {
  const { bytes, digest: expectedDigest } = await create();
  const artifact = JSON.parse(decoder.decode(bytes));
  const sensitive = artifact.carrierSecret;
  const malformed = encoder.encode(`{"${sensitive}":1,"${sensitive}":2}`);
  const webcrypto = { async sha384() { throw new Error(sensitive); } };
  for (const operation of [
    () => authenticate(malformed, digest(malformed)),
    () => authenticate(bytes, expectedDigest, { webcrypto })
  ]) {
    await assert.rejects(operation, (error) => {
      assert.equal(error.cause, undefined);
      assert.ok(!String(error).includes(sensitive));
      return true;
    });
  }
});
