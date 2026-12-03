import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import test from "node:test";
import { canonicalJsonBytes, DirectV5Invitation, directV5BootstrapProfile } from "../src/index.js";

const issuedAt = 1_800_000_000;
const expiresAt = issuedAt + 600;
const initiatorAuthorityKey = new Uint8Array(2592).fill(0x35);
const responderAuthorityKey = new Uint8Array(2592).fill(0x56);
const authorityKeys = { initiatorAuthorityKey, responderAuthorityKey };
const encoder = new TextEncoder();
const decoder = new TextDecoder();

function digest(bytes) {
  return new Uint8Array(createHash("sha384").update(bytes).digest());
}

function authenticate(bytes, expectedDigest, overrides = {}) {
  return DirectV5Invitation.authenticate({ bytes, expectedDigest, ...authorityKeys, now: issuedAt, ...overrides });
}

test("Direct v5 invitations commit the exact wire and fresh identities to both ordered authorities", async () => {
  const first = await DirectV5Invitation.create({ ...authorityKeys, issuedAt, expiresAt });
  const second = await DirectV5Invitation.create({ ...authorityKeys, issuedAt, expiresAt });
  const frame = JSON.parse(decoder.decode(first.bytes));
  const other = JSON.parse(decoder.decode(second.bytes));
  assert.deepEqual(first.bytes, canonicalJsonBytes(frame));
  assert.deepEqual(first.digest, digest(first.bytes));
  assert.equal(frame.type, "nw.direct-v5.invitation");
  assert.equal(frame.version, 5);
  assert.equal(frame.profile, directV5BootstrapProfile);
  assert.equal(frame.issuedAt, issuedAt);
  assert.equal(frame.expiresAt, expiresAt);
  const nonce = Buffer.from(frame.nonce, "base64");
  assert.equal(nonce.byteLength, 32);
  assert.equal(nonce.toString("base64"), frame.nonce);
  assert.notEqual(frame.nonce, other.nonce);
  assert.equal(frame.initiatorAuthorityDigest, Buffer.from(digest(initiatorAuthorityKey)).toString("base64"));
  assert.equal(frame.responderAuthorityDigest, Buffer.from(digest(responderAuthorityKey)).toString("base64"));
  assert.ok(first.bytes.byteLength <= 1024);
  const ids = [frame.relationshipId, frame.conversationId, other.relationshipId, other.conversationId];
  assert.equal(new Set(ids).size, ids.length);
  for (const id of ids) assert.match(id, /^[0-9A-F]{8}-[0-9A-F]{4}-4[0-9A-F]{3}-[89AB][0-9A-F]{3}-[0-9A-F]{12}$/);

  const context = await authenticate(first.bytes, first.digest);
  assert.deepEqual(context, {
    invitationDigest: first.digest, relationshipId: frame.relationshipId, conversationId: frame.conversationId,
    initiatorAuthorityKey, responderAuthorityKey
  });
  assert.notEqual(context.invitationDigest, first.digest);
  assert.notEqual(context.initiatorAuthorityKey, initiatorAuthorityKey);
  assert.notEqual(context.responderAuthorityKey, responderAuthorityKey);
});

test("Direct v5 invitations require the independently authenticated digest and original key roles", async () => {
  const invitation = await DirectV5Invitation.create({ ...authorityKeys, issuedAt, expiresAt });
  const other = await DirectV5Invitation.create({ ...authorityKeys, issuedAt, expiresAt });
  await assert.rejects(authenticate(invitation.bytes, other.digest), /authenticated digest/);
  await assert.rejects(authenticate(invitation.bytes, invitation.digest.slice(1)), /authenticated invitation digest must be 48 bytes/);
  await assert.rejects(authenticate(invitation.bytes, invitation.digest, {
    initiatorAuthorityKey: responderAuthorityKey, responderAuthorityKey: initiatorAuthorityKey
  }), /ordered commitments/);
  await assert.rejects(authenticate(invitation.bytes, invitation.digest, {
    responderAuthorityKey: new Uint8Array(2592).fill(0x9D)
  }), /ordered commitments/);
  await assert.rejects(authenticate(invitation.bytes, invitation.digest, {
    initiatorAuthorityKey: initiatorAuthorityKey.slice(1)
  }), /initiator authority key must be 2592 bytes/);
  await assert.rejects(DirectV5Invitation.create({
    initiatorAuthorityKey, responderAuthorityKey: initiatorAuthorityKey, issuedAt, expiresAt
  }), /authority keys must be distinct/);
});

test("Direct v5 invitation validity includes issuance and excludes expiration", async () => {
  const invitation = await DirectV5Invitation.create({ ...authorityKeys, issuedAt, expiresAt });
  await authenticate(invitation.bytes, invitation.digest, { now: issuedAt });
  await authenticate(invitation.bytes, invitation.digest, { now: expiresAt - 1 });
  for (const now of [issuedAt - 1, expiresAt, expiresAt + 1]) {
    await assert.rejects(authenticate(invitation.bytes, invitation.digest, { now }), /outside its validity window/);
  }
  await assert.rejects(authenticate(invitation.bytes, invitation.digest, { now: issuedAt + 0.5 }), /must be an integer/);
  for (const times of [
    { issuedAt, expiresAt: issuedAt },
    { issuedAt, expiresAt: expiresAt + 1 },
    { issuedAt: -1, expiresAt: 1 },
    { issuedAt, expiresAt: Number.MAX_SAFE_INTEGER + 1 },
    { issuedAt: issuedAt + 0.5, expiresAt }
  ]) {
    await assert.rejects(DirectV5Invitation.create({ ...authorityKeys, ...times }));
  }
});

test("Direct v5 invitations reject noncanonical and out-of-profile wire even with a matching digest", async () => {
  const { bytes } = await DirectV5Invitation.create({ ...authorityKeys, issuedAt, expiresAt });
  const text = decoder.decode(bytes);
  const frame = JSON.parse(text);
  for (const wire of [
    encoder.encode(` ${text}`),
    encoder.encode(`\uFEFF${text}`),
    encoder.encode(`{"nonce":null,${text.slice(1)}`),
    encoder.encode(text.replace(`"issuedAt":${issuedAt}`, `"issuedAt":${issuedAt}.0`)),
    new Uint8Array(1025),
    canonicalJsonBytes({ ...frame, extra: null }),
    canonicalJsonBytes({ ...frame, nonce: frame.nonce.slice(0, -1) }),
    canonicalJsonBytes({ ...frame, profile: "nw.direct-v4" }),
    canonicalJsonBytes({ ...frame, profile: "nw.direct-v5.ml-kem-1024.ml-dsa-87.sha384.aes-256-gcm" }),
    canonicalJsonBytes({ ...frame, version: 4 }),
    canonicalJsonBytes({ ...frame, relationshipId: frame.conversationId }),
    canonicalJsonBytes({ ...frame, conversationId: "88DD31FE-1462-49CB-837C-423C3C0BAEBF\n" }),
    canonicalJsonBytes({ ...frame, expiresAt: issuedAt + 601 })
  ]) {
    await assert.rejects(authenticate(wire, digest(wire)));
  }
});
