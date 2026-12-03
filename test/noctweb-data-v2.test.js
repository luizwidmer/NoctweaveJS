import assert from "node:assert/strict";
import { existsSync } from "node:fs";
import test from "node:test";
import {
  NoctweaveCryptoSuite,
  NoctweaveOQSWasmAdapter,
  NoctweaveRelayClient,
  NoctwebDataAccountAuthorityV2,
  NoctwebDataPageCapabilityV2,
  NoctwebDataPublisherAuthorityV2,
  WebCryptoPrimitives,
  base64,
  decodeNoctwebDataJSON,
  decryptNoctwebDataJSONV2,
  encryptNoctwebDataJSONV2,
  noctwebDataAccountID,
  noctwebDataDatabaseID,
  noctwebDataEncryptedPayloadAADV2,
  noctwebDataPublisherID,
  noctwebDataTranscriptsV2,
  relayRequests,
  validateNoctwebDataEncryptedPayloadBytesV2,
  validateNoctwebDataRecordListV2,
  validateNoctwebDataRecordPutRequestV2,
  validateRelayRequestEnvelopeV2,
  verifyNoctwebDataRecordProvenanceV2
} from "../src/index.js";

const wasmModulePath = new URL("../wasm/dist/noctweave_oqs.js", import.meta.url);
let siteCrypto;
async function siteDataCrypto() {
  if (!siteCrypto) {
    const { default: factory } = await import(wasmModulePath);
    const pqc = await NoctweaveOQSWasmAdapter.fromFactoryForProfile(factory, "ML-KEM-1024/ML-DSA-87");
    siteCrypto = new NoctweaveCryptoSuite({ pqc });
  }
  return siteCrypto;
}

test("Swift and JavaScript derive the same origin and account identifiers", async () => {
  const primitives = new WebCryptoPrimitives();
  const publisherKey = Uint8Array.from({ length: 2_592 }, (_, index) => index);
  const publisherID = await noctwebDataPublisherID(primitives, publisherKey);
  assert.equal(
    publisherID,
    "nwpub2_c1fa15518b0ab9c7b12eb5d107aa363478d24dee1e0848ac00f99b3bccc545c390f94010e87e6ed6a10e0217c42e4402"
  );
  const origin = {
    version: 2,
    relaySuffix: ".vector",
    siteLabel: "shop",
    publisherID,
    publisherSigningPublicKey: base64(publisherKey)
  };
  const databaseID = await noctwebDataDatabaseID(primitives, origin);
  assert.equal(
    databaseID,
    "nwdb2_1302e3162320d5bbd5d17a360b83123510a30afacabd2ddc190999b4fa26bdfb900c529cd8cfbdcac9a6ee611f4347f7"
  );
  const accountKey = Uint8Array.from(
    { length: 2_592 },
    (_, index) => (index * 17 + 3) % 256
  );
  const accountID = await noctwebDataAccountID(primitives, databaseID, accountKey);
  assert.equal(accountID, "nwa2_6eade6da27ad80c8b7fa5871405daab339ad2c25e8b1b096744d1b56015885ced41f9cb5bc6f468ee3c0385d9c8d6959");

  const coordinates = { databaseID, collection: "cart", recordID: "tea", ownerAccountID: accountID, revision: 1 };
  const encrypted = validateNoctwebDataEncryptedPayloadBytesV2(await encryptNoctwebDataJSONV2({
    ...coordinates,
    crypto: primitives,
    key: new Uint8Array(32).fill(7),
    value: { quantity: 1 }
  }));
  assert.equal(encrypted.keyID, "lKQiCErA0taHHJadstYD1X1AcFtYxehHVHhunD8pdNHHGDqBRL1RA/0eqz6BA7iZ");
  const aad = noctwebDataEncryptedPayloadAADV2({ ...coordinates, keyID: Buffer.from(encrypted.keyID, "base64") });
  assert.equal(
    Buffer.from(await primitives.sha384(aad)).toString("hex"),
    "dfef94cb9ab5e1b73cf71297b1226f84ec67148450e36110c286d3b30f496c3d505a03f30550e4fcec99584db4223b11"
  );
});

test("publisher authority creates an isolated database and drives bounded relay CRUD", async () => {
  const publisher = await NoctwebDataPublisherAuthorityV2.generate({
    crypto: await siteDataCrypto(),
    relaySuffix: ".market",
    siteLabel: "tea"
  });
  const databaseID = await publisher.databaseID();
  const primitives = await siteDataCrypto();
  const payloadKey = primitives.randomBytes(32);
  const create = await publisher.createDatabaseRequest([
    { name: "carts", readPolicy: "owner", writePolicy: "owner" },
    { name: "products", readPolicy: "public", writePolicy: "publisher" }
  ]);
  assert.equal(primitives.verify(
    noctwebDataTranscriptsV2.createDatabase(create),
    Buffer.from(create.signature, "base64"),
    Buffer.from(create.origin.publisherSigningPublicKey, "base64")
  ), true);
  assert.throws(() => validateRelayRequestEnvelopeV2({
    ...relayRequests.createNoctwebDatabase(create),
    version: 1
  }), /Relay module, version, or method is unsupported/u);
  const calls = [];
  let record;
  const client = new NoctweaveRelayClient("https://relay.example", {
    fetch: async (_url, init) => {
      const request = JSON.parse(init.body);
      calls.push(request);
      assert.equal(request.module, "nw.noctweb-data");
      assert.equal(request.version, 2);
      assert.deepEqual(Object.keys(request.body), ["request"]);
      switch (request.method) {
      case "create":
        return response(relaySuccess(request, { database: { databaseID, created: true } }));
      case "put": {
        const put = request.body.request;
        record = {
          databaseID,
          collection: put.collection,
          recordID: put.recordID,
          payload: put.payload,
          revision: put.expectedRevision + 1,
          createdAt: "2026-08-13T10:00:00Z",
          updatedAt: "2026-08-13T10:00:00Z",
          provenance: provenanceFor(put, publisher.origin.publisherSigningPublicKey)
        };
        return response(relaySuccess(request, { record }));
      }
      case "get":
        return response(relaySuccess(request, { record }));
      case "list":
        return response(relaySuccess(request, { records: { records: [record] } }));
      case "delete":
        return response(relaySuccess(request, {
          deletion: {
            databaseID,
            collection: record.collection,
            recordID: record.recordID,
            ...(record.ownerAccountID === undefined ? {} : {
              ownerAccountID: record.ownerAccountID
            }),
            deletedRevision: record.revision
          }
        }));
      default:
        throw new Error("Unexpected Noctweb data method.");
      }
    },
    authToken: "0123456789ab"
  });

  assert.deepEqual(await client.createNoctwebDatabase(create), { databaseID, created: true });
  const payload = await encryptNoctwebDataJSONV2({
    crypto: primitives,
    key: payloadKey,
    databaseID,
    collection: "products",
    recordID: "green-tea",
    revision: 1,
    value: { name: "Green Tea", price: 12 }
  });
  const put = await publisher.putRequest({
    collection: "products", recordID: "green-tea", payload, expectedRevision: 0
  });
  const stored = await client.putNoctwebRecord(put);
  assert.equal(await verifyNoctwebDataRecordProvenanceV2({
    crypto: primitives,
    origin: publisher.origin,
    record: stored
  }), true);
  assert.deepEqual(await decryptNoctwebDataJSONV2({ crypto: primitives, key: payloadKey, record: stored }), {
    name: "Green Tea",
    price: 12
  });
  assert.equal((await client.getNoctwebRecord(await publisher.getRequest({
    collection: "products",
    recordID: "green-tea"
  }))).recordID, "green-tea");
  assert.equal((await client.listNoctwebRecords(await publisher.listRequest({
    collection: "products",
    limit: 8
  }))).records.length, 1);
  assert.throws(
    () => validateNoctwebDataRecordListV2({ records: [stored, stored] }),
    /strictly ordered/u
  );
  assert.equal((await client.deleteNoctwebRecord(await publisher.deleteRequest({
    collection: "products",
    recordID: "green-tea",
    expectedRevision: 1
  }))).deletedRevision, 1);
  assert.deepEqual(calls.map(({ method }) => method), ["create", "put", "get", "list", "delete"]);
  assert.ok(calls.every(({ authToken }) => authToken === "0123456789ab"));
});

test("the legacy signing and encrypted payload profiles cannot enter v2", async () => {
  const { default: factory } = await import(wasmModulePath);
  const pqc = await NoctweaveOQSWasmAdapter.fromFactory(factory);
  const legacy = new NoctweaveCryptoSuite({ pqc });
  const databaseID = `nwdb2_${"ab".repeat(48)}`;
  await assert.rejects(NoctwebDataPublisherAuthorityV2.generate({
    crypto: legacy, relaySuffix: ".market", siteLabel: "tea"
  }), /ML-DSA-87/u);
  await assert.rejects(NoctwebDataAccountAuthorityV2.generate({
    crypto: legacy, databaseID
  }), /ML-DSA-87/u);
  const payload = await encryptNoctwebDataJSONV2({
    crypto: new WebCryptoPrimitives(),
    key: new Uint8Array(32).fill(7),
    databaseID,
    collection: "cart",
    recordID: "tea",
    revision: 1,
    value: { quantity: 1 }
  });
  for (const mutate of [
    (envelope) => { envelope.version = 1; },
    (envelope) => { envelope.keyID = base64(new Uint8Array(32)); }
  ]) {
    const envelope = JSON.parse(Buffer.from(payload));
    mutate(envelope);
    assert.throws(() => validateNoctwebDataEncryptedPayloadBytesV2(
      Buffer.from(JSON.stringify(envelope))
    ));
  }
});

test("relay client rejects a structurally valid but request-substituted database receipt", async () => {
  const publisher = await NoctwebDataPublisherAuthorityV2.generate({
    crypto: await siteDataCrypto(),
    relaySuffix: ".binding",
    siteLabel: "site"
  });
  const requestBody = await publisher.createDatabaseRequest([
    { name: "records", readPolicy: "public", writePolicy: "publisher" }
  ]);
  const client = new NoctweaveRelayClient("https://relay.example", {
    authToken: "0123456789ab",
    fetch: async (_url, init) => {
      const request = JSON.parse(init.body);
      return response(relaySuccess(request, {
        database: { databaseID: `nwdb2_${"00".repeat(48)}`, created: true }
      }));
    }
  });
  await assert.rejects(
    client.createNoctwebDatabase(requestBody),
    /does not match its request/u
  );
});

test("account authority uses a fresh per-database ML-DSA-87 key and signs owner records", {
  skip: !existsSync(wasmModulePath)
}, async () => {
  const oqsFactory = (await import(wasmModulePath)).default;
  const adapter = await NoctweaveOQSWasmAdapter.fromFactoryForProfile(oqsFactory, "ML-KEM-1024/ML-DSA-87");
  const crypto = new NoctweaveCryptoSuite({ pqc: adapter, webcrypto: new WebCryptoPrimitives() });
  const databaseID = `nwdb2_${"ab".repeat(48)}`;
  const account = await NoctwebDataAccountAuthorityV2.generate({ crypto, databaseID });
  try {
    assert.match(account.accountID, /^nwa2_[0-9a-f]{96}$/u);
    const registration = await account.registrationRequest();
    assert.equal(
      adapter.verify(
        noctwebDataTranscriptsV2.registerAccount(registration),
        Buffer.from(registration.signature, "base64"),
        Buffer.from(registration.accountSigningPublicKey, "base64")
      ),
      true
    );
    assert.deepEqual(
      relayRequests.registerNoctwebAccount(registration).body,
      { request: registration }
    );

    const payloadKey = crypto.randomBytes(32);
    const encryptedPayload = await encryptNoctwebDataJSONV2({
      crypto,
      key: payloadKey,
      databaseID,
      collection: "carts",
      recordID: "current",
      ownerAccountID: account.accountID,
      revision: 1,
      value: { sku: "green-tea", quantity: 2 }
    });
    const put = await account.putRequest({
      collection: "carts",
      recordID: "current",
      ownerAccountID: account.accountID,
      payload: encryptedPayload
    });
    assert.equal(
      adapter.verify(
        noctwebDataTranscriptsV2.putRecord(put),
        Buffer.from(put.authorization.signature, "base64"),
        account.publicKey
      ),
      true
    );
    assert.equal(put.ownerAccountID, account.accountID);
    await assert.rejects(
      account.getRequest({ collection: "carts", recordID: "current" }),
      /exact owner namespace/u
    );
  } finally {
    account.destroy();
    assert.throws(() => account.exportKeypair(), /destroyed/u);
  }
});

test("site data validation rejects oversized, malformed, and unknown record fields", async () => {
  const publisher = await NoctwebDataPublisherAuthorityV2.generate({
    crypto: await siteDataCrypto(),
    relaySuffix: ".bounds",
    siteLabel: "site"
  });
  const primitives = new WebCryptoPrimitives();
  const databaseID = await publisher.databaseID();
  const payload = await encryptNoctwebDataJSONV2({
    crypto: primitives,
    key: primitives.randomBytes(32),
    databaseID,
    collection: "items",
    recordID: "one",
    revision: 1,
    value: { value: 1 }
  });
  const valid = await publisher.putRequest({
    collection: "items",
    recordID: "one",
    payload
  });
  assert.equal(validateNoctwebDataRecordPutRequestV2(valid), valid);
  assert.throws(
    () => validateNoctwebDataRecordPutRequestV2({ ...valid, unexpected: true }),
    /current protocol fields/u
  );
  assert.throws(
    () => validateNoctwebDataRecordPutRequestV2({
      ...valid,
      payload: base64(new TextEncoder().encode('{"plaintext":true}'))
    }),
    /encrypted payload/u
  );
  assert.throws(
    () => validateNoctwebDataRecordPutRequestV2({
      ...valid,
      payload: base64(new Uint8Array(64 * 1_024 + 1))
    }),
    /size bound/u
  );
  assert.throws(
    () => decodeNoctwebDataJSON(new TextEncoder().encode('{"value":1,"value":2}')),
    /Duplicate JSON field/u
  );
});

test("page capability exposes only origin-bound JSON operations", {
  skip: !existsSync(wasmModulePath)
}, async () => {
  const oqsFactory = (await import(wasmModulePath)).default;
  const adapter = await NoctweaveOQSWasmAdapter.fromFactoryForProfile(oqsFactory, "ML-KEM-1024/ML-DSA-87");
  const crypto = new NoctweaveCryptoSuite({ pqc: adapter, webcrypto: new WebCryptoPrimitives() });
  const publisher = await NoctwebDataPublisherAuthorityV2.generate({
    crypto,
    relaySuffix: ".pages",
    siteLabel: "store"
  });
  const databaseID = await publisher.databaseID();
  const account = await NoctwebDataAccountAuthorityV2.generate({ crypto, databaseID });
  const payloadKey = crypto.randomBytes(32);
  let current;
  let lastGetRequest;
  let lastListRequest;
  const relay = {
    async putNoctwebRecord(request) {
      assert.equal(request.ownerAccountID, account.accountID);
      current = {
        databaseID,
        collection: request.collection,
        recordID: request.recordID,
        ownerAccountID: account.accountID,
        payload: request.payload,
        revision: 1,
        createdAt: "2026-08-13T10:00:00Z",
        updatedAt: "2026-08-13T10:00:00Z",
        provenance: provenanceFor(request, base64(account.publicKey))
      };
      return current;
    },
    async getNoctwebRecord(request) {
      lastGetRequest = request;
      return current;
    },
    async listNoctwebRecords(request) {
      lastListRequest = request;
      return { records: [current] };
    },
    async deleteNoctwebRecord(request) {
      return {
        databaseID,
        collection: request.collection,
        recordID: request.recordID,
        ownerAccountID: request.ownerAccountID,
        deletedRevision: request.expectedRevision
      };
    }
  };
  try {
    const capability = await NoctwebDataPageCapabilityV2.create({
      relay,
      account,
      origin: publisher.origin,
      encryptionKey: payloadKey,
      collections: [
        { name: "catalog", readPolicy: "public", writePolicy: "publisher" },
        { name: "carts", readPolicy: "public", writePolicy: "owner" },
        { name: "private", readPolicy: "owner", writePolicy: "owner" }
      ]
    });
    assert.equal(capability.accountID, account.accountID);
    assert.equal(capability.account, undefined);
    const stored = await capability.put("carts", "active", { sku: "tea" });
    assert.deepEqual(stored.value, { sku: "tea" });
    assert.deepEqual((await capability.get("carts", "active")).value, { sku: "tea" });
    assert.equal(lastGetRequest.ownerAccountID, account.accountID);
    assert.equal((await capability.list("carts")).records.length, 1);
    assert.equal(lastListRequest.ownerAccountID, account.accountID);
    assert.equal((await capability.delete("carts", "active", { expectedRevision: 1 })).deletedRevision, 1);

    const targetedPayload = await encryptNoctwebDataJSONV2({
      crypto,
      key: payloadKey,
      databaseID,
      collection: "catalog",
      recordID: "targeted",
      ownerAccountID: account.accountID,
      revision: 1,
      value: { message: "for this page account" }
    });
    const targetedPut = await publisher.putRequest({
      databaseID,
      collection: "catalog",
      recordID: "targeted",
      ownerAccountID: account.accountID,
      payload: targetedPayload
    });
    current = {
      databaseID,
      collection: "catalog",
      recordID: "targeted",
      ownerAccountID: account.accountID,
      payload: targetedPut.payload,
      revision: 1,
      createdAt: "2026-08-13T10:00:00Z",
      updatedAt: "2026-08-13T10:00:00Z",
      provenance: provenanceFor(targetedPut, publisher.origin.publisherSigningPublicKey)
    };
    assert.deepEqual(
      (await capability.get("catalog", "targeted", { ownerScope: "account" })).value,
      { message: "for this page account" }
    );
    assert.equal(lastGetRequest.ownerAccountID, account.accountID);
    assert.equal((await capability.list("catalog", { ownerScope: "account" })).records.length, 1);
    assert.equal(lastListRequest.ownerAccountID, account.accountID);
    await assert.rejects(
      capability.get("private", "active", { ownerScope: "global" }),
      /require the page account/u
    );
    await assert.rejects(
      capability.get("catalog", "targeted", { ownerScope: "other" }),
      /owner scope/u
    );
    await assert.rejects(
      capability.put("catalog", "tea", { price: 12 }),
      /read-only/u
    );
    await assert.rejects(
      capability.get("unknown", "record"),
      /not available/u
    );
    capability.destroy();
    capability.destroy();
    assert.throws(() => capability.accountID, /destroyed/u);
    await assert.rejects(capability.get("carts", "active"), /destroyed/u);
  } finally {
    account.destroy();
  }
});

test("record provenance rejects an origin publisher ID not derived from its key", async () => {
  const primitives = await siteDataCrypto();
  const publisher = await NoctwebDataPublisherAuthorityV2.generate({
    crypto: primitives,
    relaySuffix: ".origin-binding",
    siteLabel: "site"
  });
  const databaseID = await publisher.databaseID();
  const request = await publisher.putRequest({
    databaseID,
    collection: "items",
    recordID: "one",
    payload: await encryptNoctwebDataJSONV2({
      crypto: primitives,
      key: new Uint8Array(32).fill(7),
      databaseID,
      collection: "items",
      recordID: "one",
      revision: 1,
      value: { value: 1 }
    })
  });
  const record = {
    databaseID,
    collection: request.collection,
    recordID: request.recordID,
    payload: request.payload,
    revision: 1,
    createdAt: "2026-08-13T10:00:00Z",
    updatedAt: "2026-08-13T10:00:00Z",
    provenance: provenanceFor(request, publisher.origin.publisherSigningPublicKey)
  };
  assert.equal(await verifyNoctwebDataRecordProvenanceV2({
    crypto: primitives,
    origin: {
      ...publisher.origin,
      publisherID: `nwpub2_${"00".repeat(48)}`
    },
    record
  }), false);
});

function relaySuccess(request, body) {
  return {
    requestID: request.requestID,
    module: request.module,
    version: request.version,
    method: request.method,
    status: "success",
    body,
    error: null
  };
}

function provenanceFor(request, actorSigningPublicKey) {
  return {
    actorKind: request.authorization.actorKind,
    actorID: request.authorization.actorID,
    actorSigningPublicKey,
    authorizationNonce: request.authorization.nonce,
    authorizationExpiresAt: request.authorization.expiresAt,
    idempotencyKey: request.idempotencyKey,
    expectedRevision: request.expectedRevision,
    signature: request.authorization.signature
  };
}

function response(value) {
  const body = JSON.stringify(value);
  return new Response(body, {
    status: 200,
    headers: {
      "content-type": "application/json",
      "content-length": String(new TextEncoder().encode(body).byteLength)
    }
  });
}
