import assert from "node:assert/strict";
import test from "node:test";
import {
  MemoryNoctweaveStore,
  NoctweaveRelayClient,
  NoctweaveWebClient,
  WebCryptoPrimitives,
  base64,
  createOpaqueReceiveRouteV2,
  createOpaqueRouteClientCapabilityMaterialV2,
  createOpaqueRouteIdempotencyKeyV2,
  createOpaqueRouteLeaseV2,
  createOpaqueRoutePayloadKeyV2,
  createOpaqueRoutePolicyV2,
  createOpaqueRouteProofNonceV2,
  makeOpaqueRouteCommitRequestV2,
  makeOpaqueRouteCreateRequestV2,
  makeOpaqueRouteRenewRequestV2,
  makeOpaqueRouteSyncRequestV2,
  makeOpaqueRouteTeardownRequestV2,
  normalizeRelayClientPolicy,
  opaqueRouteRecordDigestV2,
  relayClientPolicyDefaults,
  relayClientPolicyLimits,
  relayRequests,
  rendezvousRelayTransportV2,
  renewOpaqueReceiveRouteV2,
  sealOpaqueRouteBundleV2,
  swiftISODate,
  teardownOpaqueReceiveRouteV2,
  validateRealtimeRouteCreatedV1,
  validateRelayResponseEnvelopeV2
} from "../src/index.js";

test("realtime route creation comparison is wire-order independent and substitution safe", () => {
  const request = {
    routeCapability: base64(new Uint8Array(32).fill(1)),
    appendCapability: base64(new Uint8Array(32).fill(2)),
    readCapability: base64(new Uint8Array(32).fill(3)),
    expiresAt: "2026-08-19T18:00:00Z"
  };
  const reorderedResponse = {
    appendCapability: request.appendCapability,
    expiresAt: request.expiresAt,
    readCapability: request.readCapability,
    routeCapability: request.routeCapability
  };

  assert.deepEqual(validateRealtimeRouteCreatedV1(reorderedResponse, request), reorderedResponse);
  assert.throws(
    () => validateRealtimeRouteCreatedV1(
      { ...reorderedResponse, routeCapability: base64(new Uint8Array(32).fill(4)) },
      request
    ),
    /does not match/
  );
});

test("relay client posts bounded authenticated requests", async () => {
  const calls = [];
  const relayInfo = relayInfoFixture();
  const fetch = async (url, init) => {
    calls.push({ url, init });
    const request = JSON.parse(init.body);
    return jsonResponse(relaySuccess(request, { relayInfo }));
  };
  const client = new NoctweaveRelayClient("https://relay.example", {
    fetch,
    authToken: "secret"
  });

  const response = await client.info();

  assert.deepEqual(response, { relayInfo });
  assert.equal(calls[0].url, "https://relay.example/relay");
  assert.equal(calls[0].init.method, "POST");
  assert.equal(calls[0].init.redirect, "error");
  assert.equal(calls[0].init.credentials, "omit");
  assert.equal(calls[0].init.referrerPolicy, "no-referrer");
  assert.equal(calls[0].init.cache, "no-store");
  const request = JSON.parse(calls[0].init.body);
  assert.deepEqual(
    { ...request, requestID: "<dynamic>" },
    {
      requestID: "<dynamic>",
      module: "nw.core",
      version: 2,
      method: "info",
      body: {},
      authToken: "secret"
    }
  );
});

test("relay info responses require the exact bounded recursive current shape", () => {
  const request = relayRequests.info();
  const validate = (relayInfo) => validateRelayResponseEnvelopeV2(
    relaySuccess(request, { relayInfo }),
    request
  );
  const current = relayInfoFixture();
  assert.deepEqual(validate(current), { relayInfo: current });
  assert.throws(() => validate({ legacy: true }), /Relay info.*current protocol fields/);

  const { advertisedAt: _advertisedAt, ...missingRequired } = current;
  assert.throws(() => validate(missingRequired), /Relay info.*current protocol fields/);
  const { wakeSupport: _wakeSupport, ...missingNullable } = current;
  assert.throws(() => validate(missingNullable), /Relay info.*current protocol fields/);
  const { iceService: _iceService, ...missingICE } = current;
  assert.throws(() => validate(missingICE), /Relay info.*current protocol fields/);
  const { relayIdentity: _relayIdentity, ...missingIdentity } = current;
  assert.throws(() => validate(missingIdentity), /Relay info.*current protocol fields/);

  const { name: _name, ...missingFederationNullable } = current.federation;
  assert.throws(
    () => validate({ ...current, federation: missingFederationNullable }),
    /Federation descriptor.*current protocol fields/
  );
  assert.throws(
    () => validate({ ...current, federation: { ...current.federation, legacy: true } }),
    /Federation descriptor.*current protocol fields/
  );
  assert.throws(
    () => validate({ ...current, relayName: "x".repeat(1_025) }),
    /relayName.*protocol bounds/
  );
  assert.throws(
    () => validate({
      ...current,
      temporalBucketScheduleSeconds: Array.from({ length: 17 }, (_, index) => index + 1)
    }),
    /schedule.*protocol bounds/
  );
  assert.throws(
    () => validate({
      ...current,
      protocolCapabilities: { ...current.protocolCapabilities, legacy: true }
    }),
    /capability manifest.*current protocol fields/
  );
  assert.throws(
    () => validate({
      ...current,
      protocolCapabilities: {
        ...current.protocolCapabilities,
        modules: [{ ...current.protocolCapabilities.modules[0], legacy: true }]
      }
    }),
    /module capability fields.*exactly/
  );
  assert.throws(
    () => validate({
      ...current,
      protocolCapabilities: {
        ...current.protocolCapabilities,
        modules: [{ ...current.protocolCapabilities.modules[0], limits: null }]
      }
    }),
    /limits must be an object/
  );
  assert.throws(
    () => validate({
      ...current,
      protocolCapabilities: {
        architectureVersion: 2,
        modules: Array.from({ length: 65 }, (_, index) => ({
          module: `nw.module-${String(index).padStart(2, "0")}`,
          versions: [1],
          status: "experimental",
          limits: {}
        }))
      }
    }),
    /capability manifest.*protocol bounds/
  );

  const hiddenRetrieval = {
    mode: "coverQuery",
    defaultCoverSetSize: 8,
    maxCoverSetSize: 32,
    replicatedXorPIRReplicas: null
  };
  assert.deepEqual(validate({ ...current, hiddenRetrieval }).relayInfo.hiddenRetrieval, hiddenRetrieval);
  const { replicatedXorPIRReplicas: _replicas, ...missingReplicaField } = hiddenRetrieval;
  assert.throws(
    () => validate({ ...current, hiddenRetrieval: missingReplicaField }),
    /Hidden retrieval support.*current protocol fields/
  );

  const endpoint = {
    host: "coordinator.example",
    port: 443,
    useTLS: true,
    transport: "http",
    tlsCertificateFingerprintSHA256: null,
    directorySigningPublicKey: null
  };
  assert.deepEqual(
    validate({ ...current, federationCoordinatorEndpoints: [endpoint] })
      .relayInfo.federationCoordinatorEndpoints,
    [endpoint]
  );
  const { directorySigningPublicKey: _directoryKey, ...missingEndpointNullable } = endpoint;
  assert.throws(
    () => validate({ ...current, federationCoordinatorEndpoints: [missingEndpointNullable] }),
    /Relay endpoint.*current protocol fields/
  );

  const directorySigningPublicKey = base64(new Uint8Array(2_592).fill(0x5a));
  assert.equal(
    validate({ ...current, federationDirectoryPublicKey: directorySigningPublicKey })
      .relayInfo.federationDirectoryPublicKey,
    directorySigningPublicKey
  );
  assert.deepEqual(
    validate({
      ...current,
      federationCoordinatorEndpoints: [{ ...endpoint, directorySigningPublicKey }]
    }).relayInfo.federationCoordinatorEndpoints,
    [{ ...endpoint, directorySigningPublicKey }]
  );
  const shortDirectorySigningPublicKey = base64(new Uint8Array(1_952).fill(0x5a));
  assert.throws(
    () => validate({ ...current, federationDirectoryPublicKey: shortDirectorySigningPublicKey }),
    /invalid encoding or length/
  );
  assert.throws(
    () => validate({
      ...current,
      federationCoordinatorEndpoints: [{
        ...endpoint,
        directorySigningPublicKey: shortDirectorySigningPublicKey
      }]
    }),
    /invalid encoding or length/
  );

  const iceService = {
    version: 1,
    urls: ["stun:relay.example:3478", "turn:relay.example:3478?transport=udp"],
    credentialMode: "turn-rest",
    credentialLifetimeSeconds: 600,
    realm: "relay.example",
    relayOnlySupported: true
  };
  assert.deepEqual(validate({ ...current, iceService }).relayInfo.iceService, iceService);
  assert.throws(
    () => validate({ ...current, iceService: { ...iceService, legacy: true } }),
    /Relay ICE service.*current protocol fields/
  );

  const relayIdentity = relayIdentityFixture(endpoint);
  assert.deepEqual(
    validate({ ...current, relayIdentity }).relayInfo.relayIdentity,
    relayIdentity
  );
  assert.throws(
    () => validate({
      ...current,
      relayIdentity: { ...relayIdentity, signatureAlgorithm: "Ed25519" }
    }),
    /signature algorithm is invalid/
  );
  for (const [claim, error] of [
    [{ version: 1 }, /identity version is invalid/],
    [{ relayID: "nwr1" + "a".repeat(64) }, /identity ID is invalid/],
    [{ signingPublicKey: base64(new Uint8Array(1_952)) }, /identity public key/],
    [{ hostSigningPublicKey: base64(new Uint8Array(32)) }, /host signing public key/],
    [{ hostSigningPublicKey: relayIdentity.claim.signingPublicKey }, /must differ/],
    [{ capabilityDigest: base64(new Uint8Array(32)) }, /capability digest/]
  ]) {
    assert.throws(() => validate({
      ...current,
      relayIdentity: { ...relayIdentity, claim: { ...relayIdentity.claim, ...claim } }
    }), error);
  }
});

test("attachment success chunks are exact, bounded, and request-correlated", () => {
  const attachmentId = "AAAAAAAA-BBBB-4CCC-8DDD-EEEEEEEEEEEE";
  const payload = encryptedPayloadFixture();
  const requests = [
    relayRequests.uploadAttachment({
      attachmentId,
      chunkIndex: 7,
      payload,
      idempotencyKey: base64(new Uint8Array(32).fill(0x47))
    }),
    relayRequests.fetchAttachment({ attachmentId, chunkIndex: 7 })
  ];
  for (const request of requests) {
    const chunk = { attachmentId, chunkIndex: 7, payload };
    assert.deepEqual(
      validateRelayResponseEnvelopeV2(relaySuccess(request, { chunk }), request),
      { chunk }
    );
    assert.throws(
      () => validateRelayResponseEnvelopeV2(
        relaySuccess(request, { chunk: { ...chunk, legacy: true } }),
        request
      ),
      /Attachment chunk.*current protocol fields/
    );
    assert.throws(
      () => validateRelayResponseEnvelopeV2(
        relaySuccess(request, { chunk: { ...chunk, payload: { ...payload, legacy: true } } }),
        request
      ),
      /Encrypted attachment payload.*current protocol fields/
    );
    assert.throws(
      () => validateRelayResponseEnvelopeV2(
        relaySuccess(request, { chunk: { ...chunk, chunkIndex: 8 } }),
        request
      ),
      /does not correlate/
    );
    assert.throws(
      () => validateRelayResponseEnvelopeV2(relaySuccess(request, {
        chunk: {
          ...chunk,
          payload: { ...payload, ciphertext: base64(new Uint8Array(128 * 1_024).fill(0x22)) }
        }
      }), request),
      /protocol size limit/
    );
  }
});

test("generic relay responses recursively validate opaque-route and rendezvous bodies", async () => {
  const crypto = new WebCryptoPrimitives();
  const capabilities = await createOpaqueRouteClientCapabilityMaterialV2(crypto);
  const payloadKey = await createOpaqueRoutePayloadKeyV2(crypto);
  const bundle = await sealOpaqueRouteBundleV2({
    crypto,
    payload: new TextEncoder().encode("generic response shape"),
    routeRevision: 1,
    paddingBucket: 4_096,
    payloadKey,
    sendAuthority: {
      routeID: capabilities.routeID,
      sendCapability: capabilities.sendCapability
    },
    authorizedAt: "2026-07-18T12:00:00Z"
  });
  const sync = await makeOpaqueRouteSyncRequestV2({
    crypto,
    capabilities,
    limit: 1,
    authorizedAt: "2026-07-18T12:00:00Z"
  });
  const opaqueRequest = relayRequests.syncOpaqueRoute({
    request: sync,
    readCredential: capabilities.readCredential
  });
  const cursor = opaqueValue(0x61, 68);
  const initialDigest = base64(new Uint8Array(32));
  const recordDigest = base64(new Uint8Array(32).fill(0x62));
  const received = {
    sequence: 1,
    previousRecordDigest: initialDigest,
    recordDigest,
    routeRevision: 1,
    packet: bundle.packets[0]
  };
  const opaqueBatch = {
    packets: [received],
    startsAfterSequence: 0,
    startsAfterRecordDigest: initialDigest,
    nextSequence: 1,
    nextRecordDigest: recordDigest,
    highWatermarkSequence: 1,
    retentionFloorSequence: 0,
    nextCursor: cursor,
    highWatermark: cursor,
    retentionFloor: cursor,
    hasMore: false
  };
  assert.deepEqual(
    validateRelayResponseEnvelopeV2(relaySuccess(opaqueRequest, { batch: opaqueBatch }), opaqueRequest),
    { batch: opaqueBatch }
  );
  assert.throws(
    () => validateRelayResponseEnvelopeV2(relaySuccess(opaqueRequest, {
      batch: {
        ...opaqueBatch,
        packets: [{ ...received, packet: { ...received.packet, legacy: true } }]
      }
    }), opaqueRequest),
    /Opaque route packet.*current protocol fields/
  );

  const rendezvousRequest = relayRequests.syncRendezvousTransportV2({
    routeCapability: opaqueValue(0x71, 32),
    laneId: opaqueValue(0x72, 32),
    readCapability: opaqueValue(0x73, 32),
    afterSequence: 0,
    maxCount: 1
  });
  const frame = {
    frameId: opaqueValue(0x74, 16),
    sequence: 1,
    ciphertext: base64(new Uint8Array(4_096).fill(0x75))
  };
  const rendezvousBatch = {
    frames: [frame],
    highWatermark: 1,
    nextSequence: 1,
    hasMore: false
  };
  assert.deepEqual(
    validateRelayResponseEnvelopeV2(
      relaySuccess(rendezvousRequest, { batch: rendezvousBatch }),
      rendezvousRequest
    ),
    { batch: rendezvousBatch }
  );
  assert.throws(
    () => validateRelayResponseEnvelopeV2(relaySuccess(rendezvousRequest, {
      batch: { ...rendezvousBatch, frames: [{ ...frame, legacy: true }] }
    }), rendezvousRequest),
    /Rendezvous relay ciphertext frame.*current protocol fields/
  );
});

test("federation v1 builders and responses are exact, bounded, and identity-free", async () => {
  const relayInfo = relayInfoFixture();
  const endpoint = {
    host: "node.example",
    port: 443,
    useTLS: true,
    transport: "http",
    tlsCertificateFingerprintSHA256: null,
    directorySigningPublicKey: null
  };
  const registration = relayRequests.registerFederationNode({ endpoint, relayInfo });
  assert.deepEqual(
    {
      module: registration.module,
      version: registration.version,
      method: registration.method,
      body: registration.body
    },
    {
      module: "nw.federation",
      version: 1,
      method: "register",
      body: { endpoint, relayInfo, ttlSeconds: null }
    }
  );
  assert.throws(
    () => relayRequests.registerFederationNode({ endpoint, relayInfo, legacy: true }),
    /current protocol fields/
  );
  assert.throws(
    () => relayRequests.registerFederationNode({ endpoint, relayInfo, ttlSeconds: 901 }),
    /Federation node TTL/
  );

  const listing = relayRequests.listFederationNodes();
  assert.deepEqual(listing.body, {
    mode: null,
    federationName: null,
    onlyHealthy: null,
    maxStalenessSeconds: null,
    requireSignedSnapshot: null
  });
  assert.throws(
    () => relayRequests.listFederationNodes({ legacy: true }),
    /current protocol fields/
  );

  const node = {
    endpoint,
    relayInfo,
    lastHeartbeatAt: "2026-07-18T12:00:00Z",
    expiresAt: "2026-07-18T12:05:00Z"
  };
  const snapshot = {
    version: 2,
    mode: "solo",
    federationName: null,
    issuedAt: "2026-07-18T12:00:00Z",
    validUntil: "2026-07-18T12:05:00Z",
    maxStalenessSeconds: 300,
    nodes: [node],
    signatureAlgorithm: null,
    signature: null
  };
  assert.deepEqual(
    validateRelayResponseEnvelopeV2(
      relaySuccess(listing, { nodes: [node], snapshot }),
      listing
    ),
    { nodes: [node], snapshot }
  );
  const signedSnapshot = {
    ...snapshot,
    signatureAlgorithm: "ML-DSA-87",
    signature: base64(new Uint8Array(4_627).fill(0x55))
  };
  assert.deepEqual(
    validateRelayResponseEnvelopeV2(relaySuccess(listing, { nodes: [node], snapshot: signedSnapshot }), listing),
    { nodes: [node], snapshot: signedSnapshot }
  );
  assert.throws(
    () => validateRelayResponseEnvelopeV2(relaySuccess(listing, {
      nodes: [node], snapshot: { ...signedSnapshot, version: 1 }
    }), listing),
    /snapshot version or mode is invalid/
  );
  assert.throws(
    () => validateRelayResponseEnvelopeV2(relaySuccess(listing, {
      nodes: [node],
      snapshot: { ...snapshot, nodes: [] }
    }), listing),
    /snapshot nodes do not match/
  );
  assert.throws(
    () => validateRelayResponseEnvelopeV2(relaySuccess(listing, {
      nodes: [{ ...node, relayInfo: { ...relayInfo, legacy: true } }],
      snapshot: null
    }), listing),
    /Relay info.*current protocol fields/
  );
  assert.throws(
    () => validateRelayResponseEnvelopeV2(relaySuccess(listing, {
      nodes: [node, structuredClone(node)],
      snapshot: null
    }), listing),
    /unique canonical endpoints/
  );

  const client = new NoctweaveRelayClient("https://coordinator.example", {
    fetch: async (_url, init) => {
      const request = JSON.parse(init.body);
      if (request.method === "register") {
        return jsonResponse(relaySuccess(request, {
          nodes: [{ ...node, endpoint: request.body.endpoint, relayInfo: request.body.relayInfo }],
          snapshot: null
        }));
      }
      return jsonResponse(relaySuccess(request, { nodes: [node], snapshot }));
    }
  });
  assert.deepEqual(
    await client.registerFederationNode({ endpoint, relayInfo, ttlSeconds: 300 }),
    { nodes: [node], snapshot: null }
  );
  assert.deepEqual(
    await client.listFederationNodes({ mode: "solo", onlyHealthy: true }),
    { nodes: [node], snapshot }
  );
  const visible = JSON.stringify([registration, listing, node]).toLowerCase();
  for (const forbidden of ["account", "installation", "recoveryauthority", "globalidentity"]) {
    assert.equal(visible.includes(forbidden), false, forbidden);
  }
});

test("relay client requires exact correlated responses and bounded error codes", async () => {
  const mismatched = new NoctweaveRelayClient("https://relay.example", {
    fetch: async (_url, init) => {
      const request = JSON.parse(init.body);
      return jsonResponse(relaySuccess({
        ...request,
        requestID: "AAAAAAAA-BBBB-4CCC-8DDD-EEEEEEEEEEEE"
      }, { relayInfo: {} }));
    }
  });
  await assert.rejects(() => mismatched.info(), /does not correlate/);

  const rejected = new NoctweaveRelayClient("https://relay.example", {
    fetch: async (_url, init) => {
      const request = JSON.parse(init.body);
      return jsonResponse({
        requestID: request.requestID,
        module: request.module,
        version: request.version,
        method: request.method,
        status: "error",
        body: null,
        error: { code: "rate-limited", message: "private relay detail", retryable: true }
      });
    }
  });
  await assert.rejects(() => rejected.info(), (error) => {
    assert.equal(error.code, "rate-limited");
    assert.equal(error.retryable, true);
    assert.doesNotMatch(error.message, /private relay detail/);
    return true;
  });
});

test("relay client runs the exact opaque route lifecycle", async () => {
  const crypto = new WebCryptoPrimitives();
  const capabilities = await createOpaqueRouteClientCapabilityMaterialV2(crypto);
  const issuedAt = "2026-07-16T12:34:56Z";
  const lease = createOpaqueRouteLeaseV2({
    issuedAt,
    expiresAt: "2026-07-16T13:34:56Z",
    policy: createOpaqueRoutePolicyV2({
      paddingBucket: 4_096,
      retentionBucket: 3_600,
      quotaBucket: 64
    })
  });
  const createTransition = await makeOpaqueRouteCreateRequestV2({
    crypto,
    capabilities,
    lease,
    idempotencyKey: await createOpaqueRouteIdempotencyKeyV2(crypto),
    nonce: await createOpaqueRouteProofNonceV2(crypto)
  });
  const requests = [];
  let route;
  let packet;
  const cursor = { rawValue: base64(new Uint8Array(68).fill(0x61)) };
  const initialRecordDigest = base64(new Uint8Array(32));
  const fetch = async (_url, init) => {
    const request = JSON.parse(init.body);
    requests.push(request);
    switch (`${request.module}/${request.method}`) {
    case "nw.opaque-route/create":
      route = await createOpaqueReceiveRouteV2({
        crypto,
        request: request.body.request,
        presentedRenewCapability: request.body.renewCapability,
        confidentialTransport: true,
        receivedAt: issuedAt
      });
      return jsonResponse(relaySuccess(request, { route }));
    case "nw.opaque-route/renew":
      route = await renewOpaqueReceiveRouteV2({
        crypto,
        current: route,
        request: request.body.request,
        presentedCapability: request.body.renewCapability,
        confidentialTransport: true,
        receivedAt: issuedAt
      });
      return jsonResponse(relaySuccess(request, { route }));
    case "nw.opaque-route/append":
      packet = request.body.packet;
      return jsonResponse(relaySuccess(request, {
        receipt: {
          packetID: packet.packetID,
          acceptedCursor: cursor,
          highWatermark: cursor
        }
      }));
    case "nw.opaque-route/sync":
      const recordDigest = await opaqueRouteRecordDigestV2({
        crypto,
        previousRecordDigest: initialRecordDigest,
        sequence: 1,
        routeRevision: 1,
        packet
      });
      return jsonResponse(relaySuccess(request, {
        batch: {
          packets: [{
            sequence: 1,
            previousRecordDigest: initialRecordDigest,
            recordDigest,
            routeRevision: 1,
            packet
          }],
          startsAfterSequence: 0,
          startsAfterRecordDigest: initialRecordDigest,
          nextSequence: 1,
          nextRecordDigest: recordDigest,
          highWatermarkSequence: 1,
          retentionFloorSequence: 0,
          nextCursor: cursor,
          highWatermark: cursor,
          retentionFloor: cursor,
          hasMore: false
        }
      }));
    case "nw.opaque-route/commit":
      return jsonResponse(relaySuccess(request, {
        commit: {
          committedCursor: request.body.request.cursor,
          highWatermark: cursor,
          retentionFloor: cursor
        }
      }));
    case "nw.opaque-route/teardown":
      route = await teardownOpaqueReceiveRouteV2({
        crypto,
        current: route,
        request: request.body.request,
        presentedCapability: request.body.teardownCapability,
        confidentialTransport: true,
        receivedAt: "2026-07-16T12:35:00Z"
      });
      return jsonResponse(relaySuccess(request, { route }));
    default:
      throw new Error(`Unexpected request: ${request.module}/${request.method}`);
    }
  };
  const client = new NoctweaveRelayClient("https://relay.example", { fetch, crypto });

  const created = await client.createOpaqueRoute({
    request: createTransition,
    renewCapability: capabilities.renewCapability
  });
  const renewTransition = await makeOpaqueRouteRenewRequestV2({
    crypto,
    capabilities,
    current: created,
    newExpiry: "2026-07-16T14:34:56Z",
    authorizedAt: issuedAt,
    idempotencyKey: await createOpaqueRouteIdempotencyKeyV2(crypto),
    nonce: await createOpaqueRouteProofNonceV2(crypto)
  });
  const renewed = await client.renewOpaqueRoute({
    request: renewTransition,
    renewCapability: capabilities.renewCapability
  });
  const payloadKey = await createOpaqueRoutePayloadKeyV2(crypto);
  const bundle = await sealOpaqueRouteBundleV2({
    crypto,
    payload: new TextEncoder().encode("opaque route payload"),
    routeRevision: 1,
    paddingBucket: 4_096,
    payloadKey,
    sendAuthority: {
      routeID: capabilities.routeID,
      sendCapability: capabilities.sendCapability
    },
    authorizedAt: issuedAt
  });
  await client.enqueueOpaqueRoute({
    packet: bundle.packets[0],
    sendCapability: capabilities.sendCapability
  });
  const syncRequest = await makeOpaqueRouteSyncRequestV2({
    crypto,
    capabilities,
    limit: 16,
    authorizedAt: issuedAt
  });
  assert.equal(Object.hasOwn(syncRequest, "after"), true);
  assert.equal(syncRequest.after, null);
  const missingAfter = structuredClone(syncRequest);
  delete missingAfter.after;
  assert.throws(
    () => relayRequests.syncOpaqueRoute({
      request: missingAfter,
      readCredential: capabilities.readCredential
    }),
    /current protocol fields/
  );
  const synced = await client.syncOpaqueRoute({
    request: syncRequest,
    readCredential: capabilities.readCredential
  });
  const commitRequest = await makeOpaqueRouteCommitRequestV2({
    crypto,
    capabilities,
    cursor: synced.nextCursor,
    authorizedAt: issuedAt
  });
  await client.commitOpaqueRoute({
    request: commitRequest,
    readCredential: capabilities.readCredential
  });
  const teardownTransition = await makeOpaqueRouteTeardownRequestV2({
    crypto,
    capabilities,
    current: renewed,
    authorizedAt: "2026-07-16T12:35:00Z",
    idempotencyKey: await createOpaqueRouteIdempotencyKeyV2(crypto),
    nonce: await createOpaqueRouteProofNonceV2(crypto)
  });
  const tornDown = await client.teardownOpaqueRoute({
    request: teardownTransition,
    teardownCapability: capabilities.teardownCapability
  });

  assert.equal(tornDown.status, "tornDown");
  assert.equal(synced.packets.length, 1);
  assert.deepEqual(requests.map(({ method }) => method), [
    "create",
    "renew",
    "append",
    "sync",
    "commit",
    "teardown"
  ]);
  for (const request of requests) {
    assert.equal(JSON.stringify(request).includes(capabilities.readCredential.rawValue),
      ["sync", "commit"].includes(request.method));
  }
});

test("relay client runs the identity-blind rendezvous transport lifecycle", async () => {
  const registration = rendezvousRegistration();
  const lane = registration.lanes[0];
  const frame = {
    frameId: opaqueValue(0x31, 16),
    sequence: 1,
    ciphertext: base64(new Uint8Array(4_096).fill(0x32))
  };
  const append = {
    routeCapability: registration.routeCapability,
    laneId: lane.laneId,
    publishCapability: lane.publishCapability,
    frame
  };
  const sync = {
    routeCapability: registration.routeCapability,
    laneId: lane.laneId,
    readCapability: lane.readCapability,
    afterSequence: 0,
    maxCount: null
  };
  const deletion = {
    routeCapability: registration.routeCapability,
    laneId: lane.laneId,
    deleteCapability: lane.deleteCapability
  };
  const requests = [];
  const fetch = async (_url, init) => {
    const request = JSON.parse(init.body);
    requests.push(request);
    if (request.method === "sync") {
      return jsonResponse(relaySuccess(request, {
        batch: {
          frames: [frame],
          highWatermark: 1,
          nextSequence: 1,
          hasMore: false
        }
      }));
    }
    return jsonResponse(relaySuccess(request, {}));
  };
  const client = new NoctweaveRelayClient("https://relay.example", { fetch });

  assert.equal(await client.registerRendezvousTransportV2(registration), undefined);
  assert.equal(await client.appendRendezvousTransportV2(append), undefined);
  assert.deepEqual(await client.syncRendezvousTransportV2(sync), {
    frames: [frame],
    highWatermark: 1,
    nextSequence: 1,
    hasMore: false
  });
  assert.equal(await client.deleteRendezvousTransportV2(deletion), undefined);
  assert.deepEqual(requests.map(({ module, version, method }) => ({ module, version, method })), [
    { module: "nw.rendezvous-transport", version: 2, method: "register" },
    { module: "nw.rendezvous-transport", version: 2, method: "append" },
    { module: "nw.rendezvous-transport", version: 2, method: "sync" },
    { module: "nw.rendezvous-transport", version: 2, method: "delete" }
  ]);
  const visible = JSON.stringify(requests).toLowerCase();
  for (const forbidden of [
    "purpose", "generation", "identity", "fingerprint", "contact", "relationship",
    "endpoint", "inbox", "provider", "publickey"
  ]) {
    assert.equal(visible.includes(forbidden), false, forbidden);
  }
});

test("relay request surface rejects operations outside the current protocol before transport", async () => {
  let called = false;
  const client = new NoctweaveRelayClient("https://relay.example", {
    fetch: async () => {
      called = true;
      return jsonResponse({ type: "ok" });
    }
  });

  await assert.rejects(
    () => client.send({ type: "retiredOperation", retiredOperation: {} }),
    /current protocol fields/
  );
  await assert.rejects(
    () => client.send({ type: "custom", payload: {} }),
    /current protocol fields/
  );
  assert.equal(called, false);
  assert.deepEqual(Object.keys(relayRequests), [
    "health",
    "info",
    "createOpaqueRoute",
    "renewOpaqueRoute",
    "teardownOpaqueRoute",
    "enqueueOpaqueRoute",
    "syncOpaqueRoute",
    "commitOpaqueRoute",
    "registerRendezvousTransportV2",
    "appendRendezvousTransportV2",
    "syncRendezvousTransportV2",
    "deleteRendezvousTransportV2",
    "createRealtimeRouteV1",
    "appendRealtimeRouteV1",
    "subscribeRealtimeRouteV1",
    "syncRealtimeRouteV1",
    "unsubscribeRealtimeRouteV1",
    "acquirePairingLobbyV1",
    "releasePairingLobbyV1",
    "listPairingLobbyV1",
    "uploadAttachment",
    "fetchAttachment",
    "createMediaBlob",
    "uploadMediaBlob",
    "fetchMediaBlob",
    "releaseMediaBlob",
    "registerFederationNode",
    "listFederationNodes",
    "putNetHostObject",
    "getNetHostObject",
    "hasNetHostObject",
    "releaseNetHostObject",
    "createNoctwebDatabase",
    "registerNoctwebAccount",
    "putNoctwebRecord",
    "getNoctwebRecord",
    "listNoctwebRecords",
    "deleteNoctwebRecord"
  ]);
});

test("media blob operations use the native wire shape and relay authentication", async () => {
  const blobID = "cbed77da-81d1-4d60-b4d3-bbd622df6ac2";
  const blobCapability = base64(new Uint8Array(32).fill(9));
  const authority = { blobID, blobCapability };
  const upload = {
    ...authority,
    chunkIndex: 1,
    payload: base64(new Uint8Array(512 * 1_024).fill(255)),
    idempotencyKey: base64(new Uint8Array(32).fill(22))
  };
  const expiresAt = swiftISODate(new Date(Date.now() + 86_400_000));
  const created = { blobID: blobID.toUpperCase(), blobCapability, chunkCount: 2, expiresAt };
  const chunk = { blobID: created.blobID, chunkIndex: upload.chunkIndex, payload: upload.payload };
  const written = [];
  const bodies = { create: { blob: created }, upload: { chunk }, fetch: { chunk }, release: {} };
  const client = new NoctweaveRelayClient("https://relay.example", {
    authToken: "relay-secret",
    fetch: async (url, init) => {
      assert.equal(url, "https://relay.example/relay");
      const request = JSON.parse(init.body);
      assert.equal(request.module, "nw.media-blobs");
      assert.equal(request.version, 1);
      assert.equal(request.authToken, "relay-secret");
      written.push([request.method, request.body]);
      return jsonResponse(relaySuccess(request, bodies[request.method]));
    }
  });

  const locator = { ...authority, chunkIndex: upload.chunkIndex };
  assert.deepEqual(await client.createMediaBlob({ ...authority, chunkCount: 2 }), created);
  assert.deepEqual(await client.uploadMediaBlob(upload), chunk);
  assert.deepEqual(await client.fetchMediaBlob(locator), chunk);
  assert.equal(await client.releaseMediaBlob(authority), undefined);
  assert.deepEqual(written, [
    ["create", { request: { ...authority, chunkCount: 2, ttlSeconds: 86_400 } }],
    ["upload", { request: upload }],
    ["fetch", { request: locator }],
    ["release", { request: authority }]
  ]);
});

test("media blobs are advertised separately from legacy attachments", () => {
  const relayInfo = relayInfoFixture();
  relayInfo.protocolCapabilities = { architectureVersion: 2, modules: [
    { module: "nw.blobs", versions: [1], status: "provisional", limits: {} },
    { module: "nw.core", versions: [2], status: "provisional", limits: {} },
    { module: "nw.media-blobs", versions: [1], status: "provisional", limits: {
      maxChunkBytes: 524_288, maxChunks: 256, maxBlobBytes: 33_554_432, maxBlobs: 4_096,
      minRetentionSeconds: 60, maxRetentionSeconds: 604_800, requiresCapability: 1
    } }
  ] };
  const request = relayRequests.info();
  const result = validateRelayResponseEnvelopeV2(relaySuccess(request, { relayInfo }), request);
  assert.deepEqual(result.relayInfo.protocolCapabilities, relayInfo.protocolCapabilities);
});

test("media blob request validators require bounded fields and canonical authority", () => {
  const authority = {
    blobID: "cbed77da-81d1-4d60-b4d3-bbd622df6ac2",
    blobCapability: base64(new Uint8Array(32).fill(9))
  };
  for (const count of [0, 257, 1.5]) {
    assert.throws(() => relayRequests.createMediaBlob({ ...authority, chunkCount: count }), /chunk count/);
  }
  for (const ttlSeconds of [null, 59, 604_801]) {
    assert.throws(() => relayRequests.createMediaBlob({ ...authority, chunkCount: 1, ttlSeconds }), /TTL/);
  }
  for (const ttlSeconds of [60, 604_800]) {
    assert.equal(relayRequests.createMediaBlob({ ...authority, chunkCount: 256, ttlSeconds })
      .body.request.ttlSeconds, ttlSeconds);
  }
  for (const blobCapability of ["", base64(new Uint8Array(32)), authority.blobCapability.slice(0, -1)]) {
    assert.throws(() => relayRequests.releaseMediaBlob({ ...authority, blobCapability }), /capability/);
  }
  assert.throws(() => relayRequests.releaseMediaBlob({ ...authority, blobID: "invalid" }), /blob ID/);
  assert.throws(() => relayRequests.releaseMediaBlob({ ...authority, payload: "AQ==" }), /exactly/);
  assert.throws(() => relayRequests.fetchMediaBlob({ ...authority, chunkIndex: 256 }), /chunk index/);
  const upload = { ...authority, chunkIndex: 255, idempotencyKey: authority.blobCapability };
  for (const payload of ["", "AQ", base64(new Uint8Array(512 * 1_024 + 1))]) {
    assert.throws(() => relayRequests.uploadMediaBlob({ ...upload, payload }), /payload/);
  }
  assert.throws(
    () => relayRequests.uploadMediaBlob({ ...upload, payload: "AQ==", idempotencyKey: "AQ==" }),
    /idempotency key/
  );
});

test("media blob responses reject substituted data and invalid expiry", () => {
  const authority = {
    blobID: "cbed77da-81d1-4d60-b4d3-bbd622df6ac2",
    blobCapability: base64(new Uint8Array(32).fill(9))
  };
  const wrongID = "0bed77da-81d1-4d60-b4d3-bbd622df6ac2";
  const create = relayRequests.createMediaBlob({ ...authority, chunkCount: 2, ttlSeconds: 120 });
  // A retry may legitimately return less remaining time than the minimum create TTL.
  const blob = { ...authority, chunkCount: 2, expiresAt: swiftISODate(new Date(Date.now() + 45_000)) };
  const validate = (request, body) => validateRelayResponseEnvelopeV2(relaySuccess(request, body), request);
  assert.deepEqual(validate(create, { blob }), { blob });
  for (const different of [{ blobID: wrongID }, { blobCapability: "AQ==" }, { chunkCount: 3 }]) {
    assert.throws(() => validate(create, { blob: { ...blob, ...different } }), /does not match/);
  }
  for (const expiresAt of [
    "2026-02-30T00:00:00Z",
    blob.expiresAt.replace(/Z$/u, ".000Z"),
    swiftISODate(new Date(Date.now() - 1_000)),
    swiftISODate(new Date(Date.now() + 180_000))
  ]) {
    assert.throws(() => validate(create, { blob: { ...blob, expiresAt } }), /expiry/);
  }
  const chunk = { blobID: authority.blobID, chunkIndex: 1, payload: "AQ==" };
  const locator = { ...authority, chunkIndex: 1 };
  const upload = relayRequests.uploadMediaBlob({ ...locator, payload: chunk.payload, idempotencyKey: authority.blobCapability });
  const fetch = relayRequests.fetchMediaBlob(locator);
  for (const request of [upload, fetch]) {
    assert.throws(() => validate(request, { chunk: { ...chunk, blobID: wrongID } }), /does not match/);
    assert.throws(() => validate(request, { chunk: { ...chunk, chunkIndex: 0 } }), /does not match/);
  }
  assert.throws(() => validate(upload, { chunk: { ...chunk, payload: "Ag==" } }), /does not match/);
  assert.throws(() => validate(fetch, { chunk: { ...chunk, payload: "AR==" } }), /payload/);
  assert.throws(() => validate(relayRequests.releaseMediaBlob(authority), { chunk }), /exactly/);
});

test("media blob transport rejects remote plaintext before sending capability material", async () => {
  const authority = {
    blobID: "cbed77da-81d1-4d60-b4d3-bbd622df6ac2",
    blobCapability: base64(new Uint8Array(32).fill(9))
  };
  const fetch = async () => assert.fail("Remote plaintext request must not be sent");
  const remote = new NoctweaveRelayClient("http://relay.example", { fetch });
  await assert.rejects(() => remote.send(relayRequests.releaseMediaBlob(authority)), /requires TLS/);
  const local = new NoctweaveRelayClient("http://[::1]:9340", {
    fetch: async (_url, init) => jsonResponse(relaySuccess(JSON.parse(init.body), {}))
  });
  await local.releaseMediaBlob(authority);
});

test("attachment upload requires an exact bounded encrypted payload", () => {
  const payload = {
    nonce: base64(new Uint8Array(12).fill(0x11)),
    ciphertext: base64(Uint8Array.of(0x22)),
    tag: base64(new Uint8Array(16).fill(0x33))
  };
  const input = {
    attachmentId: "AAAAAAAA-BBBB-4CCC-8DDD-EEEEEEEEEEEE",
    chunkIndex: 0,
    payload,
    idempotencyKey: base64(new Uint8Array(32).fill(0x44))
  };
  const request = relayRequests.uploadAttachment(input);
  assert.deepEqual(request.body.payload, payload);
  assert.equal(request.body.idempotencyKey, input.idempotencyKey);
  assert.equal(request.body.ttlSeconds, null);
  assert.equal(
    relayRequests.fetchAttachment({
      attachmentId: input.attachmentId,
      chunkIndex: 511
    }).body.chunkIndex,
    511
  );
  for (const chunkIndex of [-1, 512]) {
    assert.throws(
      () => relayRequests.uploadAttachment({ ...input, chunkIndex }),
      /Attachment coordinates are invalid/
    );
    assert.throws(
      () => relayRequests.fetchAttachment({
        attachmentId: input.attachmentId,
        chunkIndex
      }),
      /Attachment coordinates are invalid/
    );
  }

  assert.throws(
    () => relayRequests.uploadAttachment({ ...input, legacy: true }),
    /Attachment upload request.*current protocol fields/
  );
  assert.throws(
    () => relayRequests.uploadAttachment({ ...input, ttlSeconds: 59 }),
    /Attachment TTL.*60 through 2592000/
  );
  assert.equal(relayRequests.uploadAttachment({ ...input, ttlSeconds: 60 }).body.ttlSeconds, 60);
  assert.equal(
    relayRequests.uploadAttachment({ ...input, ttlSeconds: 2_592_000 }).body.ttlSeconds,
    2_592_000
  );
  assert.throws(
    () => relayRequests.uploadAttachment({ ...input, ttlSeconds: 2_592_001 }),
    /Attachment TTL.*60 through 2592000/
  );
  assert.throws(
    () => relayRequests.uploadAttachment({
      ...input,
      idempotencyKey: base64(new Uint8Array(31).fill(0x44))
    }),
    /Attachment upload idempotency key.*invalid encoding or length/
  );

  assert.throws(
    () => relayRequests.uploadAttachment({
      ...input,
      payload: { ...payload, legacy: true }
    }),
    /exactly its current protocol fields/
  );
  const { tag: _tag, ...missingTag } = payload;
  assert.throws(
    () => relayRequests.uploadAttachment({ ...input, payload: missingTag }),
    /exactly its current protocol fields/
  );
  assert.throws(
    () => relayRequests.uploadAttachment({
      ...input,
      payload: { ...payload, nonce: base64(new Uint8Array(11).fill(0x11)) }
    }),
    /invalid encoding or length/
  );
  assert.throws(
    () => relayRequests.uploadAttachment({
      ...input,
      payload: { ...payload, ciphertext: "" }
    }),
    /must be base64/
  );
  assert.throws(
    () => relayRequests.uploadAttachment({
      ...input,
      payload: {
        ...payload,
        ciphertext: base64(new Uint8Array(128 * 1_024).fill(0x22))
      }
    }),
    /protocol size limit/
  );
});

test("web client exposes current opaque route and rendezvous transport operations", () => {
  const web = new NoctweaveWebClient({
    relay: "https://relay.example",
    store: new MemoryNoctweaveStore(),
    crypto: new WebCryptoPrimitives(),
    fetch: async () => jsonResponse({ type: "ok" })
  });

  for (const method of [
    "createOpaqueRoute",
    "renewOpaqueRoute",
    "teardownOpaqueRoute",
    "enqueueOpaqueRoute",
    "syncOpaqueRoute",
    "commitOpaqueRoute",
    "registerRendezvousTransportV2",
    "appendRendezvousTransportV2",
    "syncRendezvousTransportV2",
    "deleteRendezvousTransportV2",
    "registerFederationNode",
    "listFederationNodes"
  ]) {
    assert.equal(typeof web[method], "function");
  }
});

test("relay health uses only the exact modular relay endpoint", async () => {
  const calls = [];
  const fetch = async (url, init) => {
    calls.push({ url, init });
    throw new TypeError("relay unavailable");
  };
  const client = new NoctweaveRelayClient("https://relay.example", { fetch });

  await assert.rejects(() => client.health(), /relay unavailable/);
  assert.equal(calls.length, 1);
  assert.equal(calls[0].url, "https://relay.example/relay");
  assert.equal(calls[0].init.method, "POST");
});

test("tcp endpoint fails explicitly in web client", async () => {
  const client = new NoctweaveRelayClient("127.0.0.1:9339", {
    fetch: async () => jsonResponse({})
  });
  await assert.rejects(() => client.health(), /not raw TCP/);
});

test("relay client redacts HTTP and invalid JSON bodies", async () => {
  const failed = new NoctweaveRelayClient("https://relay.example", {
    fetch: async () => new Response("relay-secret-token", { status: 500 })
  });
  await assert.rejects(() => failed.info(), (error) => {
    assert.match(error.message, /Relay returned HTTP 500/);
    assert.doesNotMatch(error.message, /relay-secret-token/);
    return true;
  });
  const malformed = new NoctweaveRelayClient("https://relay.example", {
    fetch: async () => new Response("not-json-secret")
  });
  await assert.rejects(() => malformed.info(), (error) => {
    assert.match(error.message, /invalid JSON/);
    assert.doesNotMatch(error.message, /not-json-secret/);
    return true;
  });
});

test("relay client rejects duplicate response fields before envelope validation", async () => {
  const client = new NoctweaveRelayClient("https://relay.example", {
    fetch: async (_url, init) => {
      const request = JSON.parse(init.body);
      return new Response(
        `{"requestID":"${request.requestID}","module":"nw.core","version":2,` +
        `"method":"info","status":"success","\\u0073tatus":"error",` +
        '"body":{},"error":null}'
      );
    }
  });
  await assert.rejects(() => client.info(), /invalid JSON/);
});

test("relay client rejects invalid policy, authentication, and endpoint inputs", () => {
  assert.throws(
    () => new NoctweaveRelayClient("https://relay.example", {
      timeoutMs: 0,
      fetch: async () => jsonResponse({})
    }),
    /Relay timeout/
  );
  assert.throws(
    () => new NoctweaveRelayClient("https://relay.example", {
      authToken: "x".repeat(4_097),
      fetch: async () => jsonResponse({})
    }),
    /authentication token/
  );
  assert.throws(
    () => new NoctweaveRelayClient(
      { host: "relay.example/path", port: 443, useTLS: true, transport: "http" },
      { fetch: async () => jsonResponse({}) }
    )
  );
  assert.throws(
    () => normalizeRelayClientPolicy({
      maxResponseBytes: relayClientPolicyLimits.maximumResponseBytes + 1
    }),
    /response budget/
  );
});

test("relay client enforces bounded response and request allocation", async () => {
  const maximumLaneBase64Bytes = 4 * Math.ceil(
    rendezvousRelayTransportV2.maximumCiphertextBytesPerLane / 3
  );
  assert.ok(relayClientPolicyDefaults.maxResponseBytes > maximumLaneBase64Bytes + 64 * 1_024);
  const oversized = new Uint8Array(relayClientPolicyDefaults.maxResponseBytes + 1).fill(0x61);
  const responseClient = new NoctweaveRelayClient("https://relay.example", {
    fetch: async () => new Response(new ReadableStream({
      start(controller) {
        controller.enqueue(oversized);
        controller.close();
      }
    }))
  });
  await assert.rejects(() => responseClient.info(), /response exceeds client size limit/);

  class OversizedWebSocket {
    constructor() {
      queueMicrotask(() => this.onopen?.());
    }

    send() {
      queueMicrotask(() => {
        this.onmessage?.({ data: "a".repeat(1_025) });
      });
    }

    close() {}
  }
  const webSocketClient = new NoctweaveRelayClient("wss://relay.example", {
    WebSocket: OversizedWebSocket,
    policy: { maxResponseBytes: 1_024 }
  });
  await assert.rejects(
    () => webSocketClient.info(),
    /response exceeds client size limit/
  );

  let called = false;
  const requestClient = new NoctweaveRelayClient("https://relay.example", {
    policy: { maxRequestBytes: 1_024 },
    fetch: async () => {
      called = true;
      return jsonResponse({ type: "ok" });
    }
  });
  await assert.rejects(
    () => requestClient.send(relayRequests.uploadAttachment({
      attachmentId: "AAAAAAAA-BBBB-4CCC-8DDD-EEEEEEEEEEEE",
      chunkIndex: 0,
      payload: {
        nonce: base64(new Uint8Array(12).fill(0x11)),
        ciphertext: base64(new Uint8Array(2_048).fill(0x22)),
        tag: base64(new Uint8Array(16).fill(0x33))
      },
      idempotencyKey: base64(new Uint8Array(32).fill(0x55))
    })),
    /request exceeds client size limit/
  );
  assert.equal(called, false);
});

test("relay client rejects unbounded fetch implementations", async () => {
  const client = new NoctweaveRelayClient("https://relay.example", {
    fetch: async () => ({
      ok: true,
      status: 200,
      headers: { get: () => null },
      text: async () => JSON.stringify({ type: "info" })
    })
  });
  await assert.rejects(() => client.info(), /must expose a streaming response body/);
});

function jsonResponse(value, init) {
  return new Response(JSON.stringify(value), init);
}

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

function relayInfoFixture() {
  return {
    kind: "standard",
    federation: { mode: "solo", name: null, description: null },
    temporalBucketSeconds: 300,
    temporalBucketScheduleSeconds: [300, 600],
    attachmentDefaultTTLSeconds: 3_600,
    attachmentMaxTTLSeconds: 21_600,
    attachmentsEnabled: true,
    attachmentStorageBackend: "inline",
    hiddenRetrieval: null,
    onionTransport: null,
    mixnetTransport: null,
    wakeSupport: null,
    iceService: null,
    relayName: "Test",
    operatorNote: null,
    softwareVersion: "noctweave-relay/1.0",
    protocolCapabilities: {
      architectureVersion: 2,
      modules: [
        { module: "nw.core", versions: [2], status: "stable", limits: {} },
        { module: "nw.opaque-route", versions: [2], status: "stable", limits: { maxPage: 256 } }
      ]
    },
    requiresPassword: false,
    tlsEnabled: true,
    transport: "http",
    federationCoordinatorEndpoints: null,
    coordinatorReportedRelayCount: null,
    coordinatorRegistrationAuthRequired: null,
    curatedStrictPolicyEnabled: null,
    curatedCoordinatorQuorum: null,
    curatedRequireSignedDirectory: null,
    federationDirectoryPublicKey: null,
    knownOpenPeers: null,
    openFederationDiscovery: null,
    relayIdentity: null,
    advertisedAt: "2026-07-18T12:00:00Z"
  };
}

function relayIdentityFixture(endpoint) {
  return {
    claim: {
      version: 2,
      relayID: `nwr2${"a".repeat(96)}`,
      signingPublicKey: base64(new Uint8Array(2_592).fill(0x51)),
      sequence: 1,
      relayKind: "standard",
      federationMode: "solo",
      federationName: null,
      advertisedEndpoints: [endpoint],
      noctwebSuffix: ".audit",
      hostSigningPublicKey: base64(new Uint8Array(2_592).fill(0x52)),
      capabilityDigest: base64(new Uint8Array(48).fill(0x53)),
      issuedAt: "2026-07-18T12:00:00Z",
      expiresAt: "2026-07-19T12:00:00Z"
    },
    signatureAlgorithm: "ML-DSA-87",
    signature: base64(new Uint8Array(4_627).fill(0x54))
  };
}

function encryptedPayloadFixture() {
  return {
    nonce: base64(new Uint8Array(12).fill(0x11)),
    ciphertext: base64(Uint8Array.of(0x22)),
    tag: base64(new Uint8Array(16).fill(0x33))
  };
}

function rendezvousRegistration() {
  return {
    version: 2,
    routeCapability: opaqueValue(0x21, 32),
    expiresAt: swiftISODate(new Date(Date.now() + (5 * 60 * 1_000))),
    lanes: [
      rendezvousLane(0x22, 0x23, 0x24, 0x25),
      rendezvousLane(0x26, 0x27, 0x28, 0x29)
    ]
  };
}

function rendezvousLane(lane, publish, read, deletion) {
  return {
    laneId: opaqueValue(lane, 32),
    publishCapability: opaqueValue(publish, 32),
    readCapability: opaqueValue(read, 32),
    deleteCapability: opaqueValue(deletion, 32)
  };
}

function opaqueValue(repeatedByte, length) {
  return { rawValue: base64(new Uint8Array(length).fill(repeatedByte)) };
}
