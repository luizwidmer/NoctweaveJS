import assert from "node:assert/strict";
import { setTimeout } from "node:timers/promises";
import test from "node:test";
import { DesktopRelayProxy, proxyRelayRequest } from "../desktop/bun/relay-proxy.js";
import { createDesktopRelayFetch } from "../desktop/view/relay-fetch.js";

const request = { endpoint: "https://relay.example", body: "{}" };

function connect(proxy, overrides = {}) {
  return createDesktopRelayFetch({
    reserveRelayFetch: () => proxy.reserve(),
    relayFetch: (input) => proxy.fetch(input),
    cancelRelayFetch: (scope) => proxy.cancel(scope),
    ...overrides
  });
}

function deferred() {
  let resolve;
  const promise = new Promise((done) => { resolve = done; });
  return { promise, resolve };
}

test("desktop relay proxy forwards bounded HTTPS relay requests", async () => {
  let observed;
  const body = JSON.stringify({
    requestID: "AAAAAAAA-BBBB-4CCC-8DDD-EEEEEEEEEEEE",
    module: "nw.core",
    version: 2,
    method: "health",
    body: {},
    authToken: null
  });
  const response = await proxyRelayRequest(
    { endpoint: "https://relay.example", body },
    {
      fetch: async (url, init) => {
        observed = { url, init };
        return new Response('{"status":"success"}', {
          status: 200,
          headers: { "content-type": "application/json" }
        });
      }
    }
  );

  assert.equal(observed.url, "https://relay.example/relay");
  assert.equal(observed.init.method, "POST");
  assert.equal(observed.init.redirect, "error");
  assert.equal(observed.init.headers["accept-encoding"], "identity");
  assert.equal(observed.init.decompress, false);
  assert.equal(observed.init.body, body);
  assert.deepEqual(response, {
    status: 200,
    contentType: "application/json",
    body: '{"status":"success"}'
  });
});

test("desktop relay proxy rejects alternate route selectors", async () => {
  await assert.rejects(
    proxyRelayRequest({ endpoint: "http://127.0.0.1:9340", route: "health", body: "{}" }),
    /only endpoint and body/
  );
});

test("desktop relay proxy rejects raw TCP and oversized data", async () => {
  await assert.rejects(
    proxyRelayRequest({ endpoint: "127.0.0.1:9339", body: "{}" }),
    /only HTTP or HTTPS/
  );
  await assert.rejects(
    proxyRelayRequest({ endpoint: "https://relay.example", body: "x".repeat(512 * 1024 + 1) }),
    /request exceeds the size limit/
  );
});

test("desktop relay proxy rejects oversized responses before reading", async () => {
  await assert.rejects(
    proxyRelayRequest(
      { endpoint: "https://relay.example", body: "{}" },
      {
        fetch: async () => new Response("small", {
          status: 200,
          headers: { "content-length": "1000001" }
        })
      }
    ),
    /response exceeds the size limit/
  );
});

test("desktop relay abort before reservation acknowledgement never dispatches a fetch", async (t) => {
  let upstreamRequests = 0;
  const proxy = new DesktopRelayProxy({ fetch: async () => { upstreamRequests += 1; } });
  t.after(() => proxy.close());
  const controller = new AbortController();
  const reply = deferred();
  const cancellation = deferred();
  let scope;
  const fetch = connect(proxy, {
    reserveRelayFetch: () => {
      scope = proxy.reserve();
      return reply.promise;
    },
    cancelRelayFetch: (input) => {
      proxy.cancel(input);
      cancellation.resolve(input);
    }
  });

  const pending = fetch(request, controller.signal);
  controller.abort();
  await assert.rejects(pending, { name: "AbortError" });
  reply.resolve(scope);
  assert.deepEqual(await cancellation.promise, scope);
  await assert.rejects(proxy.fetch({ ...scope, request }), /reservation is unavailable/);
  assert.equal(upstreamRequests, 0);

  const alreadyAborted = connect(proxy, { reserveRelayFetch: () => assert.fail("unexpected reservation") });
  await assert.rejects(alreadyAborted(request, controller.signal), { name: "AbortError" });
});

test("desktop host rejects fetch when its cancel packet arrives first", async (t) => {
  let upstreamRequests = 0;
  const proxy = new DesktopRelayProxy({ fetch: async () => { upstreamRequests += 1; } });
  t.after(() => proxy.close());
  const controller = new AbortController();
  const dispatch = deferred();
  const sent = deferred();
  const cancellation = deferred();
  let hostResult;
  const fetch = connect(proxy, {
    relayFetch: (input) => {
      hostResult = dispatch.promise.then(() => proxy.fetch(input));
      sent.resolve();
      return hostResult;
    },
    cancelRelayFetch: (scope) => {
      proxy.cancel(scope);
      cancellation.resolve();
    }
  });
  const pending = fetch(request, controller.signal);
  await sent.promise;
  controller.abort();
  await assert.rejects(pending, { name: "AbortError" });
  await cancellation.promise;
  dispatch.resolve();
  await assert.rejects(hostResult, /reservation is unavailable/);
  assert.equal(upstreamRequests, 0);
});

test("desktop relay aborts a running upstream body without cancelling another request", async (t) => {
  const active = deferred();
  const other = deferred();
  const otherReply = deferred();
  const first = new AbortController();
  const streamCancelled = deferred();
  const proxy = new DesktopRelayProxy({ fetch: (_url, { body, signal }) => {
    if (body === "first") {
      return new Response(new ReadableStream({
        pull: () => { active.resolve(signal); },
        cancel: () => { streamCancelled.resolve(); }
      }));
    }
    other.resolve(signal);
    return otherReply.promise;
  } });
  t.after(() => proxy.close());
  const fetch = connect(proxy);

  const firstResponse = fetch({ ...request, body: "first" }, first.signal);
  const firstUpstreamSignal = await active.promise;
  const secondResponse = fetch({ ...request, body: "second" });
  const secondUpstreamSignal = await other.promise;
  first.abort(new Error("local lock"));
  await assert.rejects(firstResponse, { message: "local lock" });
  await streamCancelled.promise;
  assert.equal(firstUpstreamSignal.aborted, true);
  assert.equal(secondUpstreamSignal.aborted, false);
  otherReply.resolve(new Response("second"));
  const response = await secondResponse;
  assert.equal(await response.text(), "second");
  assert.equal(response.headers.get("x-content-type-options"), "nosniff");
});

test("desktop relay reservations expire, are single use, and are revoked on window close", async (t) => {
  let requests = 0;
  const started = deferred();
  const proxy = new DesktopRelayProxy({
    reservationTimeoutMs: 5,
    fetch: async (_url, { body, signal }) => {
      requests += 1;
      if (body === "pending") {
        started.resolve(signal);
        return new Promise((_, reject) => signal.addEventListener("abort", () => reject(signal.reason), { once: true }));
      }
      return new Response("ok");
    }
  });
  t.after(() => proxy.close());
  const expired = proxy.reserve();
  await setTimeout(15);
  await assert.rejects(proxy.fetch({ ...expired, request }), /reservation is unavailable/);
  assert.equal(requests, 0);

  const fresh = proxy.reserve();
  assert.notEqual(fresh.requestID, expired.requestID);
  assert.equal((await proxy.fetch({ ...fresh, request })).body, "ok");
  await assert.rejects(proxy.fetch({ ...fresh, request }), /reservation is unavailable/);

  const active = proxy.reserve();
  const held = proxy.fetch({ ...active, request: { ...request, body: "pending" } });
  const signal = await started.promise;
  await assert.rejects(proxy.fetch({ ...active, request }), /reservation is unavailable/);
  const unstarted = proxy.reserve();
  proxy.close();
  await assert.rejects(held, { name: "AbortError" });
  assert.equal(signal.aborted, true);
  await assert.rejects(proxy.fetch({ ...unstarted, request }), /reservation is unavailable/);
  assert.throws(() => proxy.reserve(), /transport is closed/);
  assert.equal(requests, 2);
});
