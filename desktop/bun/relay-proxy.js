import { parseRelayEndpoint, relayEndpointURL } from "../../src/endpoint.js";

const MAX_ENDPOINT_BYTES = 2 * 1024;
const MAX_REQUEST_BYTES = 512 * 1024;
const MAX_RESPONSE_BYTES = 1_000_000;
const DEFAULT_TIMEOUT_MS = 15_000;
const MAX_REQUESTS_PER_WINDOW = 128;

export class DesktopRelayProxy {
  #requests = new Map();
  #closed = false;
  #options;

  constructor(options = {}) {
    this.#options = options;
  }

  reserve() {
    if (this.#closed) throw new Error("Desktop relay transport is closed.");
    if (this.#requests.size >= MAX_REQUESTS_PER_WINDOW) {
      throw new Error("Too many pending desktop relay requests.");
    }
    const requestID = crypto.randomUUID();
    const timeout = this.#options.reservationTimeoutMs ?? DEFAULT_TIMEOUT_MS;
    const expiresAt = performance.now() + timeout;
    const timer = setTimeout(() => this.#requests.delete(requestID), timeout);
    this.#requests.set(requestID, { controller: new AbortController(), timer, expiresAt, active: false });
    return { requestID };
  }

  async fetch({ requestID, request }) {
    const entry = this.#requests.get(requestID);
    if (!entry || entry.active) throw new Error("Desktop relay request reservation is unavailable.");
    if (performance.now() >= entry.expiresAt) {
      this.cancel({ requestID });
      throw new Error("Desktop relay request reservation is unavailable.");
    }
    entry.active = true;
    clearTimeout(entry.timer);
    try {
      return await proxyRelayRequest(request, { ...this.#options, signal: entry.controller.signal });
    } finally {
      this.#requests.delete(requestID);
    }
  }

  cancel(scope) {
    const requestID = scope?.requestID;
    const entry = this.#requests.get(requestID);
    if (!entry) return;
    if (!entry.active) {
      clearTimeout(entry.timer);
      this.#requests.delete(requestID);
    }
    entry.controller.abort();
  }

  close() {
    this.#closed = true;
    for (const requestID of this.#requests.keys()) this.cancel({ requestID });
    this.#requests.clear();
  }
}

export async function proxyRelayRequest(input, options = {}) {
  const request = validatedRequest(input);
  const fetchImpl = options.fetch ?? globalThis.fetch;
  if (typeof fetchImpl !== "function") {
    throw new Error("Desktop relay transport is unavailable.");
  }

  const parsed = parseRelayEndpoint(request.endpoint);
  if (parsed.transport !== "http") {
    throw new Error("Desktop relay proxy accepts only HTTP or HTTPS endpoints.");
  }

  const controller = new AbortController();
  const abort = () => controller.abort();
  const { signal } = controller;
  const timeout = setTimeout(abort, options.timeoutMs ?? DEFAULT_TIMEOUT_MS);
  const externalSignal = options.signal;
  externalSignal?.addEventListener("abort", abort, { once: true });
  try {
    if (externalSignal?.aborted) abort();
    signal.throwIfAborted();
    const response = await fetchImpl(relayEndpointURL(parsed, "/relay"), {
      method: "POST",
      headers: { accept: "application/json", "accept-encoding": "identity", "content-type": "application/json" },
      body: request.body,
      decompress: false,
      redirect: "error",
      signal
    });
    signal.throwIfAborted();
    const body = await boundedResponseText(response, MAX_RESPONSE_BYTES, signal);
    signal.throwIfAborted();
    return {
      status: response.status,
      contentType: boundedContentType(response.headers.get("content-type")),
      body
    };
  } finally {
    clearTimeout(timeout);
    externalSignal?.removeEventListener("abort", abort);
  }
}

function validatedRequest(input) {
  if (!input || typeof input !== "object" || Array.isArray(input)) {
    throw new TypeError("Desktop relay request must be an object.");
  }
  const endpoint = input.endpoint;
  if (typeof endpoint !== "string" || endpoint.trim() === "" || byteLength(endpoint) > MAX_ENDPOINT_BYTES) {
    throw new TypeError("Desktop relay endpoint is invalid.");
  }
  if (Object.keys(input).length !== 2 || typeof input.body !== "string") {
    throw new TypeError("Desktop relay request must contain only endpoint and body text.");
  }
  if (byteLength(input.body) > MAX_REQUEST_BYTES) {
    throw new Error("Desktop relay request exceeds the size limit.");
  }
  return { endpoint: endpoint.trim(), body: input.body };
}

async function boundedResponseText(response, maximumBytes, signal) {
  const declaredLength = Number(response.headers.get("content-length") ?? 0);
  if (Number.isFinite(declaredLength) && declaredLength > maximumBytes) {
    throw new Error("Desktop relay response exceeds the size limit.");
  }
  if (!response.body?.getReader) {
    return "";
  }
  const reader = response.body.getReader();
  const decoder = new TextDecoder();
  let output = "";
  let total = 0;
  const abortRead = () => { void reader.cancel().catch(() => {}); };
  signal.addEventListener("abort", abortRead, { once: true });
  try {
    while (true) {
      const { done, value } = await reader.read();
      signal.throwIfAborted();
      if (done) {
        output += decoder.decode();
        return output;
      }
      total += value.byteLength;
      if (total > maximumBytes) {
        await reader.cancel("Response too large");
        throw new Error("Desktop relay response exceeds the size limit.");
      }
      output += decoder.decode(value, { stream: true });
    }
  } finally {
    signal.removeEventListener("abort", abortRead);
    reader.releaseLock();
  }
}

function boundedContentType(value) {
  if (typeof value !== "string" || value.length > 256) {
    return "application/json; charset=utf-8";
  }
  return value;
}

function byteLength(value) {
  return new TextEncoder().encode(value).byteLength;
}
