import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { setImmediate as nextTurn } from "node:timers/promises";
import test from "node:test";
import { mountDirectV5Browser } from "../client/direct-v5-browser.js";

const html = await readFile(new URL("../client/index.html", import.meta.url), "utf8");
const relationshipId = "11111111-1111-4111-8111-111111111111";
const stagedMessageId = "22222222-2222-4222-8222-222222222222";
const otherMessageId = "33333333-3333-4333-8333-333333333333";
const maximumBytes = 2 * 1024 * 1024;

test("the desktop WebView loads the same Direct v5 attachment controls as the browser", async () => {
  const [config, view, app] = await Promise.all([
    readFile(new URL("../electrobun.config.ts", import.meta.url), "utf8"),
    readFile(new URL("../desktop/view/index.ts", import.meta.url), "utf8"),
    readFile(new URL("../client/app.js", import.meta.url), "utf8")
  ]);
  assert.match(config, /entrypoint:\s*"desktop\/view\/index\.ts"/);
  assert.match(config, /"client\/index\.html":\s*"views\/mainview\/index\.html"/);
  assert.match(view, /await import\("\.\.\/\.\.\/client\/app\.js"\)/);
  assert.match(app, /mountDirectV5Browser\(\{/);
  assert.match(html, /<input id="directV5AttachmentFile" type="file"/);
});

test("Direct v5 reads only an explicitly sent bounded file and submits it as binary", async (t) => {
  const calls = [];
  let sourceBytes;
  let expectedMessageId;
  const controls = await mount(t, {
    async enqueueAttachment(request) {
      assert.deepEqual(Object.keys(request).sort(), ["bytes", "messageId", "mimeType"]);
      assert.match(request.messageId, /^[0-9A-F]{8}(?:-[0-9A-F]{4}){3}-[0-9A-F]{12}$/);
      assert.equal(request.mimeType, "application/octet-stream");
      assert.equal(request.bytes.byteLength, maximumBytes);
      assert.equal(request.bytes[0], 45);
      sourceBytes = request.bytes;
      expectedMessageId = request.messageId;
      calls.push("prepare attachment");
      return { status: "prepared", messageId: request.messageId };
    },
    async prepareSend({ messageId, payload }) {
      assert.equal(new TextDecoder().decode(payload), "A plain text message");
      expectedMessageId = messageId;
      calls.push("prepare text");
      return { status: "prepared", messageId };
    },
    async resumeSend({ messageId }) {
      assert.equal(messageId, expectedMessageId);
      calls.push("publish");
      return { status: "relayAccepted", messageId };
    }
  });
  const { get, pick } = controls;
  for (const size of [0, maximumBytes + 1]) {
    pick({ size, arrayBuffer: () => assert.fail("An invalid file was read") });
    assert.match(get("DeliveryStatus").textContent, /no larger than 2 MiB/);
    assert.equal(get("SendAttachment").disabled, true);
  }

  pick({
    size: maximumBytes,
    name: "do-not-render.svg",
    type: "image/svg+xml",
    async arrayBuffer() {
      calls.push("read file");
      const bytes = new Uint8Array(maximumBytes);
      bytes[0] = 45;
      return bytes.buffer;
    }
  });
  assert.deepEqual(calls, []);
  assert.equal(get("SendAttachment").disabled, false);
  assert.match(get("DeliveryStatus").textContent, /^File selected \([\d.,\s]+ bytes\)\.$/);
  assert.doesNotMatch(get("DeliveryStatus").textContent, /do-not-render|image\/svg/);
  get("SendAttachment").fire("click");
  await waitFor(() => !get("Send").disabled);
  assert.deepEqual(calls, ["read file", "prepare attachment", "publish"]);
  assert.equal(get("AttachmentFile").files.length, 0);
  assert.ok(sourceBytes.every((byte) => byte === 0));
  assert.equal(get("DeliveryStatus").textContent, "Attachment accepted by the relay.");

  get("Text").value = "A plain text message";
  get("Send").fire("click");
  await waitFor(() => !get("Send").disabled);
  assert.deepEqual(calls.slice(-2), ["prepare text", "publish"]);
  assert.equal(get("DeliveryStatus").textContent, "Message accepted by the relay.");
});

test("Direct v5 reports local file read failures without exposing a filename", async (t) => {
  const { get, pick } = await mount(t);
  pick({
    size: 20,
    async arrayBuffer() { throw new Error("Private file unavailable: medical.pdf"); }
  });
  get("SendAttachment").fire("click");
  await waitFor(() => !get("Send").disabled);
  assert.equal(get("DeliveryStatus").textContent, "Unable to read the selected file.");
  assert.equal(get("AttachmentFile").files.length, 0);
});

test("Direct v5 resumes a staged attachment without reopening the original file", async (t) => {
  let staging = pendingUpload();
  const calls = [];
  const { get } = await mount(t, {
    snapshot: async () => ({ attachmentUpload: staging }),
    async retryAttachmentUpload({ messageId }) {
      assert.equal(messageId, stagedMessageId);
      calls.push("retry");
      staging = undefined;
      return { status: "prepared", messageId };
    },
    async resumeSend({ messageId }) {
      assert.equal(messageId, stagedMessageId);
      calls.push("publish");
      return { status: "relayAccepted", messageId };
    }
  });
  assert.equal(get("AttachmentProgress").textContent, "1 of 2 chunks uploaded.");
  assert.equal(get("CancelAttachment").hidden, false);
  assert.equal(get("AttachmentFile").disabled, true);
  assert.equal(get("Send").disabled, true);

  get("RetryAttachment").fire("click");
  await waitFor(() => !get("Send").disabled);
  assert.deepEqual(calls, ["retry", "publish"]);
  assert.equal(get("AttachmentProgress").hidden, true);
  assert.equal(get("CancelAttachment").hidden, true);
  assert.equal(get("AttachmentFile").files.length, 0);
  assert.equal(get("DeliveryStatus").textContent, "Attachment accepted by the relay.");
});

test("Direct v5 outbox retry scopes publication to the displayed message and checks its receipt", async (t) => {
  let attempt;
  const { get } = await mount(t, {
    snapshot: async () => ({ pending: { messageId: stagedMessageId } }),
    async resumeSend({ messageId }) {
      attempt = messageId;
      return { status: "relayAccepted", messageId: otherMessageId };
    }
  });
  get("RetrySend").fire("click");
  await waitFor(() => !get("RetrySend").disabled);
  assert.equal(attempt, stagedMessageId);
  assert.equal(get("DeliveryStatus").textContent, "Message publication could not be confirmed.");
});

test("Direct v5 attachment send rejects a relay receipt for another message", async (t) => {
  let expectedMessageId;
  const { get, pick } = await mount(t, {
    async enqueueAttachment({ messageId }) {
      expectedMessageId = messageId;
      return { status: "prepared", messageId };
    },
    async resumeSend({ messageId }) {
      assert.equal(messageId, expectedMessageId);
      return { status: "relayAccepted", messageId: otherMessageId };
    }
  });
  pick({ size: 1, arrayBuffer: async () => new Uint8Array([9]).buffer });
  get("SendAttachment").fire("click");
  await waitFor(() => !get("Send").disabled);
  assert.equal(get("DeliveryStatus").textContent, "Attachment publication could not be confirmed.");
});

test("Direct v5 permits staged attachment discard while route replacement blocks retry", async (t) => {
  let staging = pendingUpload();
  const { get } = await mount(t, {
    snapshot: async () => ({ attachmentUpload: staging, replacementRequired: true }),
    async cancelAttachmentUpload({ messageId }) {
      assert.equal(messageId, stagedMessageId);
      staging = undefined;
    }
  });
  assert.equal(get("RetryAttachment").disabled, true);
  assert.equal(get("CancelAttachment").disabled, false);

  get("CancelAttachment").fire("click");
  await waitFor(() => get("CancelAttachment").hidden);
  assert.equal(get("SendAttachment").disabled, true);
  assert.equal(get("DeliveryStatus").textContent, "Staged attachment discarded.");
});

test("Direct v5 clears bytes from a file read that completes after a lock", async (t) => {
  let enqueued = false;
  const { close, get, pick } = await mount(t, {
    async enqueueAttachment() { enqueued = true; }
  });
  const fileRead = deferred();
  let readStarted = false;
  pick({
    size: 3,
    arrayBuffer() {
      readStarted = true;
      return fileRead.promise;
    }
  });
  get("SendAttachment").fire("click");
  await waitFor(() => readStarted);
  close();
  const bytes = new Uint8Array([1, 2, 3]);
  fileRead.resolve(bytes.buffer);
  await waitFor(() => bytes.every((byte) => byte === 0));
  assert.equal(enqueued, false);
  assert.equal(get("AttachmentFile").files.length, 0);
  assert.equal(get("DeliveryStatus").textContent, "");
  assert.equal(get("Messaging").hidden, true);
});

test("Direct v5 does not publish an attachment prepared after a lock", async (t) => {
  const upload = deferred();
  let sourceBytes;
  let stagedId;
  let published = false;
  const { close, get, pick } = await mount(t, {
    enqueueAttachment({ bytes, messageId }) {
      sourceBytes = bytes;
      stagedId = messageId;
      return upload.promise;
    },
    async resumeSend() { published = true; }
  });
  pick({ size: 1, arrayBuffer: async () => new Uint8Array([9]).buffer });
  get("SendAttachment").fire("click");
  await waitFor(() => sourceBytes);
  assert.equal(sourceBytes[0], 9);
  close();
  upload.resolve({ status: "prepared", messageId: stagedId });
  await waitFor(() => sourceBytes[0] === 0);
  assert.equal(published, false);
  assert.equal(get("DeliveryStatus").textContent, "");
});

test("Direct v5 routes a verified incoming attachment through the desktop save handler", async (t) => {
  const bytes = new Uint8Array([50, 60]);
  const sha384 = new Uint8Array(48).fill(7);
  const desktopExport = globalThis.__noctweaveDesktopExportAttachment;
  globalThis.__noctweaveDesktopExportAttachment = async (request) => {
    assert.equal(request.bytes, bytes);
    assert.equal(request.mimeType, "application/octet-stream");
    assert.equal(request.sha384, sha384);
    return { saved: true, fileName: "attachment.bin" };
  };
  t.after(() => { globalThis.__noctweaveDesktopExportAttachment = desktopExport; });
  const { get } = await mount(t, {
    snapshot: async () => ({ inbox: [{ counter: 9, kind: "attachment", attachment: { byteCount: bytes.length } }] }),
    async fetchAttachment({ counter }) {
      assert.equal(counter, 9);
      return { attachment: { sha384 }, bytes };
    }
  });
  const [download] = get("Messages").children;
  assert.equal(download.textContent, "Download attachment (2 bytes)");
  assert.equal(get("DeliveryStatus").textContent, "");
  get("Messages").fire("click", download);
  await waitFor(() => bytes[0] === 0);
  assert.equal(get("DeliveryStatus").textContent, "Attachment saved as attachment.bin.");
});

function pendingUpload() {
  return { messageId: stagedMessageId, uploadedChunks: 1, chunkCount: 2, expiresAt: 1_900_000_000 };
}

async function mount(t, facade = {}) {
  const elements = new Map(Array.from(html.matchAll(/\bid="(directV5[^"]+)"/g), ([, id]) => [id, new Element()]));
  const get = (id) => elements.get(`directV5${id}`);
  const document = {
    hidden: false,
    getElementById(id) { return elements.get(id); },
    createElement() { return new Element(); }
  };
  get("Relationships").value = relationshipId;
  const delivery = {
    snapshot: async () => ({}),
    enqueueAttachment: () => assert.fail("Unexpected attachment enqueue"),
    resumeSend: () => assert.fail("Unexpected message publication"),
    ...facade
  };
  const { close } = mountDirectV5Browser({
    document,
    makeRelayClient: (endpoint) => endpoint,
    vault: {
      listDirectV5Relationships: async () => [{ relationshipId, relayEndpoint: "https://example.invalid" }],
      openDirectV5Messaging: async () => delivery
    }
  });
  t.after(close);
  await waitFor(() => !get("Relationships").disabled);
  return {
    get, close,
    pick(file) {
      const input = get("AttachmentFile");
      input.value = "selected";
      input.files = [file];
      input.fire("change");
    }
  };
}

class Element {
  #value = "";
  #events = new Map();

  constructor() {
    this.files = [];
    this.textContent = "";
    this.dataset = {};
    this.children = [];
  }

  get value() { return this.#value; }
  set value(value) {
    this.#value = value;
    if (!value) this.files = [];
  }

  addEventListener(type, handler, { signal }) { this.#events.set(type, { handler, signal }); }

  fire(type, target = this) {
    assert.ok(!this.disabled);
    const { handler, signal } = this.#events.get(type);
    if (!signal.aborted) handler({ target });
  }

  replaceChildren(...children) { this.children = children; }
}

function deferred() {
  let resolve;
  const promise = new Promise((settle) => { resolve = settle; });
  return { promise, resolve };
}

async function waitFor(predicate) {
  for (let attempt = 0; attempt < 30; attempt += 1) {
    if (predicate()) return;
    await nextTurn();
  }
  assert.fail("Timed out awaiting the Direct v5 DOM state");
}
