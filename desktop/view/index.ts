import type { SecurityKeyRequest, SecurityKeyResult } from "../bun/security-key-host.js";
import Electrobun, { Electroview } from "electrobun/view";
import type {
  DesktopAttachmentExportDigest,
  DesktopRelayRequest,
  NoctweaveDesktopRPC
} from "../rpc.js";
import { createDesktopRelayFetch } from "./relay-fetch.js";
import { installDesktopRelationshipStateAnchorFactory } from "./relationship-state-anchor.js";

document.documentElement.dataset.runtime = "desktop";

// The companion page depends on the browser client's local server and is not
// bundled into the desktop host. Keep the shortcut explicit about availability.
const groupsShortcut = document.querySelector<HTMLAnchorElement>(".groupsShortcut");
if (groupsShortcut) {
  const groupsAvailability = document.createElement("button");
  groupsAvailability.className = groupsShortcut.className;
  groupsAvailability.textContent = "Groups";
  groupsAvailability.disabled = true;
  groupsAvailability.title = "Groups are available in the browser companion.";
  groupsAvailability.setAttribute("aria-label", "Groups: available in the browser companion");
  groupsShortcut.replaceWith(groupsAvailability);
}

declare global {
  var __noctweaveDesktopSecurityKeys: {
    available: boolean; rpID: string; origin: string; continuousPresence: boolean;
    presence: () => Promise<{ present: boolean; credentialID: string | null }>;
    releasePresence: () => Promise<{ released: boolean }>;
    request: (request: SecurityKeyRequest) => Promise<SecurityKeyResult>;
    cancel: () => Promise<{ cancelled: boolean }>;
  } | undefined;
  var __noctweaveDesktopRelayFetch: ((request: DesktopRelayRequest, signal?: AbortSignal | null) => Promise<Response>) | undefined;
  var __noctweaveDesktopWasmBinary: Uint8Array | undefined;
  var __noctweaveDesktopExportAttachment: ((request: {
    bytes: Uint8Array;
    mimeType: string;
    signal?: AbortSignal;
  } & DesktopAttachmentExportDigest) => Promise<{ saved: boolean; fileName: string | null; byteCount: number }>) | undefined;
}

const desktopRPC = Electroview.defineRPC<NoctweaveDesktopRPC>({
  maxRequestTime: 120_000,
  handlers: {
    requests: {},
    messages: {}
  }
});

const desktop = new Electrobun.Electroview({ rpc: desktopRPC });

await installDesktopRelationshipStateAnchorFactory({
  requests: desktop.rpc!.request
});

globalThis.__noctweaveDesktopWasmBinary = decodeBase64(
  await desktop.rpc!.request.loadPostQuantumWasm({})
);
globalThis.__noctweaveDesktopRelayFetch = createDesktopRelayFetch({
  reserveRelayFetch: desktop.rpc!.request.reserveRelayFetch,
  relayFetch: desktop.rpc!.request.relayFetch,
  cancelRelayFetch: desktop.rpc!.send.cancelRelayFetch
});
globalThis.__noctweaveDesktopExportAttachment = async ({ bytes, mimeType, sha256, sha384, signal }) => {
  if (!(bytes instanceof Uint8Array) || bytes.byteLength === 0) {
    throw new TypeError("Desktop attachment export bytes are invalid.");
  }
  signal?.throwIfAborted();
  const authorization = await desktop.rpc!.request.authorizeAttachmentExport({
    mimeType,
    byteCount: bytes.byteLength,
    ...(sha384 === undefined ? { sha256 } : { sha384 })
  });
  signal?.throwIfAborted();
  if (authorization.token === null) {
    return Object.freeze({ saved: false, fileName: null, byteCount: bytes.byteLength });
  }
  return desktop.rpc!.request.writeAttachmentExport({
    token: authorization.token,
    bytesBase64: encodeBase64(bytes)
  });
};

globalThis.__noctweaveDesktopSecurityKeys = Object.freeze({
  ...await desktop.rpc!.request.securityKeyCapability({}),
  presence: () => desktop.rpc!.request.securityKeyPresence({}),
  attachments: () => desktop.rpc!.request.securityKeyAttachments({}),
  stopAttachments: () => desktop.rpc!.request.stopSecurityKeyAttachments({}),
  releasePresence: () => desktop.rpc!.request.releaseSecurityKeyPresence({}),
  request: (request: SecurityKeyRequest) => desktop.rpc!.request.securityKeyRequest(request),
  cancel: () => desktop.rpc!.request.cancelSecurityKeyRequest({})
});

await import("../../client/app.js");

function decodeBase64(value: string): Uint8Array {
  const binary = atob(value);
  const bytes = new Uint8Array(binary.length);
  for (let index = 0; index < binary.length; index++) {
    bytes[index] = binary.charCodeAt(index);
  }
  return bytes;
}

function encodeBase64(bytes: Uint8Array) {
  let binary = "";
  const chunkSize = 0x8000;
  for (let offset = 0; offset < bytes.byteLength; offset += chunkSize) {
    binary += String.fromCharCode(...bytes.subarray(offset, offset + chunkSize));
  }
  return btoa(binary);
}
