/**
 * @param {{
 *   reserveRelayFetch: (input: Record<never, never>) => Promise<import('../rpc.js').DesktopRelayRequestScope>,
 *   relayFetch: (input: import('../rpc.js').DesktopRelayRequestScope & {request: import('../rpc.js').DesktopRelayRequest}) => Promise<import('../rpc.js').DesktopRelayResponse>,
 *   cancelRelayFetch: (scope: import('../rpc.js').DesktopRelayRequestScope) => unknown
 * }} rpc
 */
export function createDesktopRelayFetch(rpc) {
  /** @param {import('../rpc.js').DesktopRelayRequest} request @param {AbortSignal | null} [signal] */
  return async (request, signal) => {
    signal?.throwIfAborted();
    let requestID;
    let onAbort;
    const cancel = () => {
      if (requestID === undefined) return;
      const scope = { requestID };
      requestID = undefined;
      // A dropped bridge is handled by the host's window-close cleanup and expiry.
      void Promise.resolve().then(() => rpc.cancelRelayFetch(scope)).catch(() => {});
    };
    const aborted = signal && new Promise((_, reject) => {
      onAbort = () => {
        cancel();
        reject(signal.reason);
      };
      signal.addEventListener("abort", onAbort, { once: true });
    });
    const pending = (async () => {
      try {
        // Wait for the reservation before dispatching either fetch or cancel over the bridge.
        ({ requestID } = await rpc.reserveRelayFetch({}));
        signal?.throwIfAborted();
        return await rpc.relayFetch({ requestID, request });
      } catch (error) {
        cancel();
        throw error;
      } finally {
        requestID = undefined;
      }
    })();
    try {
      const response = aborted ? await Promise.race([pending, aborted]) : await pending;
      signal?.throwIfAborted();
      return new Response(response.body, {
        status: response.status,
        headers: {
          "content-type": response.contentType,
          "cache-control": "no-store",
          "x-content-type-options": "nosniff"
        }
      });
    } finally {
      if (onAbort) signal.removeEventListener("abort", onAbort);
    }
  };
}
