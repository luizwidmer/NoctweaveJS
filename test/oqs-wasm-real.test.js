import assert from "node:assert/strict";
import { existsSync } from "node:fs";
import test from "node:test";
import { NoctweaveOQSWasmAdapter } from "../src/index.js";

const wasmModulePath = new URL("../wasm/dist/noctweave_oqs.js", import.meta.url);
const hasBuiltWasm = existsSync(wasmModulePath);

test("built liboqs wasm module performs ML-KEM and ML-DSA operations", { skip: !hasBuiltWasm }, async () => {
  const oqsFactory = (await import(wasmModulePath)).default;
  const adapter = await NoctweaveOQSWasmAdapter.fromFactory(oqsFactory);

  const profile = adapter.profile();
  assert.equal(profile.kem.algorithm, "ML-KEM-768");
  assert.equal(profile.signature.algorithm, "ML-DSA-65");

  const result = adapter.selfTest();
  assert.equal(result.kemSharedSecretsMatch, true);
  assert.equal(result.signatureVerified, true);
});

test("built liboqs wasm module supports an explicitly selected ML-KEM-1024 and ML-DSA-87 profile", { skip: !hasBuiltWasm }, async () => {
  const oqsFactory = (await import(wasmModulePath)).default;
  const profileName = "ML-KEM-1024/ML-DSA-87";
  const adapter = await NoctweaveOQSWasmAdapter.fromFactoryForProfile(oqsFactory, profileName);

  assert.equal(adapter.profile().kem.algorithm, "ML-KEM-1024");
  assert.equal(adapter.profile().signature.algorithm, "ML-DSA-87");
  assert.deepEqual(adapter.selfTest(), { kemSharedSecretsMatch: true, signatureVerified: true });
  assert.throws(() => adapter.encapsulate(new Uint8Array(1184)), /publicKey must be 1568 bytes/);
  assert.throws(() => adapter.sign(new Uint8Array(), new Uint8Array(4032)), /secretKey must be 4896 bytes/);

  await assert.rejects(
    NoctweaveOQSWasmAdapter.fromFactory(() => adapter.module),
    /liboqs WASM initialization failed/
  );
  const defaultAdapter = await NoctweaveOQSWasmAdapter.fromFactory(oqsFactory);
  await assert.rejects(
    NoctweaveOQSWasmAdapter.fromFactoryForProfile(() => defaultAdapter.module, profileName),
    /liboqs WASM initialization failed/
  );
});
