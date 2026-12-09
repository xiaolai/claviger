import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { runInNewContext } from "node:vm";

const digest = "0123456789abcdefabcd";
const wasm = new Uint8Array([0, 97, 115, 109, 1, 0, 0, 0]).buffer;

function makeLoader(patchName, root, publicPath = "/", responseUrl) {
  const patch = readFileSync(new URL(`../../extensions/legacy-bitwarden/${patchName}`, import.meta.url), "utf8");
  const wasmPatch = patch.split("+++ b/apps/browser/webpack/claviger-safari-wasm.js\n")[1];
  assert.ok(wasmPatch, "Safari patch adds a packaged SDK loader");
  const source = wasmPatch.split("\ndiff --git ")[0].split("\n")
    .filter((line) => line.startsWith("+")).map((line) => line.slice(1)).join("\n");

  const webpack = {
    RuntimeModule: class {},
    RuntimeGlobals: { instantiateWasm: "runtime.load", publicPath: "runtime.publicPath" },
  };
  const requested = [];
  const runtime = { publicPath };
  const context = {
    ArrayBuffer,
    chrome: { runtime: { getURL: () => root } },
    module: {},
    require: (name) => {
      assert.equal(name, "webpack");
      return webpack;
    },
    runtime,
    URL,
    XMLHttpRequest: class {
      open(method, url) {
        assert.equal(method, "GET");
        requested.push(url);
        this.responseURL = responseUrl ?? url;
      }

      send() {
        this.status = 200;
        this.response = wasm;
        this.onload();
      }
    },
  };
  runInNewContext(source, context);
  const runtimeRequirementInTree = {
    for: () => ({
      tap: (_name, callback) => callback({}, new Set(), {
        chunkGraph: { hasModuleInGraph: () => true },
      }),
    }),
  };
  const compilation = {
    outputOptions: { webassemblyModuleFilename: "[modulehash].module.wasm" },
    getPath: () => 'moduleHash + ".module.wasm"',
    hooks: { runtimeRequirementInTree },
    addRuntimeModule: (chunk, module) => {
      Object.assign(module, { compilation, chunk });
      runInNewContext(module.generate(), context);
    },
  };
  new context.module.exports().apply({
    hooks: { thisCompilation: { tap: (_name, callback) => callback(compilation) } },
  });
  return { load: (hash = digest) => runtime.load({}, 1, hash, {}), requested };
}

for (const patch of ["safari.patch", "safari-writer.patch"]) {
  test(`${patch} loads packaged SDK bytes in stock Safari and WebKit hosts`, async () => {
    for (const scheme of ["safari-web-extension", "webkit-extension"]) {
      const root = `${scheme}://current-extension/`;
      const loader = makeLoader(patch, root);
      await loader.load();
      assert.deepEqual(loader.requested, [`${root}${digest}.module.wasm`]);
    }
  });

  test(`${patch} refuses nonlocal SDK paths and changed response URLs`, async () => {
    const root = "safari-web-extension://current-extension/";
    for (const publicPath of [
      "https://example.invalid/",
      "webkit-extension://current-extension/",
      "safari-web-extension://other-extension/",
      "/other/",
    ]) {
      const loader = makeLoader(patch, root, publicPath);
      await assert.rejects(loader.load(), /requires packaged WASM/);
      assert.deepEqual(loader.requested, []);
    }
    const badScheme = makeLoader(patch, "https://example.invalid/");
    await assert.rejects(badScheme.load(), /requires packaged WASM/);
    const badName = makeLoader(patch, root);
    await assert.rejects(badName.load("not-a-digest"), /requires packaged WASM/);
    const redirected = makeLoader(patch, root, "/", `${root}unexpected.module.wasm`);
    await assert.rejects(redirected.load(), /could not read the packaged Safari SDK/);
  });
}
