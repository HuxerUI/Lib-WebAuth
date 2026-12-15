import fs from "node:fs";
import { pathToFileURL } from "node:url";

const modulePath = process.argv[2];
if (!modulePath) {
  console.error("Usage: node web_test_runner.mjs <path-to-emscripten-module.js>");
  process.exit(2);
}

process.on("uncaughtException", (err) => {
  if (err && err.name === "ExitStatus" && typeof err.status === "number") {
    process.exit(err.status);
  }
  console.error(err);
  process.exit(1);
});

const wasmPath = modulePath.replace(/\.js$/, ".wasm");
const wasmBinary = fs.readFileSync(wasmPath);

const imported = await import(pathToFileURL(modulePath).href);
const createModule = imported.default;
if (typeof createModule !== "function") {
  console.error("Emscripten module did not export a default factory function");
  process.exit(2);
}

await createModule({ wasmBinary });
