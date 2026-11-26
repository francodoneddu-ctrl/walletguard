// Ricompila MarkerDelegate.sol con solc-js (npm "solc@0.8.30"), evm "prague".
// Uso:  npm install solc@0.8.30   poi   node compila_delegato.mjs
// Scrive MarkerDelegate.json (abi + bytecode). Nessun accesso di rete.
import fs from "node:fs";
import { createRequire } from "node:module";
const require = createRequire(import.meta.url);
const solc = require("solc");

const source = fs.readFileSync(new URL("./MarkerDelegate.sol", import.meta.url), "utf8");
const input = {
  language: "Solidity",
  sources: { "MarkerDelegate.sol": { content: source } },
  settings: {
    evmVersion: "prague",
    optimizer: { enabled: true, runs: 200 },
    // niente metadati CBOR in coda: il bytecode contiene solo codice eseguibile
    metadata: { appendCBOR: false },
    outputSelection: { "*": { "*": ["abi", "evm.bytecode.object"] } },
  },
};
const out = JSON.parse(solc.compile(JSON.stringify(input)));
const errors = (out.errors || []).filter((e) => e.severity === "error");
if (errors.length) { console.error(errors); process.exit(1); }
const c = out.contracts["MarkerDelegate.sol"].MarkerDelegate;
const artifact = {
  contract: "MarkerDelegate",
  solc: solc.version(),
  evmVersion: "prague",
  abi: c.abi,
  bytecode: "0x" + c.evm.bytecode.object,
};
fs.writeFileSync(new URL("./MarkerDelegate.json", import.meta.url), JSON.stringify(artifact, null, 2) + "\n");
console.log("OK", artifact.solc, "bytecode bytes:", c.evm.bytecode.object.length / 2);
