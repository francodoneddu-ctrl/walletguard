// Ricompila i bytecode runtime di proxy_runtime.json (prima del riempimento
// delle immutable). Uso, in questa cartella:
//   npm install solc@0.8.28 @openzeppelin/contracts@5.1.0 && node proxy_fixtures_build.mjs
// Il riempimento delle immutable con indirizzi segnaposto e descritto in
// proxy_runtime.json ("_nota").
import fs from "node:fs";
import { createRequire } from "node:module";
const require = createRequire(import.meta.url);
const solc = require("solc");
const read = (p) => fs.readFileSync(p.startsWith("@") ? "node_modules/" + p : p, "utf8");
const input = { language: "Solidity",
  sources: { "proxy_fixtures.sol": { content: read("proxy_fixtures.sol") } },
  settings: { evmVersion: "prague", optimizer: { enabled: true, runs: 200 },
    metadata: { appendCBOR: false },
    outputSelection: { "*": { "*": ["evm.deployedBytecode.object", "evm.deployedBytecode.immutableReferences"] } } } };
const out = JSON.parse(solc.compile(JSON.stringify(input), { import: (p) => { try { return { contents: read(p) }; } catch (e) { return { error: "nf " + p }; } } }));
const errs = (out.errors || []).filter((e) => e.severity === "error"); if (errs.length) { console.error(errs); process.exit(1); }
const res = { solc: solc.version() };
for (const [file, cs] of Object.entries(out.contracts))
  for (const [name, c] of Object.entries(cs))
    if (["ERC1967Proxy","BeaconProxy","TransparentUpgradeableProxy","UpgradeableBeacon","ImplFissa","ImplUUPS","DelegatoDiretto"].includes(name))
      res[name] = { code: "0x" + c.evm.deployedBytecode.object, immutables: c.evm.deployedBytecode.immutableReferences };
fs.writeFileSync("proxy_compilato_grezzo.json", JSON.stringify(res, null, 1));
for (const k of Object.keys(res)) if (k !== "solc") console.log(k, res[k].code.length/2-1, JSON.stringify(res[k].immutables));
console.log(res.solc);
