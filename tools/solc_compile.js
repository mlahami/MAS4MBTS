// Compile a Solidity contract and print AST + ABI as JSON on stdout.
// Usage: node tools/solc_compile.js <file.sol | input.json> [soljson.js]
// A .json input holds a multi-file contract as published by verifiers:
//   { "entry": "<source unit name>", "sources": { "<name>": { "content": "..." } }, "remappings": [...] }
const fs = require('fs');
const path = require('path');
const ROOT = path.resolve(__dirname, '..');
let solc = require(path.join(ROOT, 'node_modules', 'solc'));
const [, , file, soljson] = process.argv;
if (soljson) solc = solc.setupMethods(require(path.resolve(soljson)));

const selection = { outputSelection: { '*': { '*': ['abi'], '': ['ast'] } } };
let entryName;
let contents;
let input;
let findImport;

if (file.endsWith('.json')) {
  const bundle = JSON.parse(fs.readFileSync(file, 'utf8'));
  entryName = bundle.entry;
  contents = {};
  for (const [name, source] of Object.entries(bundle.sources)) contents[name] = source.content;
  input = {
    language: 'Solidity',
    sources: bundle.sources,
    settings: { ...selection, remappings: bundle.remappings || [] },
  };
  if (bundle.evmVersion) input.settings.evmVersion = bundle.evmVersion;
  // Every file of a verified contract is in the bundle; a missing import is an error.
  findImport = (name) => ({ error: 'File not found in the bundle: ' + name });
} else {
  const entry = path.resolve(file);
  const baseDir = path.dirname(entry);
  entryName = path.basename(entry);
  contents = { [entryName]: fs.readFileSync(entry, 'utf8') };
  input = { language: 'Solidity', sources: { [entryName]: { content: contents[entryName] } }, settings: selection };
  findImport = (name) => {
    for (const candidate of [path.join(baseDir, name), path.join(ROOT, 'node_modules', name)]) {
      if (fs.existsSync(candidate) && fs.statSync(candidate).isFile()) {
        contents[name] = fs.readFileSync(candidate, 'utf8');
        return { contents: contents[name] };
      }
    }
    return { error: 'File not found: ' + name };
  };
}

const output = JSON.parse(solc.compile(JSON.stringify(input), { import: findImport }));
const errors = (output.errors || []).filter((e) => e.severity === 'error').map((e) => e.formattedMessage);
process.stdout.write(JSON.stringify({
  entry: entryName,
  solcVersion: solc.version(),
  errors,
  contracts: errors.length ? {} : output.contracts,
  sources: errors.length ? {} : output.sources,
  contents,
}));
