// Compile one Solidity file and print AST + ABI as JSON on stdout.
// Usage: node tools/solc_compile.js <file.sol> [soljson.js]
const fs = require('fs');
const path = require('path');
const ROOT = path.resolve(__dirname, '..');
let solc = require(path.join(ROOT, 'node_modules', 'solc'));
const [, , file, soljson] = process.argv;
if (soljson) solc = solc.setupMethods(require(path.resolve(soljson)));

const entry = path.resolve(file);
const entryName = path.basename(entry);
const baseDir = path.dirname(entry);
const contents = { [entryName]: fs.readFileSync(entry, 'utf8') };

function findImport(name) {
  for (const candidate of [path.join(baseDir, name), path.join(ROOT, 'node_modules', name)]) {
    if (fs.existsSync(candidate) && fs.statSync(candidate).isFile()) {
      contents[name] = fs.readFileSync(candidate, 'utf8');
      return { contents: contents[name] };
    }
  }
  return { error: 'File not found: ' + name };
}

const input = {
  language: 'Solidity',
  sources: { [entryName]: { content: contents[entryName] } },
  settings: { outputSelection: { '*': { '*': ['abi'], '': ['ast'] } } },
};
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
