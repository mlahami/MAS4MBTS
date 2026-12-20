# MAS4MBTS

Prototype for knowledge-guided threat modeling of ERC smart contracts (Phase 1 of an agent-assisted Model-Based Security Testing workflow).

Given a Solidity contract, the agent produces an instance of the ERC Threat Metamodel (ETM): actors, trust levels, assets, entry points, threats, vulnerabilities, countermeasures, security properties, test objectives, and the 15 relations between them. Every threat is assessed per entry point as `exposed`, `mitigated` or `undetermined`, with code evidence (file and line) and knowledge base citations.

A model declares every ERC standard the contract implements, in `ercStandards` (most specific first, e.g. `["ERC-4626", "ERC-20"]` for a vault), each with a `defines` relation to the contract. Standards that these specifications require (their `requires` field, e.g. ERC-2612 for ERC-4626) are only used to select threat patterns: they are listed in `generation.consideredStandards`, not in `ercStandards`. Models of the former format, with a single `ercStandard` object, are still accepted by the checker.

## Pipeline

```text
Solidity source
  -> solc AST analysis (inheritance resolved, modifiers and internal calls inlined)
  -> code signals per entry point (authorization, allowance use, external calls, state roles...)
  -> knowledge base threat patterns (applicability + exposed/mitigated conditions + cited sources)
  -> ETM instance
  -> schema validation + 23 well-formedness and grounding constraints (src/mas4mbts/schemas/etm_constraints.ocl)
```

The generator contains no security knowledge: removing a pattern from the knowledge base removes the corresponding threat. State variables are bound to security roles (balances, allowances, ownership...) through the standard getters, independently of their names.

Two independent generation modes exist:

| Mode | Description |
|---|---|
| `knowledge` | Deterministic instantiation of the knowledge base patterns on the code signals. |
| `llm` | LLM generation, in four ablation variants: `llm`, `llm+rag`, `llm+etm`, `llm+etm+rag`. Every variant receives the same contract information as the knowledge mode: the flattened source (imports included) and the AST context (entry points with their reads, writes, events and signals, state roles, contract signals). It never receives the output of the knowledge mode, and threat patterns reach it only through retrieved passages (`+rag`). Invalid ETM answers go through a repair loop and are reported, never silently completed. |

## Requirements

- Python 3.10, `pip install -r requirements.txt`
- Node.js and `npm install` (solc-js and OpenZeppelin Contracts v5, used to compile the contracts)

Contracts that need another compiler version can be analyzed with `--soljson path/to/soljson.js`. If compilation fails, a regular-expression fallback is used and the model is marked `regex-fallback`: threats are then only `undetermined`.

## Usage

```powershell
python -m src.mas4mbts.agents.erc_threat_model_agent `
  --solidity examples/phase1_test_suite/contracts/SimpleERC20Token.sol `
  --output outputs/erc20.threat_model.json `
  --report-output outputs/erc20.report.json
```

LLM mode (needs `GROQ_API_KEY` in `.env`; sends the flattened contract source to the provider):

```powershell
python -m src.mas4mbts.agents.erc_threat_model_agent --solidity <file.sol> --mode llm --variant llm+etm+rag --output <out.json> --state-output <state.json>
```

Each call records its prompt, completion and reasoning tokens, its latency and its finish reason. Each run also records its totals and an estimated cost, computed from `GROQ_PRICE_INPUT_PER_M` and `GROQ_PRICE_OUTPUT_PER_M` (USD per million tokens, see `.env.example`). Without these prices, the cost is `null`.

Rate limiting (429) is retried after the `retry-after` delay. A 413 response stops the run as a configuration error.

`python -m tools.run_llm_smoke` runs the four variants once on the example suite (`--dry-run` only estimates the prompt sizes).

Check an existing model:

```powershell
python -m src.mas4mbts.agents.etm_consistency_checker --model <model.json> --context <context.json>
```

Regenerate the example suite and run the tests:

```powershell
python -m tools.run_phase1_suite
python -m unittest tests.test_phase1
```

## Knowledge base

```powershell
python -m src.mas4mbts.knowledge.build_knowledge_base
```

The build is offline: it normalizes the raw snapshot stored in `knowledge_base/raw/` (ERC specifications, SWC, OWASP SCWE and Top 10) and the curated seeds in `knowledge_base/seeds/`, then builds `knowledge_base/index/`. Paths stored in the index are repository-relative.

| Layer | Content |
|---|---|
| ERC standards | 600 ERC records (the raw snapshot also contains EIP-1, the EIP process document, which is not indexed); Security Considerations indexed separately for 509 of them, Specification for ERC-20, ERC-721, ERC-1155 and ERC-4626 |
| Vulnerabilities | SWC (37), OWASP SCWE and Top 10 (166), curated (4) |
| Threat patterns | 47 patterns (17 applicable to any contract, 30 specific to one or more ERC standards), each citing SWC/SCWE records and, when relevant, a verbatim quote of the ERC specification |
| ETM vocabulary | Actors, trust levels and common assets (`seeds/etm/`); used to build models, not indexed |
| Index | 1,367 documents (600 ERC records, 509 Security Considerations, 4 Specifications, 207 vulnerabilities, 47 threat patterns), split into 1,840 chunks |

Records that no agent uses are kept out of the index. `knowledge_base/archive/` keeps the former auxiliary records (MITRE ATT&CK, NIST SP 800-53, CVSS, DREAD) for future use; they are not ingested.

Quotes are checked verbatim against the indexed sources, and every CWE, SWC and OWASP identifier of a pattern must occur in a cited record (`tests/test_phase1.py`).

Hybrid retrieval combines BM25 and dense embeddings with reciprocal-rank fusion:

```powershell
python -m src.mas4mbts.knowledge.hybrid_retriever "ERC-20 approve allowance race condition" --erc ERC-20 -k 5 --strategy hybrid
```

The dense backend is `fastembed` (`BAAI/bge-small-en-v1.5`, local ONNX model, downloaded once and cached under `outputs/cache/`). `MAS4MBTS_EMBEDDINGS=hash` selects a lexical feature-hashing baseline. The first fastembed indexing of the 1,840 chunks takes several minutes on CPU.

## Limits

The code analysis is a heuristic: it is path-insensitive apart from constant zero addresses and booleans, and it does not model storage written through inline assembly. A `mitigated` status means that the protective pattern was recognized in the code, not that it is proven correct. Patterns whose outcome cannot be decided statically (rounding, slippage, oracle use...) are always `undetermined`.

## Project layout

```text
src/mas4mbts/agents/      analysis (solidity_walker, solidity_ast_analyzer), generation (etm_builder, threat_patterns, llm_threat_model_generator), validation (etm_consistency_checker), CLI (erc_threat_model_agent)
src/mas4mbts/knowledge/   collection, normalization, indexing, retrieval
src/mas4mbts/schemas/     ETM JSON Schema, ETM constraints (OCL), knowledge record schemas
knowledge_base/           raw snapshot, seeds, processed records, index
examples/phase1_test_suite/  contracts, contexts, threat models, validation reports
tools/                    solc wrapper, suite runner
tests/                    unit, mutation and constraint tests
```
