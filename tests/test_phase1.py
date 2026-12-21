"""Phase 1 tests. Run with: python -m unittest discover -s tests"""

from __future__ import annotations

import copy
import json
import re
import tempfile
import unittest
from functools import lru_cache
from pathlib import Path
from types import SimpleNamespace
from typing import Any

from src.mas4mbts.agents.contract_analyzer import analyze_contract_file, infer_erc_standards
from src.mas4mbts.agents.erc_threat_model_agent import run_agent
from src.mas4mbts.agents.etm_consistency_checker import build_report, normalize_model, quote_is_verbatim
from src.mas4mbts.agents.llm_threat_model_generator import (
    VARIANTS,
    LLMConfigurationError,
    LLMRateLimitError,
    build_messages,
    estimate_cost,
    generate_llm_threat_model,
)
from src.mas4mbts.agents.threat_patterns import check_pattern_vocabulary, load_patterns, load_vocabulary
from src.mas4mbts.knowledge.hybrid_retriever import load_documents, retrieve
from src.mas4mbts.knowledge.paths import PROJECT_ROOT
from src.mas4mbts.utils.json_io import read_json

CONTRACTS = PROJECT_ROOT / "examples" / "phase1_test_suite" / "contracts"
NAMES = {"SimpleERC20Token": 13, "CollectibleNFT": 19, "GameItems1155": 12, "TokenizedVault4626": 28}

HEADER = "// SPDX-License-Identifier: MIT\npragma solidity ^0.8.20;\n"


@lru_cache(maxsize=None)
def analyze_source(source: str) -> str:
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "Target.sol"
        path.write_text(source, encoding="utf-8")
        return json.dumps(analyze_contract_file(path))


def context_of(source: str) -> dict[str, Any]:
    context = json.loads(analyze_source(source))
    assert context["analysisMethod"] == "solc-ast", context.get("analysisWarnings")
    return context


def source_of(name: str) -> str:
    return (CONTRACTS / f"{name}.sol").read_text(encoding="utf-8")


def mutate(name: str, *replacements: tuple[str, str]) -> str:
    source = source_of(name)
    for old, new in replacements:
        if old not in source:
            raise AssertionError(f"Mutation target not found: {old}")
        source = source.replace(old, new)
    return source


def statuses(source: str) -> dict[str, dict[str, str]]:
    """pattern id -> {entry point name: status}"""
    model = run_agent(context_of(source))["model"]
    return {t["patternId"]: {a["entryPoint"]: a["status"] for a in t["assessments"]} for t in model["threats"]}


class KnowledgeBaseTest(unittest.TestCase):
    def test_patterns_are_grounded(self) -> None:
        from jsonschema import Draft202012Validator

        validator = Draft202012Validator(read_json(PROJECT_ROOT / "src/mas4mbts/schemas/threat_pattern_schema.json"))
        documents = load_documents()
        actors = {actor["key"] for actor in load_vocabulary()["actors"]}
        for pattern in load_patterns():
            with self.subTest(pattern["id"]):
                self.assertEqual([e.message for e in validator.iter_errors(pattern)], [])
                self.assertEqual(check_pattern_vocabulary(pattern), [])
                self.assertIn(pattern["actor"], actors)
                cited = []
                for evidence in pattern["evidence"]:
                    self.assertIn(evidence["document"], documents)
                    if evidence.get("quote"):
                        self.assertTrue(quote_is_verbatim(evidence["document"], evidence["quote"]), evidence["quote"])
                    cited.append(documents[evidence["document"]])
                weaknesses = [d["metadata"] for d in cited if d["kind"] == "vulnerability"]
                self.assertIn(pattern["cwe"], {w["cwe"] for w in weaknesses})
                self.assertIn(pattern["owasp"], {w["owasp"] for w in weaknesses})
                if pattern["swc"] != "N/A":
                    self.assertIn(pattern["swc"], {w["swc"] for w in weaknesses})

    def test_index_is_portable_and_clean(self) -> None:
        for document in load_documents().values():
            self.assertFalse(Path(document["metadata"]["path"]).is_absolute())
            self.assertNotIn("no longer actively maintained", document["title"])

    def test_index_has_no_auxiliary_knowledge(self) -> None:
        # Auxiliary records (MITRE, NIST, CVSS, DREAD) are archived: no agent uses them.
        for name in ("documents.jsonl", "chunks.jsonl"):
            lines = (PROJECT_ROOT / "knowledge_base" / "index" / name).read_text(encoding="utf-8").splitlines()
            for record in map(json.loads, filter(None, lines)):
                self.assertNotEqual(record["kind"], "auxiliary", record["id"])
                self.assertFalse(record["id"].startswith("auxiliary:"), record["id"])

    def test_strategies_are_selectable(self) -> None:
        for strategy in ("hybrid", "sparse", "dense"):
            hits = retrieve("approve allowance race", erc="ERC-20", strategy=strategy, backend="hash")
            self.assertTrue(hits)
            self.assertTrue(hits[0]["retrieval"]["mode"].startswith(strategy))


class AnalyzerTest(unittest.TestCase):
    def test_all_abi_functions_are_extracted(self) -> None:
        for name, expected in NAMES.items():
            self.assertEqual(len(context_of(source_of(name))["functions"]), expected)

    def test_state_roles_do_not_depend_on_names(self) -> None:
        source = mutate("SimpleERC20Token", ("balances", "ledgerX"), ("allowances", "ledgerY"))
        roles = context_of(source)["stateRoles"]
        self.assertEqual((roles["ledgerX"], roles["ledgerY"]), ("balances", "allowances"))

    def test_vault_is_detected_as_most_specific_standard(self) -> None:
        self.assertEqual(context_of(source_of("TokenizedVault4626"))["ercStandard"], "ERC-4626")

    def test_suite_standards_are_detected_exactly(self) -> None:
        expected = {
            "SimpleERC20Token": ["ERC-20"],
            "CollectibleNFT": ["ERC-721", "ERC-165"],
            "GameItems1155": ["ERC-1155", "ERC-165"],
            "TokenizedVault4626": ["ERC-4626", "ERC-20"],
        }
        for name, standards in expected.items():
            with self.subTest(name):
                self.assertEqual(context_of(source_of(name))["ercStandards"], standards)

    def test_erc777_needs_its_own_functions(self) -> None:
        def detect(*names: str) -> list[str]:
            return infer_erc_standards("", [], [], [{"name": n} for n in names])

        erc20_views = ("name", "symbol", "decimals", "totalSupply", "balanceOf")
        self.assertNotIn("ERC-777", detect(*erc20_views))
        self.assertIn("ERC-777", detect(*erc20_views, "granularity", "authorizeOperator", "revokeOperator", "operatorSend"))

    def test_uncompilable_contract_falls_back(self) -> None:
        source = "pragma solidity ^0.4.24; contract Old { function mint(address to) public { } }"
        context = json.loads(analyze_source(source))
        self.assertEqual(context["analysisMethod"], "regex-fallback")
        self.assertTrue(context["analysisWarnings"])


class CompilerTest(unittest.TestCase):
    def test_pragma_constraints(self) -> None:
        from src.mas4mbts.agents.solc_versions import parse_version, satisfies

        version = parse_version("0.8.19")
        for pragma, expected in [
            ("^0.8.0", True), ("0.8.19", True), ("=0.8.19", True), (">=0.8.0 <0.9.0", True), ("~0.8.4", True),
            (">=0.6.0 <0.8.0 || ^0.8.10", True), ("0.8.20", False), ("^0.8.20", False), ("<0.8.19", False), ("^0.7.6", False),
        ]:
            self.assertEqual(satisfies(version, pragma), expected, pragma)

    def test_multi_file_bundle_with_remappings(self) -> None:
        bundle = {
            "entry": "src/Token.sol",
            "sources": {
                "src/Token.sol": {"content": HEADER + 'import "base/Base.sol";\ncontract Token is Base {\n'
                                  "    function bump() external { counter += 1; }\n}\n"},
                "lib/base/Base.sol": {"content": HEADER + "contract Base {\n    uint256 public counter;\n}\n"},
            },
            "remappings": ["base/=lib/base/"],
        }
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "bundle.json"
            path.write_text(json.dumps(bundle), encoding="utf-8")
            context = analyze_contract_file(path, "Token")
        self.assertEqual(context["analysisMethod"], "solc-ast", context.get("analysisWarnings"))
        self.assertEqual(context["sourceFile"], "src/Token.sol")
        self.assertIn("// File: lib/base/Base.sol", context["flattenedSource"])
        self.assertEqual({f["signature"] for f in context["functions"]}, {"bump()", "counter()"})

    def test_bundle_evm_version_reaches_the_compiler(self) -> None:
        # mcopy exists from cancun on: the verified EVM version decides whether the contract compiles.
        source = HEADER + ("contract Copier {\n    function copy() external pure {\n"
                           "        assembly { mcopy(0, 32, 32) }\n    }\n}\n")
        methods = {}
        for evm in ("shanghai", "cancun"):
            bundle = {"entry": "Copier.sol", "sources": {"Copier.sol": {"content": source}}, "evmVersion": evm}
            with tempfile.TemporaryDirectory() as directory:
                path = Path(directory) / "bundle.json"
                path.write_text(json.dumps(bundle), encoding="utf-8")
                methods[evm] = analyze_contract_file(path, "Copier")["analysisMethod"]
        self.assertEqual(methods, {"shanghai": "regex-fallback", "cancun": "solc-ast"})


class GenerationTest(unittest.TestCase):
    def test_suite_satisfies_all_constraints(self) -> None:
        for name in NAMES:
            with self.subTest(name):
                report = run_agent(context_of(source_of(name)))["report"]
                self.assertTrue(report["consistent"], report["violations"] or report["schemaErrors"])
                self.assertEqual(len(report["relationTypes"]), 15)

    def test_model_declares_the_detected_standards(self) -> None:
        # Standards required by a specification (ERC-2612 for ERC-4626) only select patterns.
        for name, expected in (("TokenizedVault4626", ["ERC-4626", "ERC-20"]), ("SimpleERC20Token", ["ERC-20"])):
            with self.subTest(name):
                model = run_agent(context_of(source_of(name)))["model"]
                self.assertEqual([s["name"] for s in model["ercStandards"]], expected)
                defines = sorted(r["from"] for r in model["relations"] if r["type"] == "defines" and r["to"] == "SC1")
                self.assertEqual(defines, sorted(s["id"] for s in model["ercStandards"]))

    def test_output_is_deterministic(self) -> None:
        context = context_of(source_of("TokenizedVault4626"))
        self.assertEqual(run_agent(context)["model"], run_agent(context)["model"])

    def test_threats_come_from_the_knowledge_base(self) -> None:
        context = context_of(source_of("SimpleERC20Token"))
        self.assertEqual(run_agent(context, patterns=[])["model"]["threats"], [])
        patterns = [p for p in load_patterns() if p["id"] != "TP-GEN-01"]
        remaining = {t["patternId"] for t in run_agent(context, patterns=patterns)["model"]["threats"]}
        self.assertNotIn("TP-GEN-01", remaining)
        self.assertIn("TP-ERC20-01", remaining)

    def test_standard_patterns_do_not_leak(self) -> None:
        self.assertFalse([p for p in statuses(source_of("CollectibleNFT")) if p.startswith(("TP-ERC20", "TP-MT", "TP-VLT"))])
        self.assertFalse([p for p in statuses(source_of("GameItems1155")) if p.startswith(("TP-ERC20", "TP-NFT", "TP-VLT"))])
        self.assertFalse([p for p in statuses(source_of("SimpleERC20Token")) if p.startswith(("TP-NFT", "TP-MT", "TP-VLT"))])

    def assert_mutation(self, original: str, mutant: str, pattern: str, entry: str, before: str, after: str) -> None:
        self.assertEqual(statuses(original).get(pattern, {}).get(entry), before, f"{pattern} {entry} before")
        self.assertEqual(statuses(mutant).get(pattern, {}).get(entry), after, f"{pattern} {entry} after")

    def test_injected_faults_change_the_model(self) -> None:
        erc20, nft, multi = (source_of(n) for n in ("SimpleERC20Token", "CollectibleNFT", "GameItems1155"))
        mint = "mint(address,uint256)"
        transfer_from = "transferFrom(address,address,uint256)"
        cases = [
            (erc20, mutate("SimpleERC20Token", ("uint256 amount) public onlyOwner", "uint256 amount) public")), "TP-GEN-01", mint, "mitigated", "exposed"),
            (erc20, mutate("SimpleERC20Token", ("allowances[from][msg.sender] -= amount;", "")), "TP-ERC20-02", transfer_from, "mitigated", "exposed"),
            (erc20, mutate("SimpleERC20Token", ("allowances[from][msg.sender] -= amount;", "require(allowances[from][msg.sender] >= amount);")), "TP-ERC20-03", transfer_from, "mitigated", "exposed"),
            (erc20, mutate("SimpleERC20Token", ("_totalSupply += amount;", "")), "TP-ERC20-04", mint, "undetermined", "exposed"),
            (erc20, mutate("SimpleERC20Token", ("emit Transfer(address(0), to, amount);", "")), "TP-TOK-02", mint, "mitigated", "exposed"),
            (erc20, mutate("SimpleERC20Token", ("emit Approval(msg.sender, spender, amount);", "")), "TP-TOK-03", "approve(address,uint256)", "mitigated", "exposed"),
            (erc20, mutate("SimpleERC20Token", ("_totalSupply += amount;", "require(_totalSupply + amount <= 1e27); _totalSupply += amount;")), "TP-ERC20-06", mint, "exposed", "mitigated"),
            (erc20, mutate("SimpleERC20Token", ("{\n        balances[msg.sender] -= amount;", "{\n        require(to != address(0));\n        balances[msg.sender] -= amount;")), "TP-TOK-01", "transfer(address,uint256)", "exposed", "mitigated"),
            (nft, mutate("CollectibleNFT", ("safeMint(address to) public onlyOwner", "safeMint(address to) public")), "TP-GEN-01", "safeMint(address)", "mitigated", "exposed"),
            (nft, mutate("CollectibleNFT", ("newBaseURI) public onlyOwner", "newBaseURI) public")), "TP-GEN-04", "setBaseURI(string)", "mitigated", "exposed"),
            (nft, mutate("CollectibleNFT", ("_safeMint(to, tokenId);", "_mint(to, tokenId);")), "TP-RCV-02", "safeMint(address)", "mitigated", "exposed"),
            (nft, mutate("CollectibleNFT", ("        nextTokenId = tokenId + 1;\n        _safeMint(to, tokenId);", "        _safeMint(to, tokenId);\n        nextTokenId = tokenId + 1;")), "TP-RCV-01", "safeMint(address)", "mitigated", "exposed"),
            (nft, mutate("CollectibleNFT", ("access/Ownable.sol", "access/Ownable2Step.sol"), ("ERC721, Ownable {", "ERC721, Ownable2Step {")), "TP-GEN-06", "transferOwnership(address)", "exposed", "mitigated"),
            (multi, mutate("GameItems1155", ("bytes memory data) public onlyOwner", "bytes memory data) public")), "TP-GEN-01", "mintBatch(address,uint256[],uint256[],bytes)", "mitigated", "exposed"),
        ]
        for original, mutant, pattern, entry, before, after in cases:
            with self.subTest(pattern=pattern, entry=entry, after=after):
                self.assert_mutation(original, mutant, pattern, entry, before, after)

    def test_authorization_idioms(self) -> None:
        template = HEADER + """
contract Token {{
    address public boss; mapping(address => bool) public minters; mapping(address => uint256) bal; uint256 total;
    mapping(address => mapping(address => uint256)) allow_;
    modifier old() {{ if (msg.sender == boss) _; }}
    modifier strict() {{ require(msg.sender == boss, "no"); _; }}
    modifier origin() {{ require(tx.origin == boss, "no"); _; }}
    modifier notContract() {{ require(msg.sender == tx.origin, "no"); _; }}
    function _auth(address who) internal view {{ if (!minters[who]) revert("no"); }}
    function totalSupply() external view returns (uint256) {{ return total; }}
    function balanceOf(address a) external view returns (uint256) {{ return bal[a]; }}
    function allowance(address a, address b) external view returns (uint256) {{ return allow_[a][b]; }}
    function transfer(address to, uint256 v) external returns (bool) {{ bal[msg.sender] -= v; bal[to] += v; return true; }}
    function approve(address s, uint256 v) external returns (bool) {{ allow_[msg.sender][s] = v; return true; }}
    function transferFrom(address f, address t, uint256 v) external returns (bool) {{ allow_[f][msg.sender] -= v; bal[f] -= v; bal[t] += v; return true; }}
    {mint}
}}"""
        body = "{ %s bal[to] += v; total += v; }"
        cases = {
            "function mint(address to, uint256 v) external old " + body % "": "mitigated",
            "function mint(address to, uint256 v) external strict " + body % "": "mitigated",
            "function mint(address to, uint256 v) external " + body % "require(minters[msg.sender] == true);": "mitigated",
            "function mint(address to, uint256 v) external " + body % "_auth(msg.sender);": "mitigated",
            "function mint(address to, uint256 v) external { if (minters[msg.sender]) { bal[to] += v; total += v; } }": "undetermined",
            "function mint(address to, uint256 v) external " + body % "require(!minters[msg.sender]);": "exposed",
            "function mint(address to, uint256 v) external " + body % "require(bal[msg.sender] >= 1);": "exposed",
            "function mint(address to, uint256 v) external " + body % "require(to != msg.sender);": "exposed",
            "function mint(address to, uint256 v) external notContract " + body % "": "exposed",
            "function mint(address to, uint256 v) external " + body % "_auth(to);": "exposed",
            "function mint(address to, uint256 v) external " + body % "": "exposed",
        }
        for mint, expected in cases.items():
            with self.subTest(mint):
                self.assertEqual(statuses(template.format(mint=mint))["TP-GEN-01"]["mint(address,uint256)"], expected)
        result = statuses(template.format(mint="function mint(address to, uint256 v) external origin " + body % ""))
        self.assertEqual(result["TP-GEN-08"]["mint(address,uint256)"], "exposed")

    def test_reentrancy_order(self) -> None:
        template = HEADER + """
contract Bank {{
    mapping(address => uint256) bal; uint256 locked;
    modifier nonReentrant() {{ require(locked == 0); locked = 1; _; locked = 0; }}
    function balanceOf(address a) external view returns (uint256) {{ return bal[a]; }}
    function deposit() external payable {{ bal[msg.sender] += msg.value; }}
    function withdraw(uint256 v) external {guard} {{ require(bal[msg.sender] >= v); {body} }}
}}"""
        pay = '(bool ok,) = msg.sender.call{value: v}(""); require(ok);'
        effect = "bal[msg.sender] -= v;"
        for guard, body, expected in (("", pay + effect, "exposed"), ("", effect + pay, "mitigated"), ("nonReentrant", pay + effect, "mitigated")):
            with self.subTest(guard=guard, expected=expected):
                result = statuses(template.format(guard=guard, body=body))
                self.assertEqual(result["TP-GEN-09"]["withdraw(uint256)"], expected)

    def test_vault_authorization_and_inflation(self) -> None:
        vault = source_of("TokenizedVault4626")
        result = statuses(vault)
        self.assertEqual(result["TP-VLT-01"]["deposit(uint256,address)"], "mitigated")
        self.assertEqual(result["TP-VLT-02"]["withdraw(uint256,address,address)"], "mitigated")
        override = """
    function _withdraw(address caller, address receiver, address owner_, uint256 assets, uint256 shares) internal override {
        _burn(owner_, shares);
        IERC20(asset()).transfer(receiver, assets);
        emit Withdraw(caller, receiver, owner_, assets, shares);
    }
}"""
        mutant = vault.rstrip().rstrip("}") + override
        result = statuses(mutant)
        self.assertEqual(result["TP-VLT-02"]["redeem(uint256,address,address)"], "exposed")
        self.assertEqual(result["TP-GEN-10"]["redeem(uint256,address,address)"], "exposed")


class CheckerTest(unittest.TestCase):
    def setUp(self) -> None:
        self.context = context_of(source_of("SimpleERC20Token"))
        self.model = run_agent(self.context)["model"]

    def violated(self, model: dict[str, Any]) -> set[str]:
        return set(build_report(model, self.context)["violationsByConstraint"])

    def test_each_constraint_detects_its_violation(self) -> None:
        def drop(relation_type: str, **ends: str) -> Any:
            def apply(m: dict[str, Any]) -> None:
                m["relations"] = [
                    r for r in m["relations"] if not (r["type"] == relation_type and all(r[k].startswith(v) for k, v in ends.items()))
                ]
            return apply

        def relation(relation_type: str, source: str, target: str) -> Any:
            return lambda m: m["relations"].append({"type": relation_type, "from": source, "to": target})

        cases = {
            "C01": drop("exposes"),
            "C02": relation("exposes", "SC1", "EP1"),
            "C03": drop("mayTrigger"),
            "C04": drop("performedBy"),
            "C05": drop("targets"),
            "C06": drop("exploits"),
            "C07": drop("mitigatedBy"),
            "C08": drop("violates"),
            "C09": drop("validatedBy"),
            "C10": drop("has"),
            "C11": drop("verifies"),
            "C12": drop("verifies"),
            "C13": drop("protects", **{"from": "SP"}),
            "C14": drop("protects", **{"from": "SP"}),
            "C15": relation("targets", "A1", "T1"),
            "C16": lambda m: m["assets"].append(m["assets"][0]),
            "C17": lambda m: m["entryPoints"][0].update(functionName="ghost()"),
            "C18": lambda m: m["entryPoints"].pop(),
            "C19": lambda m: m["ercStandards"][0].update(name="ERC-721"),
            "C20": lambda m: m["threats"][0]["knowledgeSources"][0].update(documentId="invented"),
            "C21": lambda m: m["threats"][0]["knowledgeSources"].append({"documentId": "erc:ERC20", "quote": "never written"}),
            "C22": lambda m: m["vulnerabilities"][0].update(SWC="SWC-999"),
            "C23": lambda m: m["threats"][0].update(knowledgeSources=[]),
        }
        self.assertEqual(self.violated(self.model), set())
        for constraint, apply in cases.items():
            with self.subTest(constraint):
                broken = copy.deepcopy(self.model)
                apply(broken)
                self.assertIn(constraint, self.violated(broken))

    def test_extra_standard_is_a_standard_mismatch(self) -> None:
        broken = copy.deepcopy(self.model)
        broken["ercStandards"].append({"id": "ERC777", "name": "ERC-777", "version": "777", "description": "x"})
        messages = [v["message"] for v in build_report(broken, self.context)["violations"] if v["constraint"] == "C19"]
        self.assertEqual(
            messages, ["Standard ERC-777 is not implemented by the contract: remove it from ercStandards (detected standards: ERC-20)."]
        )

    def test_former_single_standard_format_is_accepted(self) -> None:
        former = {("ercStandard" if k == "ercStandards" else k): (v[0] if k == "ercStandards" else v) for k, v in self.model.items()}
        self.assertNotIn("ercStandards", former)
        self.assertEqual(normalize_model(former)["ercStandards"], self.model["ercStandards"])
        report = build_report(former, self.context)
        self.assertTrue(report["consistent"], report["violations"] or report["schemaErrors"])

    def test_schema_rejects_unknown_enumeration(self) -> None:
        self.model["threats"][0]["STRIDECategory"] = "Other"
        self.assertFalse(build_report(self.model, self.context)["schemaValid"])


class APIError(Exception):
    """Imitates an HTTP error of the client library."""

    def __init__(self, status_code: int, headers: dict[str, str] | None = None) -> None:
        super().__init__(f"HTTP {status_code}")
        self.status_code = status_code
        self.response = SimpleNamespace(status_code=status_code, headers=headers or {})


class FakeClient:
    """Chat client returning prepared answers (or raising prepared errors) and recording the prompts."""

    def __init__(self, answers: list[Any], finish_reason: str = "stop", usage: Any = None) -> None:
        self.answers = list(answers)
        self.finish_reason = finish_reason
        self.usage = usage
        self.prompts: list[list[dict[str, str]]] = []
        self.arguments: list[dict[str, Any]] = []
        self.chat = SimpleNamespace(completions=SimpleNamespace(create=self.create))

    def create(self, **arguments: Any) -> Any:
        self.arguments.append(arguments)
        answer = self.answers.pop(0)
        if isinstance(answer, Exception):
            raise answer
        self.prompts.append(arguments["messages"])
        message = SimpleNamespace(content=answer)
        choice = SimpleNamespace(message=message, finish_reason=self.finish_reason)
        return SimpleNamespace(choices=[choice], usage=self.usage)


def usage(prompt: int, completion: int, reasoning: int) -> Any:
    return SimpleNamespace(
        prompt_tokens=prompt, completion_tokens=completion, completion_tokens_details=SimpleNamespace(reasoning_tokens=reasoning)
    )


NO_PRICES = {"inputPerMillion": None, "outputPerMillion": None}


class LLMModeTest(unittest.TestCase):
    def setUp(self) -> None:
        self.context = context_of(source_of("SimpleERC20Token"))
        self.valid = run_agent(self.context)["model"]

    def test_prompt_is_independent_from_the_knowledge_mode(self) -> None:
        for variant in VARIANTS.values():
            payload = json.loads(build_messages(self.context, [], variant)[1]["content"])
            self.assertIn("contract SimpleERC20Token", payload["contract"]["flattenedSource"])
            self.assertNotIn("baseline", json.dumps(payload))
            self.assertNotIn("TP-", json.dumps(payload["contract"]))
            self.assertEqual("etmSchema" in payload, variant.use_etm)
            self.assertEqual("retrievedPassages" in payload, variant.use_kb)

    def test_prompt_has_the_flattened_source_and_the_ast_context(self) -> None:
        context = context_of(source_of("TokenizedVault4626"))
        payload = json.loads(build_messages(context, [], VARIANTS["llm"])[1]["content"])["contract"]
        files = re.findall(r"^// File: (.+)$", payload["flattenedSource"], flags=re.M)
        self.assertTrue(any(name.startswith("@openzeppelin/") for name in files), files)
        self.assertEqual(files[-1], "Target.sol")
        self.assertEqual(len(files), len(set(files)))
        self.assertEqual(payload["flattenedSource"].count("// SPDX-License-Identifier: MIT"), 1)
        inherited = [e for e in payload["entryPoints"] if e["inherited"]]
        self.assertTrue(inherited)
        for entry in inherited:
            self.assertTrue(entry["file"].startswith("@openzeppelin/"))
            self.assertIsInstance(entry["line"], int)
        deposit = next(e for e in payload["entryPoints"] if e["functionName"] == "deposit(uint256,address)")
        self.assertTrue(deposit["signals"] and deposit["writes"] and deposit["emits"])
        self.assertTrue(payload["stateRoles"] and payload["contractSignals"])

    def test_variants_receive_the_same_contract_information(self) -> None:
        passages = [{"document_id": "erc:ERC20", "kind": "erc_standard", "title": "ERC-20", "text": "text"}]
        payloads = {name: json.loads(build_messages(self.context, passages, v)[1]["content"]) for name, v in VARIANTS.items()}
        reference = payloads["llm"]["contract"]
        for name, payload in payloads.items():
            self.assertEqual(payload["contract"], reference, name)
            self.assertLessEqual(set(payload) - {"contract"}, {"retrievedPassages", "etmSchema", "relationEnds"}, name)

    def test_generation_parameters_are_set_and_recorded(self) -> None:
        client = FakeClient(['{"threats": []}'])
        _, metadata = generate_llm_threat_model(self.context, VARIANTS["llm"], client=client, prices=NO_PRICES)
        arguments = client.arguments[0]
        self.assertEqual((arguments["temperature"], arguments["seed"]), (0.0, 0))
        self.assertEqual(arguments["response_format"], {"type": "json_object"})
        self.assertEqual(arguments["reasoning_effort"], "medium")
        self.assertEqual(arguments["max_completion_tokens"], 32_000)
        self.assertEqual(metadata["configuration"]["reasoning_effort"], "medium")

    def test_etm_repair_reports_constraint_identifiers(self) -> None:
        broken = copy.deepcopy(self.valid)
        broken["relations"] = [r for r in broken["relations"] if r["type"] != "exploits"]
        client = FakeClient([json.dumps(broken), json.dumps(self.valid)])
        _, metadata = generate_llm_threat_model(self.context, VARIANTS["llm+etm"], client=client, prices=NO_PRICES)
        self.assertIn("- C06:", client.prompts[1][-1]["content"])
        self.assertEqual(metadata["repairs"], 1)
        self.assertTrue(metadata["valid"])
        self.assertEqual(json.loads(metadata["attempts"][0]["rawAnswer"]), broken)

    def test_grounding_violations_are_reported_for_repair(self) -> None:
        broken = copy.deepcopy(self.valid)
        broken["entryPoints"][0]["functionName"] = "inventedFunction()"
        client = FakeClient([json.dumps(broken), json.dumps(self.valid)])
        generate_llm_threat_model(self.context, VARIANTS["llm+etm"], client=client, prices=NO_PRICES)
        self.assertIn("- C17:", client.prompts[1][-1]["content"])
        self.assertIn("- C18:", client.prompts[1][-1]["content"])

    def test_bare_function_names_are_corrected_with_the_signature(self) -> None:
        for name, variant in VARIANTS.items():
            system = build_messages(self.context, [], variant)[0]["content"]
            self.assertIn("copied exactly from contract.entryPoints[].functionName", system, name)
            self.assertIn("transfer(address,uint256), never the bare name", system, name)
        broken = copy.deepcopy(self.valid)
        entry = next(e for e in broken["entryPoints"] if e["functionName"] == "transfer(address,uint256)")
        entry["functionName"] = "transfer"
        client = FakeClient([json.dumps(broken), json.dumps(self.valid)])
        generate_llm_threat_model(self.context, VARIANTS["llm+etm"], client=client, prices=NO_PRICES)
        repair = client.prompts[1][-1]["content"]
        self.assertIn("C17: transfer is not a function of the contract. functionName must be the exact signature: transfer(address,uint256).", repair)
        self.assertIn("functionName is exactly transfer(address,uint256)", repair)

    def test_baseline_bare_entry_point_is_repaired_with_the_signature(self) -> None:
        threat = {"name": "Approval race", "entryPoints": ["approve"], "status": "exposed"}
        fixed = {**threat, "entryPoints": ["approve(address,uint256)"]}
        for variant in ("llm", "llm+rag"):
            client = FakeClient([json.dumps({"threats": [threat]}), json.dumps({"threats": [fixed]})])
            model, metadata = generate_llm_threat_model(self.context, VARIANTS[variant], client=client, prices=NO_PRICES)
            repair = client.prompts[1][-1]["content"]
            self.assertIn(
                "Threat Approval race: approve is not a function of the contract. "
                "Each item of entryPoints must be the exact signature: approve(address,uint256).",
                repair,
            )
            self.assertEqual(model, {"threats": [fixed]})
            self.assertTrue(metadata["valid"])
            self.assertEqual(metadata["repairs"], 1)

    def test_missing_defines_relation_is_named_for_repair(self) -> None:
        broken = copy.deepcopy(self.valid)
        broken["relations"] = [r for r in broken["relations"] if r["type"] != "defines"]
        client = FakeClient([json.dumps(broken), json.dumps(self.valid)])
        generate_llm_threat_model(self.context, VARIANTS["llm+etm"], client=client, prices=NO_PRICES)
        standard, contract = self.valid["ercStandards"][0]["id"], self.valid["smartContract"]["id"]
        expected = json.dumps({"type": "defines", "from": standard, "to": contract})
        self.assertIn(f"C19: Standard ERC-20 does not define the contract: add the relation {expected}.", client.prompts[1][-1]["content"])

    def test_rate_limit_is_retried_without_counting_a_repair(self) -> None:
        waits: list[float] = []
        client = FakeClient([APIError(429, {"retry-after": "3"}), APIError(429), '{"threats": []}'])
        _, metadata = generate_llm_threat_model(
            self.context, VARIANTS["llm"], client=client, prices=NO_PRICES, sleep=waits.append
        )
        self.assertTrue(metadata["valid"])
        self.assertEqual(metadata["repairs"], 0)
        self.assertEqual(len(metadata["attempts"]), 1)
        self.assertEqual(waits, [3.0, 4.0])
        self.assertEqual(metadata["attempts"][0]["rateLimitWaits"], [3.0, 4.0])

    def test_persistent_rate_limit_and_413_raise_clear_errors(self) -> None:
        client = FakeClient([APIError(429)] * 6)
        with self.assertRaises(LLMRateLimitError):
            generate_llm_threat_model(self.context, VARIANTS["llm"], client=client, prices=NO_PRICES, sleep=lambda _: None)
        client = FakeClient([APIError(413), '{"threats": []}'])
        with self.assertRaises(LLMConfigurationError):
            generate_llm_threat_model(self.context, VARIANTS["llm"], client=client, prices=NO_PRICES, sleep=lambda _: None)
        self.assertEqual(len(client.arguments), 1)

    def test_truncated_answer_is_a_problem(self) -> None:
        client = FakeClient(['{"threats": []}'] * 3, finish_reason="length")
        _, metadata = generate_llm_threat_model(self.context, VARIANTS["llm"], client=client, prices=NO_PRICES)
        self.assertFalse(metadata["valid"])
        self.assertEqual(metadata["attempts"][0]["finishReason"], "length")
        self.assertIn("finish_reason=length", metadata["attempts"][0]["problems"][0])
        self.assertIn("finish_reason=length", client.prompts[1][-1]["content"])

    def test_tokens_and_cost_are_recorded(self) -> None:
        client = FakeClient(['{"threats": []}'], usage=usage(2_000_000, 500_000, 300_000))
        _, metadata = generate_llm_threat_model(self.context, VARIANTS["llm"], client=client, prices=NO_PRICES)
        self.assertIsNone(metadata["totals"]["estimatedCostUSD"])
        self.assertEqual(metadata["totals"]["reasoningTokens"], 300_000)
        prices = {"inputPerMillion": 0.5, "outputPerMillion": 2.0}
        client = FakeClient(['{"threats": []}'], usage=usage(2_000_000, 500_000, 300_000))
        _, metadata = generate_llm_threat_model(self.context, VARIANTS["llm"], client=client, prices=prices)
        totals = metadata["totals"]
        self.assertAlmostEqual(totals["estimatedCostUSD"], 2.0 * 0.5 + 0.5 * 2.0)
        self.assertEqual((totals["prices"]["inputPerMillion"], totals["prices"]["outputPerMillion"]), (0.5, 2.0))
        self.assertEqual((totals["promptTokens"], totals["completionTokens"]), (2_000_000, 500_000))
        self.assertIsNotNone(metadata["attempts"][0]["latencySeconds"])
        self.assertIsNone(estimate_cost(10, 10, NO_PRICES))

    def test_invalid_answers_are_repaired_and_recorded(self) -> None:
        broken = copy.deepcopy(self.valid)
        broken["relations"] = [r for r in broken["relations"] if r["type"] != "performedBy"]
        client = FakeClient(["not json", json.dumps(broken), json.dumps(self.valid)])
        model, metadata = generate_llm_threat_model(self.context, VARIANTS["llm+etm+rag"], client=client)
        self.assertEqual(model, self.valid)
        self.assertTrue(metadata["valid"])
        self.assertFalse(metadata["validAtFirstAttempt"])
        self.assertEqual(len(metadata["attempts"]), 3)
        self.assertIn("C04", client.prompts[2][-1]["content"])

    def test_unrepaired_answer_is_reported_as_invalid(self) -> None:
        client = FakeClient(["{}"] * 3)
        model, metadata = generate_llm_threat_model(self.context, VARIANTS["llm+etm"], client=client)
        self.assertEqual(model, {})
        self.assertFalse(metadata["valid"])

    def test_variants_without_etm_accept_free_form(self) -> None:
        client = FakeClient(['{"threats": []}'])
        state = run_agent(self.context, mode="llm", variant="llm", client=client)
        self.assertTrue(state["llm"]["valid"])
        self.assertIsNone(state["report"])


if __name__ == "__main__":
    unittest.main()
