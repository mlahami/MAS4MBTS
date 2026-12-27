# CLAUDE.md — MAS4MBTS

Ce fichier sert à deux choses : donner le contexte du projet à Claude, et suivre l'avancement du travail en cours. **Mettre à jour la section « Suivi » et le journal à la fin de chaque session de travail.**

---

## 1. Le projet en bref

MAS4MBTS (*Multi-Agent System for Model-Based Security Testing*) automatise le test de sécurité basé sur les modèles des smart contracts ERC. Seule la **phase 1** est développée : à partir d'un contrat Solidity, un agent produit un modèle de menaces, instance du métamodèle **ETM** (*ERC Threat Metamodel* : 11 classes, 15 associations, 23 contraintes OCL).

Chaîne visée : modèle de menaces (phase 1) → arbres d'attaque (phase 2) → tests exécutables (phase 3) → exécution et raffinement (phase 4).

**Objectif courant : le premier article, limité à la phase 1.**

Références détaillées : [README.md](README.md) (usage, base de connaissances, limites) et `docs/MAS4MBTS_synthese_pour_HDR.md` (motivation, contributions, évaluation prévue). Le dossier `docs/` est local (ignoré par git).

## 2. Commandes

Environnement : Windows, PowerShell, Python 3.10 dans `.venv`, Node.js (solc-js 0.8.x et OpenZeppelin v5 via `npm install`).

```powershell
.\.venv\Scripts\python.exe -m unittest tests.test_phase1          # 42 tests, ~60 à 130 s
.\.venv\Scripts\python.exe -m tools.dataset.fetch_contracts --scbench <clone SC-Bench>   # recrée evaluation/contracts/
.\.venv\Scripts\python.exe -m tools.run_phase1_suite              # régénère examples/phase1_test_suite
.\.venv\Scripts\python.exe -m src.mas4mbts.knowledge.build_knowledge_base   # reconstruit l'index (hors ligne)
.\.venv\Scripts\python.exe -m src.mas4mbts.agents.erc_threat_model_agent --solidity <f.sol> --output <out.json> [--mode llm --variant llm|llm+rag]
.\.venv\Scripts\python.exe -m src.mas4mbts.agents.etm_consistency_checker --model <model.json> --context <context.json>
```

Le mode LLM utilise Groq (`gpt-oss-120b`, palier Developer), clé `GROQ_API_KEY` dans `.env`, prix dans `GROQ_PRICE_INPUT_PER_M` et `GROQ_PRICE_OUTPUT_PER_M` (voir `.env.example`). Il envoie au fournisseur le source aplati du contrat (imports OpenZeppelin compris) et son contexte AST. Essai de fumée : `python -m tools.run_llm_smoke [--dry-run]` (sorties dans `outputs/llm_smoke_v2/`).

## 3. Règles et décisions à respecter

- **Périmètre LLM de l'article 1 : les quatre variantes** `llm`, `llm+rag`, `llm+etm`, `llm+etm+rag`, sur le palier Developer de Groq (`openai/gpt-oss-120b`, paiement à l'usage, plafond de dépense fixé dans la console). La comparaison principale oppose `knowledge` à `llm+etm` et `llm+etm+rag` (instances ETM vérifiées par les 23 contraintes) ; `llm` et `llm+rag` sont des lignes de base d'identification des menaces. Le LLM reçoit les mêmes informations sur le contrat que le mode knowledge (contexte AST et source aplati). Relever tokens et coût de chaque exécution. Ne pas changer de fournisseur ni de modèle sans demande explicite.
- **Le générateur `knowledge` ne contient aucune connaissance métier** : toute menace vient d'un pattern de `knowledge_base/seeds/threat_patterns/`. Ne pas coder de règle de sécurité en dur dans `etm_builder.py` ou `threat_patterns.py`.
- **Traçabilité** : les citations ERC sont vérifiées mot pour mot, et chaque identifiant CWE/SWC/OWASP d'un pattern doit figurer dans une fiche citée. Toute modification de la base doit garder `tests/test_phase1.py` au vert.
- **Ne jamais inventer de résultats expérimentaux** dans les textes (article, HDR). Aucun résultat d'évaluation n'existe encore.
- `mitigated` signifie « protection reconnue », pas « prouvée correcte ».
- **Standards d'un modèle** (à partir de la PR #4) : `ercStandards` (liste, multiplicité 1..* sur `defines`) contient les standards **détectés** dans le contrat. Les standards **considérés** (fermeture par le champ `requires` des fiches ERC, par exemple ERC-2612 pour ERC-4626) servent seulement à sélectionner les patterns et restent dans `generation.consideredStandards`.
- Textes de l'article en anglais (LaTeX) ; échanges et documents de suivi en français.
- Mises à jour de suivi (ce fichier) : commit et push directement sur `main`, sans branche ni PR.

## 4. Organisation du code

```text
src/mas4mbts/agents/      solidity_walker, solidity_ast_analyzer (analyse AST solc)
                          etm_builder, threat_patterns (mode knowledge)
                          llm_threat_model_generator (mode llm, boucle de réparation)
                          etm_consistency_checker (schéma + 23 contraintes), etm_output_comparator
                          erc_threat_model_agent (CLI)
src/mas4mbts/knowledge/   collecte, normalisation, index, recherche hybride BM25 + bge-small
src/mas4mbts/schemas/     etm_schema.json, etm_constraints.ocl, schémas des fiches
knowledge_base/           raw/, seeds/, processed/, index/
examples/phase1_test_suite/  4 contrats OZ v5 (ERC-20, 721, 1155, 4626) et leurs sorties
outputs/                  sorties locales (ignoré) : llm_smoke/, archive_phase1_v1/, cache/
```

---

## 5. Suivi de l'avancement

Légende : `[x]` fait · `[~]` en cours · `[ ]` à faire · `[-]` reporté.
Progression d'un jalon = part des tâches cochées `[x]` (les `[-]` sont exclues du calcul).

### Vue d'ensemble (au 2026-12-27)

| Jalon | Objet | Progression |
|---|---|---|
| A | Outil phase 1 (ETM, base, deux modes) | ██████████ 10/10 |
| B | Jeu de contrats et vérité terrain (QR2) | ███░░░░░░░ 2/6 |
| C | Outillage d'évaluation (métriques) | █░░░░░░░░░ 1/7 |
| D | Campagnes d'expériences (QR1 à QR4) | ░░░░░░░░░░ 0/8 |
| E | Rédaction de l'article 1 | ██░░░░░░░░ 2/10 |
| F | Perspectives (hors article 1) | reportées |

### A. Outil phase 1 — terminé

- [x] Métamodèle ETM : schéma JSON + 23 contraintes OCL vérifiées automatiquement
- [x] Base de connaissances : 600 fiches ERC (l'instantané brut contient aussi EIP-1, non indexé), 207 fiches de vulnérabilités, 47 patterns de menaces (17 applicables à tout contrat, 30 propres à un ou plusieurs standards). Index : 1 367 documents, 1 840 fragments. Les connaissances auxiliaires (MITRE, NIST, CVSS, DREAD), qu'aucun agent n'utilisait, sont archivées dans `knowledge_base/archive/` (PR #5 fusionnée le 2026-12-20).
- [x] Recherche hybride BM25 + embeddings (fastembed, `bge-small-en-v1.5`)
- [x] Analyse AST solc (héritage, modificateurs, appels internes, rôles des variables d'état)
- [x] Mode `knowledge` : statuts `exposed` / `mitigated` / `undetermined` avec preuves (fichier, ligne) et sources
- [x] Mode `llm` (4 variantes) + boucle de réparation
- [x] 23 tests automatisés, dont 14 mutants et 2 tests de détection des standards (vérifié le 2026-12-18 sur `main` : OK)
- [x] Suite d'exemples (4 contrats OZ v5), toutes contraintes respectées
- [x] Essai de bout en bout `llm` et `llm+rag` sur le contrat ERC-20 (`outputs/llm_smoke/`)
- [x] Pousser la branche `phase1-step-a` et la fusionner dans `main` (PR #1 fusionnée le 2026-12-17)

Points à clarifier :

- [x] Artefacts `operator_token_777` : supprimés de `examples/` le 2026-12-18 (jamais suivis par git ; une copie reste dans `outputs/archive_phase1_v1/`). Références retirées de `.gitignore` et du README de la suite (PR #3 fusionnée le 2026-12-18).
- [x] « ERC-777 » dans `outputs/llm_smoke/llm.state.json` : **pas une hallucination** (vérifié le 2026-12-17). L'analyseur détecte à tort ERC-777 sur `SimpleERC20Token` : la signature ERC-777 de `contract_analyzer.py` (l. 98-113) contient `name`, `symbol`, `totalSupply`, `balanceOf`, communs avec ERC-20, et son seuil est 4. Le prompt LLM a donc reçu `ercStandard: ERC-777`.
- [x] Corriger la détection ERC-777 : PR #2 fusionnée dans `main` le 2026-12-18. Seules les fonctions propres à ERC-777 sont gardées ; 2 tests de non-régression (23 tests OK) ; suite régénérée. Les menaces et statuts des 4 contrats ne changent pas ; le modèle ERC-20 déclare désormais ERC-20, et ERC-777, ERC-1820 et ERC-165 sortent des standards pris en compte (ERC-20 et coffre 4626).
- [x] Relancer `llm` et `llm+rag` sur le contrat ERC-20 après correction (2026-12-18, `outputs/llm_smoke/`, anciens essais archivés dans `outputs/llm_smoke/2026-12-02_erc777_bug/`). Plus aucune mention d'ERC-777. Observations sur **un seul contrat**, à ne pas présenter comme résultat : `llm` passe de 7 à 3 menaces, toutes `exposed` ; `llm+rag` donne 7 menaces, dont les 4 `exposed` du mode `knowledge` (TP-ERC20-01, TP-ERC20-06, TP-TOK-01, TP-GEN-06) et SWC-114 pour la course sur `approve` (SWC-115 avant). Prompt `llm+rag` : 4 091 tokens.
- [x] Plusieurs standards par modèle ETM (`ercStandards`, multiplicité 1..* sur `defines`) : PR #4 fusionnée dans `main` le 2026-12-19. C19 compare des ensembles et exige une relation `defines` par standard ; `normalize_model()` accepte l'ancien format ; 26 tests OK sur `main` ; menaces des 4 exemples inchangées.
- [ ] Décider s'il faut limiter la fermeture aux standards détectés. Constat (2026-12-19) : la fermeture ajoute ERC-2612 au coffre, qui n'implémente pas `permit` ; aucun pattern ERC-2612 n'existe dans la base, donc seul `generation.consideredStandards` change. La question se posera quand des patterns ERC-2612 seront ajoutés.
- [x] `docs/roadmap.md` et `docs/agent_design.md` (ancienne version : profils, LangGraph) : archivés dans `docs/archive/` le 2026-12-18. Le plan de référence est désormais ce fichier.

### B. Jeu de contrats et vérité terrain (QR2) — travail le plus long

- [x] Choisir 30 à 40 contrats (échantillon SC-Bench + contrats réels), répartis sur ERC-20, 721, 1155, 4626. 40 contrats retenus (PR #10 fusionnée le 2026-12-27, 42 tests OK sur `main`) :
  - 10 par standard, par tirage aléatoire stratifié (graine 20261220) ;
  - ERC-20, 721 et 1155 tirés de SC-Bench, au commit épinglé ; ERC-4626 tirés d'un vivier Sourcify de 2 295 compilations ;
  - protocole et journal des candidats dans `evaluation/dataset/` ; sources locales recréées par `tools.dataset.fetch_contracts`.
- [x] Gérer les compilateurs non 0.8.x (`--soljson`) ou documenter les contrats exclus. Décision : tout solc 0.8.x, avec la version exacte téléchargée et vérifiée ; les contrats antérieurs à 0.8 sont exclus et l'exclusion est documentée dans `evaluation/dataset/README.md` (PR #10).
- [ ] Rédiger le guide d'annotation (unité = couple menace × point d'entrée, statut attendu)
- [ ] Annotation indépendante par deux personnes
- [ ] Calcul de l'accord (kappa de Cohen) et résolution des désaccords
- [ ] Geler la vérité terrain (fichier versionné, format JSON défini)

### C. Outillage d'évaluation

- [x] Comparateur de sorties ETM (`etm_output_comparator.py`) — à adapter aux besoins ci-dessous
- [ ] Règle d'appariement menace prédite ↔ menace attendue (par pattern, CWE/SWC, point d'entrée)
- [ ] Script précision / rappel / F1 par mode et par standard (QR2, QR3)
- [ ] Métriques d'hallucination : point d'entrée inexistant, document inconnu, citation non littérale, CWE/SWC inconnu (QR4)
- [ ] Mesure de stabilité sur N exécutions LLM (QR4)
- [ ] Couverture des catalogues OWASP/SWC par les patterns (QR1)
- [ ] Script unique de campagne (`tools/run_evaluation.py`) qui produit tableaux CSV/LaTeX

### D. Campagnes d'expériences

- [ ] QR1 : instanciation de l'ETM sur les 4 standards (tableau de synthèse)
- [ ] QR1 : questionnaire d'évaluation de l'ETM, 3 à 5 experts
- [ ] QR2 : mode `knowledge` sur tout le jeu de contrats
- [ ] QR3 : lignes de base `llm` et `llm+rag` sur tout le jeu
- [ ] QR3 : comparaison `knowledge` / `llm` / `llm+rag`
- [ ] QR4 : hallucinations et pertinence des citations
- [ ] QR4 : stabilité (≥ 3 exécutions par contrat et par variante)
- [ ] Variantes `llm+etm` et `llm+etm+rag` sur tout le jeu (palier Developer de Groq) : comparaison principale avec `knowledge`. Outillage prêt (PR #6, fusionnée le 2026-12-20) : entrées équivalentes, tokens, durée et coût par exécution.

### E. Rédaction de l'article 1

- [x] État de l'art : modélisation des menaces blockchain (`docs/related_work_full_section.tex`)
- [x] État de l'art : ontologies et métamodèles + bibliographie
- [ ] Introduction et contributions
- [ ] Section ETM (classes, associations, contraintes OCL, exemple ERC-20)
- [ ] Section base de connaissances (mettre à jour `knowledge_base_section.tex` avec les chiffres actuels)
- [ ] Section approche : **réécrire** `knowledge_guided_approach.tex` (décrit une version antérieure)
- [ ] Section implémentation (deux modes, analyse AST, boucle de réparation)
- [ ] Section évaluation (QR1 à QR4) — dépend de D
- [ ] Menaces à la validité, limites, perspectives (ETM pour le LLM, phases 2 à 4)
  - Limite à écrire (constat du 2026-12-19) : seuls ERC-20, 721, 1155 et 4626 ont des patterns propres (30 des 47 patterns), une fiche enrichie dans `knowledge_base/seeds/erc_standards/` et leur texte normatif (*Specification*) indexé. Les 596 autres ERC n'ont que des métadonnées (détection, fermeture, description). Un contrat d'un autre standard ne reçoit que les 17 patterns génériques (`*`), par exemple TP-GEN-15 pour le rejeu de signature : son modèle déclare le standard, mais aucune menace propre à sa sémantique. C'est un choix de périmètre, pas une limite technique : couvrir un nouvel ERC demande d'indexer sa spécification (les citations sont vérifiées mot pour mot) et d'écrire ses patterns (voir F).
- [ ] Résumé, relecture, choix de la revue ou conférence

### F. Perspectives (hors article 1)

- [-] Phase 2 : arbres d'attaque dérivés des menaces ETM
- [-] Phase 3 : génération de tests (Foundry, Echidna) depuis les objectifs de test
- [-] Phase 4 : exécution et raffinement du modèle
- [-] Extension de la base (ERC-777, 2612, 4337, EthTrust)

### Prochaines actions (dans l'ordre)

1. Décider s'il faut limiter la fermeture aux standards détectés (voir jalon A ; sans effet tant qu'aucun pattern ERC-2612 n'existe).
2. B : rédiger le guide d'annotation. Avant toute campagne, essayer ERC4626-03 (environ 85 k tokens) pour vérifier que deux réparations tiennent dans la fenêtre de 131 k tokens.
3. En parallèle : réécrire la section approche (E), qui ne dépend pas des résultats.

---

## 6. Journal

Une ligne par session : date, ce qui a été fait, ce qui reste bloqué.

- **2026-12-27** — PR #10 fusionnée ; 42 tests OK sur `main`. Sélection des 40 contrats close.
- **2026-12-21** — Jalon B démarré, sélection des contrats (PR #10). Choix du protocole :
  - coffres ERC-4626 tirés de Sourcify ;
  - tout solc 0.8.x ;
  - tirage aléatoire stratifié ;
  - références versionnées, sources locales (SC-Bench n'a pas de licence).

  Outillage :
  - résolution et téléchargement de la version solc exacte ;
  - bundles multi-fichiers avec remappages et `evmVersion` ;
  - vivier ERC-4626 calculé sur l'export Parquet de Sourcify.

  Résultat : 40 contrats, 42 tests OK sur la branche. Écartés : 10 clones, 2 fichiers ERC-721 dont le contrat déployé n'est pas un ERC-721, NFT721 (aucune version 0.8.x ne satisfait ses pragmas), PrimeVault (prompt de 97 862 tokens).

  Prompts `llm+etm` estimés (caractères/4) : 1,12 M tokens au total, dont 0,61 M pour les coffres (médiane 61 k, max 85 k). D'après la consommation des essais v4 et v5, 3 exécutions × 4 variantes × 40 contrats coûteraient environ 6 USD si les variantes ETM ne demandent pas de réparation, et jusqu'à environ 15 USD si chaque exécution ETM en demande deux. Ces deux chiffres sont des estimations, pas des mesures.

  Risque à vérifier : avec un prompt de 85 k tokens, deux réparations risquent de dépasser la fenêtre de 131 k tokens.
- **2026-12-20** — Connaissances auxiliaires (MITRE, NIST, CVSS, DREAD) retirées de l'index et archivées (PR #5 fusionnée). Index : 1 367 documents, 1 840 fragments ; 4 modèles d'exemple identiques. Chiffres de la documentation corrigés : 600 fiches ERC (EIP-1 écarté par le motif `erc-*.md`), patterns 17/30. Passage au palier Developer de Groq : les quatre variantes LLM entrent dans le périmètre de l'article 1 (PR #6 fusionnée). Le LLM reçoit le source aplati et le contexte AST complet ; `reasoning_effort` et `max_completion_tokens` fixés ; 429 réessayé, 413 signalé ; tokens, durée et coût estimé par exécution. Essai de fumée : 16 exécutions, 0,51 USD ; défaut relevé : `functionName` donné sans types par le LLM (C17/C18). Correction (branche `fix-entrypoint-signature`) : règle explicite dans le prompt ETM, signature attendue citée dans les messages C17/C18 ; 8 exécutions ETM relancées (`outputs/llm_smoke_v3/`, 0,35 USD) : plus de C17/C18 au premier essai, 7 instances valides sur 8 (3 avant). Reste : C19 (relation `defines` absente) sur le coffre `llm+etm`. PR #7 fusionnée. Messages C19 rendus exploitables (relation `defines` exacte à ajouter, standard à retirer sans consigne contradictoire) ; nouvel essai des 8 exécutions ETM (`outputs/llm_smoke_v4/`, 0,37 USD) : 6 instances valides sur 8, C19 réparé là où il est apparu, les 2 restantes (ERC-20) échouent sur une seule violation C12 ou C14. Variabilité d'une exécution à l'autre visible. PR #8 fusionnée. Lignes de base `llm` et `llm+rag` : même exigence de signature exacte pour `entryPoints`, et réparation si un point d'entrée cité n'est pas une signature du contrat (PR #9 fusionnée, 39 tests OK). Essai (`outputs/llm_smoke_v5/`, 0,11 USD) : points d'entrée non exacts 88/93 avant, 0/90 après, sans réparation.
- **2026-12-19** — Un modèle ETM déclare tous les standards détectés (`ercStandards`, PR #4 fusionnée, 26 tests OK sur `main`). Fermeture ERC-2612 du coffre analysée : sans effet sur les menaces. Couverture limitée à 4 ERC expliquée et notée comme limite de l'article (jalon E).
- **2026-12-18** — Correction de la détection ERC-777 (PR #2 fusionnée, 23 tests OK sur `main`). Essais `llm` et `llm+rag` relancés sur le contrat ERC-20. Artefacts `operator_token_777` supprimés (PR #3 fusionnée), docs obsolètes archivées dans `docs/archive/`. Jalon A clos.
- **2026-12-17** — Revue de l'état du projet, création de ce fichier. 21 tests OK. Outil phase 1 complet ; évaluation non commencée. Branche `phase1-step-a` poussée, PR #1 ouverte puis fusionnée dans `main`, `gh` installé et connecté. « Hallucination ERC-777 » expliquée : bogue de détection dans `contract_analyzer.py`, correction à faire.
- **2026-12-03** — Décision : article 1 limité aux variantes `llm` et `llm+rag` (quota Groq). Synthèse HDR rédigée.
- **2026-12-02** — Essais `llm` et `llm+rag` sur le contrat ERC-20.
- **2026-07-22** — État de l'art (menaces blockchain, ontologies et métamodèles) rédigé.
