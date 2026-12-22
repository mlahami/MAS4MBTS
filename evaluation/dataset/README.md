# Jeu de contrats d'évaluation (jalon B)

Ce dossier décrit les 40 contrats retenus pour évaluer la phase 1 : 10 par standard (ERC-20, ERC-721, ERC-1155, ERC-4626). Il contient les **références** des contrats, pas leur code.

| Fichier | Contenu |
|---|---|
| `selection.json` | protocole, contrats retenus (source, emplacement, SHA-256) et journal de **tous** les candidats examinés, avec le motif de chaque rejet |
| `erc4626_pool.json` | vivier des coffres ERC-4626 (Sourcify), base du tirage de cette strate |

Les fichiers des contrats sont placés dans `evaluation/contracts/` (ignoré par git) :

```powershell
git clone https://github.com/charlesxsh/scbench <dossier>
git -C <dossier> checkout 16bc954d553ea576fb456af143ad7960e145a522
.\.venv\Scripts\python.exe -m tools.dataset.fetch_contracts --scbench <dossier>
```

Le script vérifie le SHA-256 de chaque fichier par rapport à `selection.json`. Les contrats SC-Bench sont copiés depuis le dépôt cloné et les coffres sont téléchargés depuis l'API Sourcify.

## Sources

- **ERC-20, ERC-721, ERC-1155 : SC-Bench** ([charlesxsh/scbench](https://github.com/charlesxsh/scbench), commit `16bc954d`).
  - On utilise les fichiers originaux, non modifiés, de l'ensemble à injection d'erreurs (`dataset/err-inj/origin`), rangés par standard d'après les métadonnées du dépôt.
  - Taille des viviers : 7 798 fichiers ERC-20, 179 ERC-721 et 53 ERC-1155.
  - Le dépôt ne déclare aucune licence. C'est pourquoi nous ne redistribuons pas les fichiers : seules leurs références sont versionnées.
- **ERC-4626 : Sourcify.** SC-Bench ne contient pas de coffre.
  - Le vivier est calculé par `tools/dataset/sourcify_erc4626_pool.py` à partir de l'export Parquet public de Sourcify (export du 2026-12-20T02:06:51Z).
  - Il retient chaque compilation vérifiée qui expose les dix fonctions de l'interface ERC-4626 et qui est déployée sur le réseau principal d'Ethereum.
  - Résultat : 4 765 déploiements, soit 2 295 compilations distinctes.
  - Les déploiements d'un même code comptent pour un seul candidat.
  - Le calcul demande `pip install duckdb` et lit environ 10 Go par le réseau. L'export évolue, d'où le versionnement du vivier.

## Protocole (`tools/dataset/select_contracts.py`)

1. **Tirage aléatoire stratifié.**
   - Dans chaque strate, les candidats sont triés, puis mélangés avec une graine fixe (`20261220:<standard>`).
   - Ils sont examinés dans cet ordre. Les 10 premiers éligibles sont retenus.
2. **Contrat étudié.**
   - Pour SC-Bench, c'est le contrat **déployé**, dont le nom précède l'adresse dans le nom du fichier (`<Contrat>-0x….sol`).
   - Le champ `contract` des métadonnées de SC-Bench désigne au contraire le contrat ERC du fichier. Ce contrat peut être une base du contrat déployé, ou ne pas lui être lié.
   - Pour Sourcify, c'est le contrat vérifié à l'adresse tirée.
3. **Critères d'éligibilité**, dans l'ordre :
   - **compilation par solc 0.8.x.** Pour SC-Bench, on prend la version la plus récente qui satisfait les pragmas ; pour Sourcify, la version, les remappages et la version EVM de la vérification. Les versions sont téléchargées depuis `binaries.soliditylang.org`, puis leur SHA-256 est vérifié. Les contrats antérieurs à 0.8 sont exclus.
   - **standard détecté par l'analyseur** sur le contrat étudié ;
   - **taille du prompt `llm+etm` ≤ 90 000 tokens** (estimation : nombre de caractères / 4). Cette marge laisse de la place aux passages récupérés par les variantes `+rag`, dans la fenêtre du modèle ;
   - **pas de clone** d'un contrat déjà retenu. Un clone a une similarité de Jaccard ≥ 0,9 sur les lignes de code normalisées : commentaires, littéraux et mise en page ne comptent pas.

## Candidats écartés

| Strate | Examinés | Retenus | Écartés |
|---|---|---|---|
| ERC-20 | 11 | 10 | 1 clone (ERC20-02) |
| ERC-721 | 13 | 10 | 2 où l'analyseur ne détecte pas ERC-721 sur le contrat déployé (MopTrader, NFTLicenseMarketplace : le fichier contient un ERC-721, mais ce n'est pas le contrat déployé) ; 1 dont aucune version 0.8.x ne satisfait les pragmas (NFT721) |
| ERC-1155 | 19 | 10 | 9 clones d'ERC1155-01 (similarité 0,93 à 0,94) |
| ERC-4626 | 11 | 10 | 1 prompt trop grand (PrimeVault, 97 862 tokens) |

## Limites connues

- Les fichiers SC-Bench de 0.8.x dominent les viviers ERC-20, 721 et 1155. Le filtre 0.8.x écarte donc peu de candidats, mais l'échantillon ne représente pas les contrats plus anciens.
- Les coffres sont nettement plus longs que les jetons : prompt `llm+etm` médian de 61 366 tokens, contre 8 971 (ERC-20), 20 856 (ERC-721) et 17 415 (ERC-1155).
- Changer de graine, de quota ou de critère change la sélection. Ces paramètres sont donc enregistrés dans `selection.json`.
