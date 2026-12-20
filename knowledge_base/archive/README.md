# Archived knowledge

The files in this folder are kept for later use. They are **not ingested** and do not appear in the index, so no agent retrieves or cites them.

## `auxiliary_seeds/`

Four records on MITRE ATT&CK, NIST SP 800-53, CVSS and DREAD (three files). No agent used them. The ETM has no risk attribute, attacker technique or security control to attach them to.

They may be used later for the following:

- **Prioritising threats** with DREAD or CVSS scores.
- **Linking countermeasures to NIST controls.** The control identifiers (for example AC-6) would be added to the threat patterns, so that the link stays traceable.
- **MITRE ATT&CK**, but only if the scope grows to cover components outside the chain.

The raw snapshot these records came from is still in `knowledge_base/raw/` (`mitre_attack`, `nist`, `risk_models`).
