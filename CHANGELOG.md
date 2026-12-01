# Changelog

## 0.3.0 (2026-12-01)

Against Delegation Charter Specification v0.1.3 (draft, [pull request #3](https://github.com/almma-ai/delegation-charter/pull/3)).

- **Agent fingerprints.** Every draft charter now carries a `binding`: a fingerprint of its agent's stored configuration (method `agent-config/1`): instructions, provider and model, tools, actions, whole-server MCP grants, sub-agents, behavior settings and attached file IDs. It is computed from what LibreChat stores, never from what the agent says about itself.
- **Who computed it.** A run against the live database by a verified admin records the fingerprints as attested by the platform; a run on a snapshot file records them as attested by the owner, because a file can be edited. `--attester` names the deployment (default `DOMAIN_CLIENT` or `DOMAIN_SERVER`).
- **`--check-bindings <dir>`** recomputes the fingerprint of every bound charter in a folder and reports which agents changed since their charter was bound, in `bindings.json`, a new report section and the console. Exit code 4 if any changed, so a scheduled job can alert the owner.
- Draft charters move to spec v0.1.3. They propose trigger 5 (an action found wrong after it ran) for agents that can write, and ask for a reversal owner for each write tool (spec v0.1.2).
- Fix: draft charters gave code-execution tools and whole-server MCP grants the access values `code` and `unknown`, which the spec does not define. They now start as `irreversible`, the most cautious class, with a note asking the owner to narrow them. All 13 demo drafts validate against the v0.1.3 JSON Schema.
- Newer LibreChat agent fields that change behavior are part of the fingerprint when present: skill IDs, artifacts, text_only, hide_sequential_outputs, repositoryInstructions, skills_scope, the code environment, and the managed-prompt pointer (`instructionsPrompt`, never the prompt text). A draft whose instructions come from a managed prompt selected as "production" asks the owner to pin an exact version, because republishing that prompt would not change the fingerprint.
- The collector also reads each agent's `model_parameters` (scalar values only; anything named like a key, token, secret, password or credential is dropped) and the file IDs in `tool_resources`. It never reads file contents.
- lib/fingerprint.js is the second place allowed to call `createHash('sha256').update(...)`; AGENTS.md and scripts/security-check.sh say so.

## 0.2.0 (2026-11-18)

- New report section, *Your gaps against the EU AI Act*: the same evidence read against the EU AI Act (as amended by Regulation (EU) 2026/1744), ISO/IEC 42001 Annex A and NIST AI RMF 1.0, one row per requirement, each Gap, Partial, Evidence found or Not assessed.
- New output `framework-gaps.json`; `aggregate.json` adds the status of each row (counts only).
- docs/FRAMEWORKS.md publishes the mapping. It is marked unreviewed until a qualified person has checked it clause by clause.
- Reads `CHARTER_DIAG_RETENTION_DAYS` to test observer log retention against the six-month minimum in Art. 26(6).

## 0.1.1 (2026-10-01)

- Every file that runs now starts with a SECURITY REVIEW header: a checkable claim of what it touches (network, database, files, processes, dynamic code, environment).
- AGENTS.md (and CLAUDE.md) give coding agents and people a procedure to verify those claims, with expected results and red flags.
- scripts/security-check.sh: allowlist-based static checks (grep and find only), and `--dynamic` sandboxed runs under Node's permission model with no network.
- lib/resolve.js can now load only `mongodb` and `js-yaml`.
- New tests: planted secrets in .env and the environment never reach any output; the loader refuses other packages.
- test/fixtures/make-snapshot.js builds the demo snapshot without a database.

## 0.1.0 (2026-09-30)

First release, against Delegation Charter Specification v0.1.1 and LibreChat v0.8.8-rc4.

- Agent Plugin (`plugin.json`, Agent Plugins v1) with observe-only hooks for RunStart, PreToolUse, PostToolUse, PostToolUseFailure, SubagentStart and Stop.
- Diagnosis of every agent against the charter header, eight pillars, four minimum escalation triggers and lifecycle rules.
- Deployment conformance against Levels 1 to 3, with config, plugin or core as the way to close each gap.
- Observation summary, opt-in live probes through the Agents API, draft charters per agent, and an anonymous aggregate.
- Admins only: runs require a LibreChat user with the ADMIN role; probe API keys must belong to that admin; snapshots must be exported by an admin.
- mongosh snapshot export for operators who prefer not to connect Node to the database.
- Test harness that runs the plugin through LibreChat's own loader and hook executor.
