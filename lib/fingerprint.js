/*
 * SECURITY REVIEW: loaded by lib/diagnose.js and bin/charter-diagnose.js; never run directly.
 * Claim, to verify against the code below (procedure: AGENTS.md):
 * Pure functions plus Node's built-in SHA-256 (crypto.createHash). No network,
 * database, files, processes or dynamic code.
 */
'use strict';

const { createHash } = require('crypto');

/**
 * Agent fingerprint, method agent-config/1 (Delegation Charter Specification
 * v0.1.3, "Binding: the agent fingerprint"): SHA-256 of the canonical JSON of
 * { instructions, model, tools, knowledge, settings }, computed from the
 * configuration LibreChat stores, never from what the agent says about itself.
 *
 * How LibreChat's stored agent maps to the five keys:
 *   instructions  agent.instructions
 *   model         "<provider>/<model>"
 *   tools         every tool key, plus "action:<id>" for each action,
 *                 "mcp:<server>" for each whole-server MCP grant and
 *                 "agent:<id>" for each sub-agent or handoff target; sorted
 *   knowledge     [] : LibreChat stores file IDs, not file contents, and this
 *                 tool never reads files. The IDs go in settings.files, so
 *                 attaching or removing a file changes the fingerprint;
 *                 replacing a file's content under the same ID does not.
 *   settings      model_parameters, recursion_limit, end_after_tools,
 *                 tool_options, memory_scope, skills_enabled, skill IDs,
 *                 sub-agent settings, file IDs and, on newer LibreChat,
 *                 artifacts, text_only, hide_sequential_outputs,
 *                 repositoryInstructions, skills_scope, code environment and
 *                 the managed-prompt pointer (instructionsPrompt), where set.
 * Blind spot: when instructions come from a managed prompt selected as
 *                 "production", republishing that prompt changes the agent
 *                 but not its fingerprint, which sees only the pointer. Pin an
 *                 exact prompt version to cover it. Per-tool kwargs are not read.
 * Sharing is not part of the fingerprint: who may use an agent is decided by
 * the charter's approval, not by the agent's configuration.
 */
const METHOD = 'agent-config/1';

/** Canonical JSON: keys sorted at every level, no whitespace, numbers as JavaScript writes them. */
function canonical(value) {
  if (value === null || typeof value !== 'object') return JSON.stringify(value === undefined ? null : value);
  if (Array.isArray(value)) return `[${value.map(canonical).join(',')}]`;
  const keys = Object.keys(value).filter((k) => value[k] !== undefined).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonical(value[k])}`).join(',')}}`;
}

const uniqSorted = (list) => [...new Set(list.filter((x) => typeof x === 'string' && x))].sort();

/** The five-key object for one normalized agent (lib/collect.js normalizeAgent). */
function agentConfig(agent) {
  const subAgents = [...(agent.agent_ids || []), ...(agent.edges || []).map((e) => e && e.to)];
  const settings = {};
  const set = (k, v) => {
    if (v === null || v === undefined || v === false || (Array.isArray(v) && !v.length)) return;
    if (typeof v === 'object' && !Array.isArray(v) && !Object.keys(v).length) return;
    settings[k] = v;
  };
  set('model_parameters', agent.model_parameters);
  set('recursion_limit', agent.recursion_limit);
  set('end_after_tools', agent.end_after_tools);
  set('tool_options', agent.tool_options);
  set('memory_scope', agent.memory_scope);
  set('skills_enabled', agent.skills_enabled);
  set('skills', agent.skill_ids && agent.skill_ids.length ? agent.skill_ids : agent.skills || null);
  for (const [k, v] of Object.entries(agent.behavior || {})) set(k, v);
  set('subagents', agent.subagents);
  set('files', uniqSorted(agent.files || []));
  return {
    instructions: agent.instructions || '',
    model: [agent.provider, agent.model].filter(Boolean).join('/'),
    tools: uniqSorted([
      ...(agent.tools || []),
      ...(agent.actions || []).map((a) => `action:${a}`),
      ...(agent.mcpServerNames || []).map((s) => `mcp:${s}`),
      ...subAgents.filter(Boolean).map((id) => `agent:${id}`),
    ]),
    knowledge: [],
    settings,
  };
}

function fingerprintOf(config) {
  return `sha256:${createHash('sha256').update(canonical(config), 'utf8').digest('hex')}`;
}

function fingerprintAgent(agent) {
  return fingerprintOf(agentConfig(agent));
}

/**
 * Compare charters that carry a LibreChat binding with the agents as stored
 * now. Returns one row per charter; charters without a LibreChat binding are
 * skipped with a reason.
 */
function checkBindings(charters, agents, { now }) {
  const byId = new Map(agents.map((a) => [a.id, a]));
  return charters.map(({ file, charter }) => {
    const b = charter && charter.binding;
    const row = { file, charter_id: (charter && charter.id) || null, version: charter ? charter.version : null, checked_at: now };
    if (!charter) return { ...row, result: 'unreadable' };
    if (!b || typeof b.agent_ref !== 'string') return { ...row, result: 'not_bound' };
    if (!b.agent_ref.startsWith('librechat:')) return { ...row, agent_ref: b.agent_ref, result: 'other_platform' };
    if (b.method !== METHOD) return { ...row, agent_ref: b.agent_ref, result: 'method_unsupported', method: b.method || null };
    const agent = byId.get(b.agent_ref.slice('librechat:'.length));
    if (!agent) return { ...row, agent_ref: b.agent_ref, expected: b.fingerprint, result: 'agent_missing' };
    const found = fingerprintAgent(agent);
    return { ...row, agent_ref: b.agent_ref, expected: b.fingerprint, found, result: found === b.fingerprint ? 'match' : 'mismatch' };
  });
}

module.exports = { METHOD, canonical, agentConfig, fingerprintOf, fingerprintAgent, checkBindings };
