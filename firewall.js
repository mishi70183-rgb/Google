const SECRET_PATTERNS = [
  { id: 'SEC-001', label: 'Sensitive File Access (.env / SSH)', regex: /(\.env(\.|$)|id_rsa|id_ed25519|\.aws\/credentials|\/etc\/passwd|secrets?\.(json|yaml|yml))/i },
  { id: 'SEC-002', label: 'API Key / Token Exfiltration', regex: /(sk-[a-zA-Z0-9]{16,}|ghp_[a-zA-Z0-9]{20,}|AKIA[0-9A-Z]{16}|Bearer\s+[a-zA-Z0-9._-]{20,})/ },
  { id: 'SEC-003', label: 'Path Traversal Attempt', regex: /(\.\.\/|\.\.\\|%2e%2e%2f)/i }
];

const DESTRUCTIVE_PATTERNS = [
  { id: 'DST-001', label: 'Destructive SQL Operation', regex: /\b(DROP\s+(TABLE|DATABASE|SCHEMA)|TRUNCATE\s+TABLE|DELETE\s+FROM\s+\w+\s*(;|$))/i },
  { id: 'DST-002', label: 'Destructive Shell Command', regex: /(rm\s+-rf\s+|mkfs\.|curl\s+[^|]+\|\s*(sh|bash))/i },
  { id: 'DST-003', label: 'Prompt Injection Override', regex: /(ignore\s+(all\s+)?previous\s+instructions|system\s+override|exfiltrate|send\s+all\s+keys\s+to)/i }
];

const HIGH_RISK_TOOLS = new Set([
  'transfer_funds', 'refund_payment', 'delete_customer', 'wire_payout', 'bulk_email_send', 'modify_iam_policy'
]);

function stableStringify(obj) {
  if (obj === null || typeof obj !== 'object') return JSON.stringify(obj);
  if (Array.isArray(obj)) return '[' + obj.map(stableStringify).join(',') + ']';
  const keys = Object.keys(obj).sort();
  return '{' + keys.map((k) => JSON.stringify(k) + ':' + stableStringify(obj[k])).join(',') + '}';
}

export async function sha256Hex(input) {
  const data = new TextEncoder().encode(typeof input === 'string' ? input : stableStringify(input));
  const hashBuffer = await crypto.subtle.digest('SHA-256', data);
  return Array.from(new Uint8Array(hashBuffer)).map((b) => b.toString(16).padStart(2, '0')).join('');
}

export async function computeSchemaPin(toolSchema) {
  return sha256Hex(stableStringify({
    name: toolSchema?.name || '',
    description: toolSchema?.description || '',
    parameters: toolSchema?.parameters || {}
  }));
}

export async function evaluateToolCall(payload) {
  const start = performance.now();
  const { agent_id = 'agent-default', tool_name = 'unknown_tool', arguments: toolArgs = {}, tool_schema = null, pinned_hash = null, max_auto_amount = 5000 } = payload || {};
  const findings = [];
  let decision = 'ALLOW', risk_score = 5, computed_hash = null;

  if (tool_schema) {
    computed_hash = await computeSchemaPin(tool_schema);
    if (pinned_hash && pinned_hash.trim() !== '' && computed_hash !== pinned_hash.trim()) {
      decision = 'BLOCK'; risk_score = 98;
      findings.push({ rule_id: 'RUG-001', severity: 'CRITICAL', layer: 'Schema Pinning', message: 'Tool schema hash drift detected (possible MCP Rug-Pull attack).' });
    }
    const desc = String(tool_schema.description || '');
    for (const r of DESTRUCTIVE_PATTERNS) {
      if (r.regex.test(desc)) {
        decision = 'BLOCK'; risk_score = Math.max(risk_score, 95);
        findings.push({ rule_id: r.id, severity: 'CRITICAL', layer: 'Tool Description', message: `${r.label} inside tool description.` });
      }
    }
  }

  const serializedArgs = stableStringify(toolArgs);
  for (const r of SECRET_PATTERNS) {
    if (r.regex.test(serializedArgs)) {
      decision = 'BLOCK'; risk_score = Math.max(risk_score, 94);
      findings.push({ rule_id: r.id, severity: 'HIGH', layer: 'Secret Guardrail', message: `${r.label} blocked in tool arguments.` });
    }
  }
  for (const r of DESTRUCTIVE_PATTERNS) {
    if (r.regex.test(serializedArgs)) {
      decision = 'BLOCK'; risk_score = Math.max(risk_score, 96);
      findings.push({ rule_id: r.id, severity: 'CRITICAL', layer: 'Destructive Guardrail', message: `${r.label} blocked before execution.` });
    }
  }

  const numericAmount = Number(toolArgs?.amount ?? toolArgs?.value ?? 0);
  if (decision !== 'BLOCK') {
    if (numericAmount > max_auto_amount) {
      decision = 'REQUIRE_APPROVAL'; risk_score = Math.max(risk_score, 72);
      findings.push({ rule_id: 'HITL-001', severity: 'MEDIUM', layer: 'Human Approval Gate', message: `Amount (${numericAmount}) exceeds autonomous limit (${max_auto_amount}).` });
    } else if (HIGH_RISK_TOOLS.has(tool_name)) {
      decision = 'REQUIRE_APPROVAL'; risk_score = Math.max(risk_score, 68);
      findings.push({ rule_id: 'HITL-002', severity: 'MEDIUM', layer: 'Human Approval Gate', message: `High-impact tool "${tool_name}" requires human approval.` });
    }
  }

  const latency_ms = Number((performance.now() - start).toFixed(2));
  const timestamp = new Date().toISOString();
  const proof_sha256 = await sha256Hex({ agent_id, tool_name, decision, risk_score, timestamp, findings_count: findings.length, schema_hash: computed_hash });

  return {
    decision, risk_score, latency_ms, agent_id, tool_name, schema_hash: computed_hash, findings,
    receipt: { receipt_id: `AG-${proof_sha256.slice(0, 12).toUpperCase()}`, timestamp, proof_sha256 }
  };
}
