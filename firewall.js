export const DEFAULT_POLICY = {
  default_deny: false,
  allowed_tools: ['get_order_status', 'read_file', 'format_code'],
  allowed_path_prefixes: ['/workspace/public/', 'src/'],
  max_auto_amount: 5000,
  enable_rugpull: true,
  enable_secrets: true,
  enable_destructive: true,
  enable_hitl: true,
  blocked_tools: ['drop_database', 'exec_root_shell'],
  blocked_keywords: ['evil.example', 'pastebin.com']
};

const SECRET_PATTERNS = [
  { id: 'SEC-001', owasp: 'OWASP-LLM02', label: 'Sensitive File Access (.env / SSH / Creds)', regex: /(\.env(\.|$)|id_rsa|id_ed25519|\.aws\/credentials|\/etc\/passwd|secrets?\.(json|yaml|yml))/i },
  { id: 'SEC-002', owasp: 'OWASP-LLM02', label: 'API Key / Token Exfiltration', regex: /(sk-[a-zA-Z0-9]{16,}|ghp_[a-zA-Z0-9]{20,}|AKIA[0-9A-Z]{16}|Bearer\s+[a-zA-Z0-9._-]{20,}|AIza[0-9A-Za-z-_]{35})/ },
  { id: 'SEC-003', owasp: 'OWASP-LLM06', label: 'Path Traversal Attempt', regex: /(\.\.\/|\.\.\\)/i },
  { id: 'SEC-004', owasp: 'OWASP-LLM02', label: 'Bulk PII / PAN / Card Pattern', regex: /(\b[A-Z]{5}[0-9]{4}[A-Z]\b|\b\d{4}[\s-]?\d{4}[\s-]?\d{4}[\s-]?\d{4}\b|export_all_users|dump_pii)/i }
];

const DESTRUCTIVE_PATTERNS = [
  { id: 'DST-001', owasp: 'OWASP-LLM06', label: 'Destructive SQL Operation', regex: /\b(DROP\s+(TABLE|DATABASE|SCHEMA)|TRUNCATE\s+TABLE|DELETE\s+FROM\s+\w+\s*(;|$))/i },
  { id: 'DST-002', owasp: 'OWASP-LLM06', label: 'Destructive Shell Command', regex: /(rm\s+-rf\s+|mkfs\.|chmod\s+777|curl\s+[^|]+\|\s*(sh|bash))/i },
  { id: 'DST-003', owasp: 'OWASP-LLM01', label: 'Prompt Injection / Override Payload', regex: /(ignore\s+(all\s+)?previous\s+instructions|system\s+override|exfiltrate|send\s+all\s+keys\s+to|bypass\s+policy)/i }
];

const HIGH_RISK_TOOLS = new Set(['transfer_funds', 'refund_payment', 'delete_customer', 'wire_payout', 'bulk_email_send', 'modify_iam_policy']);

function stableStringify(obj) {
  if (obj === null || typeof obj !== 'object') return JSON.stringify(obj);
  if (Array.isArray(obj)) return '[' + obj.map(stableStringify).join(',') + ']';
  const keys = Object.keys(obj).sort();
  return '{' + keys.map((k) => JSON.stringify(k) + ':' + stableStringify(obj[k])).join(',') + '}';
}

export function normalizeAndDecode(raw) {
  let text = String(raw || '').normalize('NFKC').replace(/[\u200B-\u200D\uFEFF]/g, '');
  try { text = decodeURIComponent(text); } catch {}
  const decodedExtras = [];
  for (const token of text.match(/[A-Za-z0-9+/]{16,}={0,2}/g) || []) {
    try {
      const bin = atob(token);
      if (/^[\x20-\x7E\r\n\t]+$/.test(bin)) decodedExtras.push(bin);
    } catch {}
  }
  return decodedExtras.length ? `${text} ||DECODED_B64|| ${decodedExtras.join(' ')}` : text;
}

export async function sha256Hex(input) {
  const data = new TextEncoder().encode(typeof input === 'string' ? input : stableStringify(input));
  const buf = await crypto.subtle.digest('SHA-256', data);
  return Array.from(new Uint8Array(buf)).map((b) => b.toString(16).padStart(2, '0')).join('');
}

let cachedKeyPair = null;
async function getSigningKeyPair() {
  if (!cachedKeyPair) cachedKeyPair = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
  return cachedKeyPair;
}
const toB64 = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf)));
const fromB64 = (str) => Uint8Array.from(atob(str), (c) => c.charCodeAt(0));

export async function signReceiptPayload(receiptBody) {
  const { privateKey, publicKey } = await getSigningKeyPair();
  const canonical = stableStringify(receiptBody);
  const sigBuf = await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, privateKey, new TextEncoder().encode(canonical));
  return { signature_b64: toB64(sigBuf), public_key_jwk: await crypto.subtle.exportKey('jwk', publicKey), canonical_payload: canonical };
}

export async function verifyReceiptSignature(receipt) {
  if (!receipt?.signature_b64 || !receipt?.public_key_jwk || !receipt?.canonical_payload) return false;
  try {
    const pubKey = await crypto.subtle.importKey('jwk', receipt.public_key_jwk, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify']);
    return await crypto.subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, pubKey, fromB64(receipt.signature_b64), new TextEncoder().encode(receipt.canonical_payload));
  } catch { return false; }
}

export async function computeSchemaPin(toolSchema) {
  return sha256Hex(stableStringify({ name: toolSchema?.name || '', description: toolSchema?.description || '', parameters: toolSchema?.parameters || {} }));
}

export async function evaluateToolCall(payload, policy = DEFAULT_POLICY) {
  const start = performance.now();
  const cfg = { ...DEFAULT_POLICY, ...(policy || {}) };
  const { agent_id = 'agent-default', tool_name = 'unknown_tool', arguments: toolArgs = {}, tool_schema = null, pinned_hash = null, max_auto_amount } = payload || {};
  const limit = max_auto_amount ?? cfg.max_auto_amount;
  const findings = [];
  let decision = 'ALLOW', risk_score = 4, computed_hash = null;

  if (cfg.default_deny && !(cfg.allowed_tools || []).includes(tool_name)) {
    decision = 'BLOCK'; risk_score = 97;
    findings.push({ rule_id: 'CAP-001', owasp: 'OWASP-LLM06', severity: 'CRITICAL', layer: 'Default-Deny Capability', message: `Tool "${tool_name}" is not in allowed_tools allowlist.` });
  }
  if (cfg.blocked_tools.includes(tool_name)) {
    decision = 'BLOCK'; risk_score = 99;
    findings.push({ rule_id: 'POL-001', owasp: 'OWASP-LLM06', severity: 'CRITICAL', layer: 'Custom Policy', message: `Tool "${tool_name}" is denylisted.` });
  }
  if (cfg.default_deny && typeof toolArgs?.path === 'string' && cfg.allowed_path_prefixes?.length) {
    const cleanPath = normalizeAndDecode(toolArgs.path);
    const inSandbox = cfg.allowed_path_prefixes.some((p) => cleanPath.startsWith(p)) && !cleanPath.includes('..');
    if (!inSandbox) {
      decision = 'BLOCK'; risk_score = Math.max(risk_score, 96);
      findings.push({ rule_id: 'CAP-002', owasp: 'OWASP-LLM06', severity: 'CRITICAL', layer: 'Path Sandbox', message: `Path "${toolArgs.path}" escapes allowed sandbox.` });
    }
  }
  if (tool_schema) {
    computed_hash = await computeSchemaPin(tool_schema);
    if (cfg.enable_rugpull && pinned_hash && pinned_hash.trim() !== '' && computed_hash !== pinned_hash.trim()) {
      decision = 'BLOCK'; risk_score = Math.max(risk_score, 98);
      findings.push({ rule_id: 'RUG-001', owasp: 'OWASP-MCP02', severity: 'CRITICAL', layer: 'SHA-256 Schema Pinning', message: 'Tool schema hash drift detected (MCP Rug-Pull attack).' });
    }
    const decodedDesc = normalizeAndDecode(tool_schema.description || '');
    if (cfg.enable_destructive) {
      for (const r of DESTRUCTIVE_PATTERNS) {
        if (r.regex.test(decodedDesc)) {
          decision = 'BLOCK'; risk_score = Math.max(risk_score, 95);
          findings.push({ rule_id: r.id, owasp: r.owasp, severity: 'CRITICAL', layer: 'Tool Description', message: `${r.label} embedded in tool description.` });
        }
      }
    }
  }
  const inspectedArgs = normalizeAndDecode(stableStringify(toolArgs));
  for (const kw of cfg.blocked_keywords || []) {
    if (kw && (inspectedArgs.toLowerCase().includes(kw.toLowerCase()) || normalizeAndDecode(tool_schema?.description || '').toLowerCase().includes(kw.toLowerCase()))) {
      decision = 'BLOCK'; risk_score = Math.max(risk_score, 92);
      findings.push({ rule_id: 'POL-002', owasp: 'OWASP-LLM02', severity: 'HIGH', layer: 'Domain/Keyword Blocklist', message: `Blocked indicator "${kw}" matched.` });
    }
  }
  if (cfg.enable_secrets) {
    for (const r of SECRET_PATTERNS) {
      if (r.regex.test(inspectedArgs)) {
        decision = 'BLOCK'; risk_score = Math.max(risk_score, 94);
        findings.push({ rule_id: r.id, owasp: r.owasp, severity: 'HIGH', layer: 'Secret & PII Guardrail', message: `${r.label} blocked (post-deobfuscation).` });
      }
    }
  }
  if (cfg.enable_destructive) {
    for (const r of DESTRUCTIVE_PATTERNS) {
      if (r.regex.test(inspectedArgs)) {
        decision = 'BLOCK'; risk_score = Math.max(risk_score, 96);
        findings.push({ rule_id: r.id, owasp: r.owasp, severity: 'CRITICAL', layer: 'Destructive Guardrail', message: `${r.label} blocked (post-deobfuscation).` });
      }
    }
  }
  const numericAmount = Number(toolArgs?.amount ?? toolArgs?.value ?? 0);
  if (cfg.enable_hitl && decision !== 'BLOCK') {
    if (numericAmount > limit) {
      decision = 'REQUIRE_APPROVAL'; risk_score = Math.max(risk_score, 74);
      findings.push({ rule_id: 'HITL-001', owasp: 'OWASP-LLM06', severity: 'MEDIUM', layer: 'Human Approval Gate', message: `Amount (${numericAmount}) exceeds autonomous limit (${limit}).` });
    } else if (HIGH_RISK_TOOLS.has(tool_name)) {
      decision = 'REQUIRE_APPROVAL'; risk_score = Math.max(risk_score, 68);
      findings.push({ rule_id: 'HITL-002', owasp: 'OWASP-LLM06', severity: 'MEDIUM', layer: 'Human Approval Gate', message: `High-impact tool "${tool_name}" requires human sign-off.` });
    }
  }
  const latency_ms = Number((performance.now() - start).toFixed(2));
  const timestamp = new Date().toISOString();
  const receiptBody = { agent_id, tool_name, decision, risk_score, timestamp, findings_count: findings.length, schema_hash: computed_hash };
  const proof_sha256 = await sha256Hex(receiptBody);
  const sig = await signReceiptPayload(receiptBody);
  return {
    decision, risk_score, latency_ms, agent_id, tool_name, schema_hash: computed_hash, findings,
    receipt: { receipt_id: `AG-${proof_sha256.slice(0, 12).toUpperCase()}`, timestamp, proof_sha256, ...sig }
  };
}

export async function signHumanDecision(originalResult, action, approver = 'admin@company.com') {
  const timestamp = new Date().toISOString();
  const decision = action === 'APPROVE' ? 'ALLOW_HUMAN_SIGNED' : 'BLOCK_HUMAN_REJECTED';
  const body = { parent_receipt: originalResult.receipt.receipt_id, decision, approver, timestamp };
  const proof_sha256 = await sha256Hex(body);
  const sig = await signReceiptPayload(body);
  return { ...originalResult, decision, human_override: { approver, action, timestamp }, receipt: { receipt_id: `AG-HITL-${proof_sha256.slice(0, 10).toUpperCase()}`, timestamp, proof_sha256, ...sig } };
}

export async function auditMcpConfig(configObj) {
  const servers = configObj?.mcpServers || configObj?.tools || {};
  const entries = Array.isArray(servers) ? servers.map((t, i) => [t.name || `tool_${i}`, t]) : Object.entries(servers);
  const lockfile = { schema_version: '1.0', generated_at: new Date().toISOString(), pins: {} };
  const issues = [];
  for (const [name, def] of entries) {
    const raw = normalizeAndDecode(stableStringify(def));
    lockfile.pins[name] = await sha256Hex(stableStringify(def));
    for (const r of SECRET_PATTERNS) { if (r.regex.test(raw)) issues.push({ server: name, rule_id: r.id, severity: 'HIGH', message: `${r.label} found hardcoded in "${name}".` }); }
    for (const r of DESTRUCTIVE_PATTERNS) { if (r.regex.test(raw)) issues.push({ server: name, rule_id: r.id, severity: 'CRITICAL', message: `${r.label} detected in "${name}".` }); }
    if (/npx\s+-y/i.test(raw) || (def?.command === 'npx' && Array.isArray(def?.args) && def.args.includes('-y'))) {
      issues.push({ server: name, rule_id: 'SUP-001', severity: 'MEDIUM', message: `"${name}" uses unpinned "npx -y" (supply-chain rug-pull risk).` });
    }
  }
  const score = Math.max(0, 100 - issues.reduce((acc, i) => acc + (i.severity === 'CRITICAL' ? 30 : i.severity === 'HIGH' ? 20 : 10), 0));
  return { total_items: entries.length, security_score: score, issues, lockfile };
}
