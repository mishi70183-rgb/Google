#!/usr/bin/env node
import { spawn } from 'node:child_process';
import { appendFileSync, existsSync, readFileSync } from 'node:fs';
import { webcrypto } from 'node:crypto';
import readline from 'node:readline';

globalThis.crypto ??= webcrypto;
const { evaluateToolCall, DEFAULT_POLICY } = await import('../firewall.js');

const sepIdx = process.argv.indexOf('--');
if (sepIdx === -1 || sepIdx === process.argv.length - 1) {
  console.error('Usage: node cli/actiongate-proxy.mjs -- <mcp-server-cmd> [args...]');
  process.exit(1);
}

const policy = existsSync('actiongate.policy.json')
  ? { ...DEFAULT_POLICY, ...JSON.parse(readFileSync('actiongate.policy.json', 'utf8')) }
  : DEFAULT_POLICY;

const [cmd, ...args] = process.argv.slice(sepIdx + 1);
const child = spawn(cmd, args, { stdio: ['pipe', 'pipe', 'inherit'] });
child.stdout.pipe(process.stdout);
child.on('exit', (code) => process.exit(code ?? 0));

const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
let pending = Promise.resolve();

rl.on('line', (line) => {
  pending = pending.then(async () => {
    if (!line.trim()) return;
    let msg;
    try { msg = JSON.parse(line); } catch { child.stdin.write(line + '\n'); return; }
    if (msg.method === 'tools/call' && msg.params?.name) {
      const verdict = await evaluateToolCall({ agent_id: 'mcp-stdio-client', tool_name: msg.params.name, arguments: msg.params.arguments || {} }, policy);
      appendFileSync('actiongate-audit.jsonl', JSON.stringify(verdict) + '\n');
      if (verdict.decision !== 'ALLOW') {
        process.stdout.write(JSON.stringify({
          jsonrpc: '2.0', id: msg.id ?? null,
          error: { code: -32001, message: `Blocked by ActionGate (${verdict.decision}): ${verdict.findings.map((f) => f.message).join('; ')}`, data: { receipt_id: verdict.receipt.receipt_id, proof_sha256: verdict.receipt.proof_sha256 } }
        }) + '\n');
        return;
      }
    }
    child.stdin.write(line + '\n');
  });
});
rl.on('close', () => pending.then(() => child.stdin.end()));
