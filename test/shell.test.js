'use strict';
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const path = require('path');
const {
  parseShell,
  detectFormat,
  findUnquotedVars,
  buildAuditMarkdown,
  buildDiffMarkdown,
  buildInventoryCsv,
  buildInventoryMarkdown,
} = require('../src/shell');
const { ShellViewModel } = require('../src/view');
const { editorHtml, csp } = require('../src/html');

describe('Shell & Bash Security Audit parser and model', () => {
  const sampleSh = fs.readFileSync(path.join(__dirname, '..', 'samples', 'deploy.sh'));
  const sampleMk = fs.readFileSync(path.join(__dirname, '..', 'samples', 'Makefile'));

  it('detects pipe-to-shell, eval injection, secrets, rm -rf, chmod 777, insecure TLS, backticks, tmp and strict mode', () => {
    const parsed = parseShell(sampleSh, 'deploy.sh');
    assert.equal(parsed.meta.format, 'Bash Script');
    assert.equal(parsed.meta.strictMode, 'none');
    assert.ok(parsed.stats.funcCount >= 3);
    assert.ok(parsed.stats.varCount >= 3);
    assert.ok(parsed.findings.some((f) => f.rule === 'sh-pipe-to-shell'));
    assert.ok(parsed.findings.some((f) => f.rule === 'sh-eval-injection'));
    assert.ok(parsed.findings.some((f) => f.rule === 'sh-hardcoded-secret'));
    assert.ok(parsed.findings.some((f) => f.rule === 'sh-destructive-rm'));
    assert.ok(parsed.findings.some((f) => f.rule === 'sh-chmod-777'));
    assert.ok(parsed.findings.some((f) => f.rule === 'sh-insecure-tls'));
    assert.ok(parsed.findings.some((f) => f.rule === 'sh-insecure-http'));
    assert.ok(parsed.findings.some((f) => f.rule === 'sh-legacy-backticks'));
    assert.ok(parsed.findings.some((f) => f.rule === 'sh-predictable-tmp'));
    assert.ok(parsed.findings.some((f) => f.rule === 'sh-missing-strict-mode'));
    // Redacts secret in row output
    const secretRow = parsed.rows.find((r) => r.name === 'API_TOKEN');
    assert.ok(secretRow && secretRow.value.includes('redacted'));
  });

  it('parses clean Makefile without false-positive secret errors', () => {
    const parsed = parseShell(sampleMk, 'Makefile');
    assert.equal(parsed.meta.format, 'Makefile');
    assert.equal(parsed.stats.findingErrors, 0);
    assert.ok(parsed.funcItems.some((t) => t.name === 'build'));
    assert.ok(parsed.funcItems.some((t) => t.name === 'clean'));
  });

  it('recognizes strict mode set -euo pipefail', () => {
    const clean = '#!/usr/bin/env bash\nset -euo pipefail\necho "hello"\n';
    const parsed = parseShell(clean, 'clean.sh');
    assert.equal(parsed.meta.strictMode, 'strict (-euo pipefail)');
    assert.equal(parsed.findings.length, 0);
  });

  it('supports ShellViewModel filtering, pagination and detail', () => {
    const parsed = parseShell(sampleSh, 'deploy.sh');
    const vm = new ShellViewModel(parsed, 'deploy.sh', sampleSh.length);
    assert.equal(vm.totalCount(), parsed.rows.length);
    const fCount = vm.setFilter({ kind: 'findings', text: '' });
    assert.ok(fCount >= 5);
    const rows = vm.rows(0, 10);
    assert.equal(rows.length, Math.min(10, fCount));
    const det = vm.detail(rows[0].index);
    assert.ok(det && det.attrs.length > 0);
  });

  it('builds Markdown audit, diff, CSV and Markdown inventory', () => {
    const p1 = parseShell(sampleSh, 'deploy.sh');
    const p2 = parseShell(sampleMk, 'Makefile');
    const audit = buildAuditMarkdown([{ fileName: 'deploy.sh', parsed: p1 }]);
    assert.match(audit, /Shell Security & Hygiene Audit/);
    const diff = buildDiffMarkdown('deploy.sh', p1, 'Makefile', p2);
    assert.match(diff, /Shell Script Diff/);
    const csv = buildInventoryCsv(p1);
    assert.match(csv, /^line,kind,name,scope,security,value,risk/m);
    const inv = buildInventoryMarkdown(p1, 'deploy.sh');
    assert.match(inv, /Shell Security Inventory/);
  });

  it('generates strict CSP HTML and detects formats and unquoted vars', () => {
    const html = editorHtml({ cspSource: 'vscode-webview://x', script: 'v.js', styleUri: 'v.css', title: 'deploy.sh' });
    assert.match(html, /default-src 'none'/);
    assert.match(csp('vscode-webview://x', 'abc'), /script-src 'nonce-abc'/);
    assert.equal(detectFormat('.zshrc', ''), 'Zsh Script');
    assert.equal(detectFormat('Makefile', ''), 'Makefile');
    assert.deepEqual(findUnquotedVars('cp $SRC "$DST"'), ['SRC']);
    assert.deepEqual(findUnquotedVars('cp "$SRC" "$DST"'), []);
  });
});
