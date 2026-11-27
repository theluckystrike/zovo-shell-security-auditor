'use strict';
// Offline shell script (.sh, .bash, .zsh, .bashrc, .zshrc) and Makefile security, injection, quoting and secret hygiene parser.
// Pure JavaScript, zero dependencies, zero network calls, zero subprocesses.

const SECRET_VAR_RE = /(PASSWORD|PASSWD|SECRET|API_?KEY|ACCESS_?KEY|PRIVATE_?KEY|CLIENT_?SECRET|AUTH_?TOKEN|BEARER|TOKEN|DSN|AWS_SECRET)/i;
const SECRET_VALUE_RE = /\b(sk-[A-Za-z0-9]{16,}|ghp_[A-Za-z0-9]{20,}|gho_[A-Za-z0-9]{20,}|glpat-[A-Za-z0-9_-]{20,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{30,}|xox[baprs]-[A-Za-z0-9-]{10,}|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}|Bearer\s+[A-Za-z0-9._-]{16,})\b/;
const TEMPLATE_RE = /(\$\{|\$[A-Za-z_]|REPLACE_ME|CHANGE_ME|YOUR_|EXAMPLE|DUMMY|REDACTED|\*{3,}|<[^>]+>)/i;
const PIPE_TO_SHELL_RE = /\b(curl|wget)\b[^|]*\|\s*(sudo\s+)?(\/usr\/bin\/|\/bin\/)?(ba|z|da|k|a)?sh\b/i;
const EVAL_INJECT_RE = /(^|[;&|]\s*)\beval\s+.*(\$|\`)/;
const RM_RF_RE = /\brm\s+(-[a-zA-Z]*r[a-zA-Z]*f|-[a-zA-Z]*f[a-zA-Z]*r|-r\s+-f|-f\s+-r)\s+([^\s;#|&]+)/;
const CHMOD_777_RE = /\bchmod\s+(-[a-zA-Z]+\s+)*(0?777|a\+rwx|ugo\+rwx)\b/;
const INSECURE_TLS_RE = /(\bcurl\b[^\n]*(\s-k\b|\s--insecure\b)|\bwget\b[^\n]*--no-check-certificate\b|\bssh\b[^\n]*StrictHostKeyChecking=no\b)/i;
const HTTP_URL_RE = /\bhttp:\/\/(?!localhost\b|127\.0\.0\.1\b|0\.0\.0\.0\b|\[::1\]|example\.com\b)[^\s'"`]+/i;
const TMP_WRITE_RE = /(>|tee\s+(-a\s+)?)\s*\/tmp\/[A-Za-z0-9._-]+/;
const BACKTICK_RE = /`[^`]+`/;
const SUDO_RE = /(^|[;&|]\s*)sudo\b/;

function detectFormat(fileName, firstLine) {
  const lower = String(fileName || '').toLowerCase();
  if (lower === 'makefile' || lower.endsWith('.mk')) return 'Makefile';
  if (lower.endsWith('.zsh') || lower === '.zshrc') return 'Zsh Script';
  if (lower.endsWith('.bash') || lower === '.bashrc') return 'Bash Script';
  if (firstLine && /zsh/i.test(firstLine)) return 'Zsh Script';
  if (firstLine && /bash/i.test(firstLine)) return 'Bash Script';
  return 'Shell Script (.sh)';
}

function stripComment(line) {
  let inSingle = false;
  let inDouble = false;
  for (let i = 0; i < line.length; i += 1) {
    const ch = line[i];
    if (ch === "'" && !inDouble) inSingle = !inSingle;
    else if (ch === '"' && !inSingle && line[i - 1] !== '\\') inDouble = !inDouble;
    else if (ch === '#' && !inSingle && !inDouble && (i === 0 || /\s/.test(line[i - 1]))) {
      return line.slice(0, i).trimEnd();
    }
  }
  return line.trimEnd();
}

function findUnquotedVars(code) {
  // Finds $VAR or ${VAR} outside single and double quotes, excluding arithmetic $((...)) and assignment LHS.
  const hits = [];
  let inSingle = false;
  let inDouble = false;
  for (let i = 0; i < code.length; i += 1) {
    const ch = code[i];
    if (ch === "'" && !inDouble) { inSingle = !inSingle; continue; }
    if (ch === '"' && !inSingle && code[i - 1] !== '\\') { inDouble = !inDouble; continue; }
    if (!inSingle && !inDouble && ch === '$') {
      const rest = code.slice(i);
      if (rest.startsWith('$((') || rest.startsWith('$(')) continue;
      const m = rest.match(/^\$(?:\{([A-Za-z_][A-Za-z0-9_]*)\}|([A-Za-z_][A-Za-z0-9_]*))/);
      if (m) {
        const varName = m[1] || m[2];
        // Ignore right-hand side of simple VAR=$OTHER when no spaces follow or inside [[ ... ]]
        const before = code.slice(0, i);
        if (/\[\[\s*[^\]]*$/.test(before)) continue;
        if (/^[A-Za-z_][A-Za-z0-9_]*=$/.test(before.trim())) continue;
        hits.push(varName);
      }
    }
  }
  return [...new Set(hits)];
}

function unquoteScalar(val) {
  const s = String(val || '').trim();
  if ((s.startsWith('"') && s.endsWith('"') && s.length >= 2) || (s.startsWith("'") && s.endsWith("'") && s.length >= 2)) {
    return s.slice(1, -1);
  }
  return s;
}

function parseShell(input, fileName = 'deploy.sh') {
  const text = Buffer.isBuffer(input) ? input.toString('utf8') : String(input || '');
  const lines = text.split(/\r?\n/);
  const firstNonEmpty = lines.find((l) => l.trim().length > 0) || '';
  const format = detectFormat(fileName, firstNonEmpty);
  const isMakefile = format === 'Makefile';

  const rows = [];
  const findings = [];
  const funcItems = [];
  const varItems = [];
  const hygieneItems = [];

  let shebang = '';
  let hasSetE = false;
  let hasSetU = false;
  let hasPipefail = false;
  let currentScope = 'global';
  let currentFunc = null;
  let braceDepth = 0;

  function pushFinding(f) {
    findings.push(f);
    hygieneItems.push({
      line: f.line,
      target: f.target,
      check: f.rule,
      status: f.severity,
      detail: f.message,
    });
  }

  for (let i = 0; i < lines.length; i += 1) {
    const rawLine = lines[i];
    const lineNo = i + 1;
    const trimmed = rawLine.trim();
    if (!trimmed) continue;

    // Shebang
    if (lineNo === 1 && trimmed.startsWith('#!')) {
      shebang = trimmed.slice(2).trim();
      rows.push({
        index: rows.length,
        line: lineNo,
        name: 'shebang',
        scope: 'header',
        kind: 'shebang',
        value: shebang,
        security: 'interpreter',
        badge: 'shebang',
        risk: 'ok',
        errorCount: 0,
        warningCount: 0,
        raw: rawLine,
        findings: [],
        attrs: [
          { key: 'Line', value: String(lineNo) },
          { key: 'Kind', value: 'shebang' },
          { key: 'Interpreter', value: shebang },
        ],
      });
      continue;
    }

    if (trimmed.startsWith('#')) continue;

    const code = isMakefile ? stripComment(rawLine.replace(/^\t[@+-]*/, '')) : stripComment(trimmed);
    if (!code.trim()) continue;

    let kind = 'command';
    let name = code.trim().split(/\s+/)[0];
    let value = code.trim();
    let badge = '';
    let security = 'command';
    const lineFindings = [];

    if (isMakefile) {
      const targetMatch = !rawLine.startsWith('\t') && code.match(/^([A-Za-z0-9_./-]+)\s*:(?!=)\s*(.*)$/);
      const makeVarMatch = !rawLine.startsWith('\t') && code.match(/^([A-Za-z_][A-Za-z0-9_]*)\s*[:+?]?=\s*(.*)$/);
      if (targetMatch) {
        kind = 'target';
        name = targetMatch[1];
        value = targetMatch[2] || '(no prerequisites)';
        currentScope = name;
        badge = 'target';
        security = 'makefile-target';
        currentFunc = { line: lineNo, name, kind: 'target', scope: 'Makefile', findingCount: 0, detail: value };
        funcItems.push(currentFunc);
      } else if (makeVarMatch) {
        kind = 'variable';
        name = makeVarMatch[1];
        value = makeVarMatch[2].trim();
        badge = 'var';
        security = 'make-var';
        const isSecretKey = SECRET_VAR_RE.test(name);
        const isSecretVal = SECRET_VALUE_RE.test(value);
        const isSafeTemplate = TEMPLATE_RE.test(value) || value === '';
        let status = 'ok';
        if ((isSecretKey && value.length >= 6 && !isSafeTemplate) || isSecretVal) {
          status = 'error';
          const f = {
            severity: 'error',
            category: 'Secrets',
            rule: 'sh-hardcoded-secret',
            line: lineNo,
            target: name,
            message: `Variable "${name}" appears to contain a hardcoded secret or token.`,
          };
          lineFindings.push(f);
          pushFinding(f);
        }
        varItems.push({ line: lineNo, name, exported: false, scope: currentScope, status, value: status === 'error' ? '(redacted)' : value.slice(0, 60) });
      } else if (rawLine.startsWith('\t')) {
        kind = 'command';
        badge = 'recipe';
        security = 'make-recipe';
      }
    } else {
      // Track brace depth for shell functions
      if (currentFunc && trimmed === '}') {
        braceDepth = Math.max(0, braceDepth - 1);
        if (braceDepth === 0) {
          currentScope = 'global';
          currentFunc = null;
        }
        continue;
      }

      // Function definition
      const fnMatch = code.match(/^(?:function\s+)?([A-Za-z_][A-Za-z0-9_-]*)\s*\(\s*\)\s*\{?/) || code.match(/^function\s+([A-Za-z_][A-Za-z0-9_-]*)\s*\{/);
      if (fnMatch) {
        kind = 'function';
        name = fnMatch[1];
        value = code.trim();
        currentScope = name;
        braceDepth = 1;
        badge = 'fn';
        security = 'function';
        currentFunc = { line: lineNo, name, kind: 'function', scope: 'script', findingCount: 0, detail: value };
        funcItems.push(currentFunc);
      } else if (/^set\s+/.test(code)) {
        kind = 'strict-mode';
        name = 'set';
        value = code.trim();
        badge = 'strict';
        security = 'shell-option';
        if (/\s-[a-zA-Z]*e/.test(code) || /errexit/.test(code)) hasSetE = true;
        if (/\s-[a-zA-Z]*u/.test(code) || /nounset/.test(code)) hasSetU = true;
        if (/pipefail/.test(code)) hasPipefail = true;
      } else {
        const assignMatch = code.match(/^(?:(export|local|readonly|declare(?:\s+-[a-zA-Z]+)?)\s+)?([A-Za-z_][A-Za-z0-9_]*)=(.*)$/);
        if (assignMatch) {
          kind = 'variable';
          const modifier = assignMatch[1] || '';
          name = assignMatch[2];
          value = assignMatch[3].trim();
          badge = modifier ? modifier.split(/\s+/)[0] : 'var';
          security = modifier.startsWith('export') ? 'exported-var' : 'variable';
          const unq = unquoteScalar(value);
          const isSecretKey = SECRET_VAR_RE.test(name);
          const isSecretVal = SECRET_VALUE_RE.test(unq);
          const isSafeTemplate = TEMPLATE_RE.test(value) || unq === '';
          let status = 'ok';
          if ((isSecretKey && unq.length >= 6 && !isSafeTemplate) || isSecretVal) {
            status = 'error';
            const f = {
              severity: 'error',
              category: 'Secrets',
              rule: 'sh-hardcoded-secret',
              line: lineNo,
              target: name,
              message: `Variable "${name}" appears to contain a hardcoded secret or token.`,
            };
            lineFindings.push(f);
            pushFinding(f);
          }
          varItems.push({
            line: lineNo,
            name,
            exported: modifier.startsWith('export'),
            scope: currentScope,
            status,
            value: status === 'error' ? '(redacted)' : value.slice(0, 60),
          });
          if (BACKTICK_RE.test(value)) {
            const f = {
              severity: 'warning',
              category: 'Quoting',
              rule: 'sh-legacy-backticks',
              line: lineNo,
              target: name,
              message: 'Legacy backtick command substitution. Prefer "$(...)" for safer nesting and quoting.',
            };
            lineFindings.push(f);
            pushFinding(f);
          }
        }
      }
    }

    // Security rules for commands and recipes
    if (kind === 'command') {
      if (PIPE_TO_SHELL_RE.test(code)) {
        const f = {
          severity: 'error',
          category: 'Injection',
          rule: 'sh-pipe-to-shell',
          line: lineNo,
          target: name,
          message: 'Remote script piped directly into a shell interpreter (curl/wget | sh). Download and verify checksums first.',
        };
        lineFindings.push(f);
        pushFinding(f);
      }
      if (EVAL_INJECT_RE.test(code)) {
        const f = {
          severity: 'error',
          category: 'Injection',
          rule: 'sh-eval-injection',
          line: lineNo,
          target: 'eval',
          message: 'Dynamic eval with variable or command expansion risks arbitrary code injection.',
        };
        lineFindings.push(f);
        pushFinding(f);
      }
      const rmMatch = code.match(RM_RF_RE);
      if (rmMatch) {
        const arg = rmMatch[2];
        if (arg === '/' || arg === '/*' || /^\$[A-Za-z_{]/.test(arg) || /^"\$[A-Za-z_{].*\/?"$/.test(arg)) {
          const isUnquotedVar = /^\$[A-Za-z_{]/.test(arg);
          if (arg === '/' || arg === '/*' || isUnquotedVar) {
            const f = {
              severity: 'error',
              category: 'Safety',
              rule: 'sh-destructive-rm',
              line: lineNo,
              target: 'rm -rf',
              message: `Destructive "rm -rf ${arg}" with unquoted variable or root path. Quote and guard with "\${VAR:?}" first.`,
            };
            lineFindings.push(f);
            pushFinding(f);
          }
        }
      }
      if (CHMOD_777_RE.test(code)) {
        const f = {
          severity: 'warning',
          category: 'Permissions',
          rule: 'sh-chmod-777',
          line: lineNo,
          target: 'chmod',
          message: 'World-writable permissions (chmod 777 / a+rwx). Use least-privilege modes such as 755 or 600.',
        };
        lineFindings.push(f);
        pushFinding(f);
      }
      if (INSECURE_TLS_RE.test(code)) {
        const f = {
          severity: 'warning',
          category: 'Transport',
          rule: 'sh-insecure-tls',
          line: lineNo,
          target: name,
          message: 'TLS or SSH host verification is disabled (-k, --insecure, --no-check-certificate or StrictHostKeyChecking=no).',
        };
        lineFindings.push(f);
        pushFinding(f);
      }
      if (HTTP_URL_RE.test(code)) {
        const f = {
          severity: 'warning',
          category: 'Transport',
          rule: 'sh-insecure-http',
          line: lineNo,
          target: name,
          message: 'Plain http:// URL used outside localhost. Prefer https:// to prevent tampering.',
        };
        lineFindings.push(f);
        pushFinding(f);
      }
      if (BACKTICK_RE.test(code)) {
        const f = {
          severity: 'warning',
          category: 'Quoting',
          rule: 'sh-legacy-backticks',
          line: lineNo,
          target: name,
          message: 'Legacy backtick command substitution. Prefer "$(...)" for safer nesting and quoting.',
        };
        lineFindings.push(f);
        pushFinding(f);
      }
      if (TMP_WRITE_RE.test(code) && !/\bmktemp\b/.test(code)) {
        const f = {
          severity: 'warning',
          category: 'Filesystem',
          rule: 'sh-predictable-tmp',
          line: lineNo,
          target: '/tmp',
          message: 'Hardcoded /tmp file path without mktemp risks symlink or race-condition attacks.',
        };
        lineFindings.push(f);
        pushFinding(f);
      }
      if (SECRET_VALUE_RE.test(code) && !TEMPLATE_RE.test(code)) {
        const f = {
          severity: 'error',
          category: 'Secrets',
          rule: 'sh-hardcoded-secret',
          line: lineNo,
          target: name,
          message: 'Command contains a token or API key pattern that looks like a hardcoded secret.',
        };
        lineFindings.push(f);
        pushFinding(f);
      }
      if (!isMakefile) {
        const unquoted = findUnquotedVars(code);
        if (unquoted.length > 0 && !lineFindings.some((f) => f.rule === 'sh-destructive-rm')) {
          const f = {
            severity: 'warning',
            category: 'Quoting',
            rule: 'sh-unquoted-var',
            line: lineNo,
            target: `$${unquoted[0]}`,
            message: `Unquoted variable expansion ($${unquoted.join(', $')}) risks word splitting and globbing. Wrap in double quotes.`,
          };
          lineFindings.push(f);
          pushFinding(f);
        }
      }
      if (SUDO_RE.test(code) && badge === '') {
        badge = 'sudo';
      }
      if (/\|/.test(code) && badge === '') {
        badge = 'pipe';
      }
    }

    const errorCount = lineFindings.filter((f) => f.severity === 'error').length;
    const warningCount = lineFindings.filter((f) => f.severity === 'warning').length;
    if (currentFunc && (errorCount > 0 || warningCount > 0)) {
      currentFunc.findingCount += errorCount + warningCount;
    }

    const risk = errorCount > 0 ? `${errorCount} error(s)` : (warningCount > 0 ? `${warningCount} warning(s)` : 'ok');
    const displayVal = lineFindings.some((f) => f.rule === 'sh-hardcoded-secret')
      ? '(redacted secret)'
      : (value.length > 90 ? `${value.slice(0, 87)}...` : value);

    rows.push({
      index: rows.length,
      line: lineNo,
      name,
      scope: currentScope,
      kind,
      value: displayVal,
      security,
      badge,
      risk,
      errorCount,
      warningCount,
      raw: lineFindings.some((f) => f.rule === 'sh-hardcoded-secret') ? '(redacted line containing secret)' : rawLine,
      findings: lineFindings,
      attrs: [
        { key: 'Line', value: String(lineNo) },
        { key: 'Kind', value: kind },
        { key: 'Scope', value: currentScope },
        { key: 'Command / Name', value: name },
        { key: 'Risk', value: risk },
      ],
    });
  }

  // Script-level strict mode check (non-Makefile, non-rc files with commands)
  const lowerName = String(fileName || '').toLowerCase();
  const isRcFile = lowerName === '.bashrc' || lowerName === '.zshrc';
  const strictMode = hasSetE && hasSetU && hasPipefail
    ? 'strict (-euo pipefail)'
    : (hasSetE ? 'partial (set -e)' : 'none');

  if (!isMakefile && !isRcFile && rows.some((r) => r.kind === 'command') && !hasSetE) {
    pushFinding({
      severity: 'warning',
      category: 'Reliability',
      rule: 'sh-missing-strict-mode',
      line: 1,
      target: fileName,
      message: 'Script does not enable strict mode (set -euo pipefail). Unhandled errors may continue silently.',
    });
  }

  const findingErrors = findings.filter((f) => f.severity === 'error').length;
  const findingWarnings = findings.filter((f) => f.severity === 'warning').length;

  return {
    meta: {
      format,
      shebang: shebang || '(none)',
      strictMode,
      isMakefile,
    },
    totalLines: lines.length,
    rows,
    funcItems,
    varItems,
    hygieneItems,
    findings,
    stats: {
      rowCount: rows.length,
      funcCount: funcItems.length,
      varCount: varItems.length,
      hygieneCount: hygieneItems.length,
      findingErrors,
      findingWarnings,
    },
  };
}

function buildAuditMarkdown(entries) {
  const out = ['# Shell Security & Hygiene Audit', ''];
  let totalErrors = 0;
  let totalWarnings = 0;
  for (const e of entries) {
    totalErrors += e.parsed.stats.findingErrors;
    totalWarnings += e.parsed.stats.findingWarnings;
  }
  out.push(`- **Files scanned:** ${entries.length}`);
  out.push(`- **Total errors:** ${totalErrors}`);
  out.push(`- **Total warnings:** ${totalWarnings}`);
  out.push('');
  for (const e of entries) {
    const p = e.parsed;
    out.push(`## ${e.fileName}`);
    out.push('');
    out.push(`- Format: ${p.meta.format} | Shebang: \`${p.meta.shebang}\` | Strict mode: ${p.meta.strictMode}`);
    out.push(`- Entries: ${p.stats.rowCount} | Functions/Targets: ${p.stats.funcCount} | Variables: ${p.stats.varCount}`);
    out.push('');
    if (!p.findings.length) {
      out.push('No static security findings.');
    } else {
      out.push('| Severity | Rule | Line | Target | Message |');
      out.push('| --- | --- | ---: | --- | --- |');
      for (const f of p.findings) {
        out.push(`| ${f.severity.toUpperCase()} | \`${f.rule}\` | ${f.line} | \`${f.target}\` | ${f.message} |`);
      }
    }
    out.push('');
  }
  return out.join('\n');
}

function buildDiffMarkdown(leftName, left, rightName, right) {
  const leftFuncs = new Set(left.funcItems.map((f) => f.name));
  const rightFuncs = new Set(right.funcItems.map((f) => f.name));
  const addedFuncs = [...rightFuncs].filter((x) => !leftFuncs.has(x));
  const removedFuncs = [...leftFuncs].filter((x) => !rightFuncs.has(x));

  const leftVars = new Set(left.varItems.map((v) => v.name));
  const rightVars = new Set(right.varItems.map((v) => v.name));
  const addedVars = [...rightVars].filter((x) => !leftVars.has(x));
  const removedVars = [...leftVars].filter((x) => !rightVars.has(x));

  const out = [
    `# Shell Script Diff: ${leftName} vs ${rightName}`,
    '',
    '| Metric | Baseline | Comparison | Delta |',
    '| --- | ---: | ---: | ---: |',
    `| Entries | ${left.stats.rowCount} | ${right.stats.rowCount} | ${right.stats.rowCount - left.stats.rowCount} |`,
    `| Functions / Targets | ${left.stats.funcCount} | ${right.stats.funcCount} | ${right.stats.funcCount - left.stats.funcCount} |`,
    `| Variables | ${left.stats.varCount} | ${right.stats.varCount} | ${right.stats.varCount - left.stats.varCount} |`,
    `| Security Errors | ${left.stats.findingErrors} | ${right.stats.findingErrors} | ${right.stats.findingErrors - left.stats.findingErrors} |`,
    `| Security Warnings | ${left.stats.findingWarnings} | ${right.stats.findingWarnings} | ${right.stats.findingWarnings - left.stats.findingWarnings} |`,
    '',
    `## Functions & Targets`,
    `- Added: ${addedFuncs.length ? addedFuncs.map((x) => `\`${x}\``).join(', ') : '(none)'}`,
    `- Removed: ${removedFuncs.length ? removedFuncs.map((x) => `\`${x}\``).join(', ') : '(none)'}`,
    '',
    `## Variables`,
    `- Added: ${addedVars.length ? addedVars.map((x) => `\`${x}\``).join(', ') : '(none)'}`,
    `- Removed: ${removedVars.length ? removedVars.map((x) => `\`${x}\``).join(', ') : '(none)'}`,
    '',
  ];
  return out.join('\n');
}

function csvCell(v) {
  const s = String(v == null ? '' : v);
  return /[",\r\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}

function buildInventoryCsv(parsed) {
  const lines = ['line,kind,name,scope,security,value,risk'];
  for (const r of parsed.rows) {
    lines.push([r.line, r.kind, r.name, r.scope, r.security, r.value, r.risk].map(csvCell).join(','));
  }
  return `${lines.join('\n')}\n`;
}

function buildInventoryMarkdown(parsed, fileName) {
  const out = [
    `# Shell Security Inventory: ${fileName}`,
    '',
    `- Format: ${parsed.meta.format}`,
    `- Shebang: \`${parsed.meta.shebang}\``,
    `- Strict Mode: ${parsed.meta.strictMode}`,
    `- Total Entries: ${parsed.stats.rowCount}`,
    `- Errors: ${parsed.stats.findingErrors} | Warnings: ${parsed.stats.findingWarnings}`,
    '',
    '| Line | Kind | Scope | Name | Risk |',
    '| ---: | --- | --- | --- | --- |',
  ];
  for (const r of parsed.rows) {
    out.push(`| ${r.line} | ${r.kind} | \`${r.scope}\` | \`${r.name}\` | ${r.risk} |`);
  }
  out.push('');
  return out.join('\n');
}

module.exports = {
  parseShell,
  detectFormat,
  findUnquotedVars,
  buildAuditMarkdown,
  buildDiffMarkdown,
  buildInventoryCsv,
  buildInventoryMarkdown,
};
