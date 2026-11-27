# Shell & Bash Security Audit for VS Code

Inspect `.sh`, `.bash`, `.zsh`, `.bashrc`, `.zshrc` and `Makefile` shell snippets in VS Code with zero network calls. Deployment scripts and CI helpers often hide `curl | bash` pipes, `eval` injection, unquoted variable expansions, missing strict mode and hardcoded tokens. This extension parses shell scripts locally in plain JavaScript with no cloud service and no subprocess execution.

![Shell & Bash Security Audit showing parsed commands, functions, variables and static security findings](https://github.com/theluckystrike/zovo-shell-security-auditor/raw/HEAD/images/screenshot.png)

## What it opens

- POSIX shell, Bash and Zsh scripts (`.sh`, `.bash`, `.zsh`).
- Shell profile and startup files (`.bashrc`, `.zshrc`).
- Build files with shell recipes (`Makefile`, `.mk`).

## The free part

- Summary bar: shows total statements, functions or targets, variables, strict-mode status and static security findings.
- Entries table: lists every shebang, strict-mode option, function, target, variable assignment and command with line number, scope, kind and risk status.
- Functions & Targets view: lists every shell function or Makefile target with line number and finding count.
- Variables & Exports view: lists variable assignments and `export` entries and flags potential hardcoded secrets.
- Security & Hygiene view: flags `curl | sh` and `wget | bash` pipes, `eval` injection, destructive `rm -rf` with unquoted variables, `chmod 777`, unquoted `$VAR` expansions, missing `set -euo pipefail`, insecure TLS flags (`curl -k`), plain `http://` URLs, legacy backticks and hardcoded `/tmp` paths.

## The Pro tools, with 1 free try

Pro adds the audit, diff and export steps: generate a Markdown security and hygiene audit for one script or a folder, compare two shell scripts in Markdown, or export Markdown and CSV security inventories locally. Your first try of each Pro tool is free. Zovo Pro is USD 19 once, and the team licence is USD 59.

## Why not plain text

Plain text editors do not highlight silent quoting bugs, remote pipe-to-shell commands or leaked tokens buried inside long CI scripts and Makefiles. A local security inspector puts functions, variables and static findings on one screen without running the script or installing external binaries.

## More tools by Zovo

See full docs and install options at [vscode.zovo.one/extensions/zovo-shell-security-auditor/](https://vscode.zovo.one/extensions/zovo-shell-security-auditor/), browse Open VSX builds at [vscode.zovo.one/open-vsx/](https://vscode.zovo.one/open-vsx/), view all Zovo extensions at [vscode.zovo.one](https://vscode.zovo.one/), or check [Zovo Pro](https://vscode.zovo.one/pro/).

Related offline Zovo tools: [YAML Tree & Schema Inspector](https://open-vsx.org/extension/zovo/zovo-yaml-tree-inspector), [Large JSON Viewer](https://open-vsx.org/extension/zovo/zovo-json-tree-viewer), [SARIF Viewer](https://open-vsx.org/extension/zovo/zovo-sarif-viewer).
