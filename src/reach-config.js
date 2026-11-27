'use strict';
module.exports = {
  prefix: 'zovoShellaudit',
  triesKey: 'zovoShellaudit.proTrial',
  slot: '#protools',
  tools: [
    { id: 'auditShell', title: 'Audit shell security and hygiene', command: 'zovoShellaudit.auditShell' },
    { id: 'diffShell', title: 'Compare two shell scripts', command: 'zovoShellaudit.diffShell' },
    { id: 'exportShellInventory', title: 'Export shell security inventory', command: 'zovoShellaudit.exportShellInventory' },
  ],
};
