// SHIKARI VS Code extension — thin CLI wrapper.
// It spawns the `shikari` binary (config: shikari.binaryPath) in the
// workspace folder and streams its output to the SHIKARI channel.
// It never embeds secrets, never passes a key, and hunt/auto are
// always --safe. See plan/28-THREE-SURFACES.md.
const vscode = require('vscode');
const { spawn } = require('child_process');
const http = require('http');

function getConfig() {
  const cfg = vscode.workspace.getConfiguration('shikari');
  return {
    binary: cfg.get('binaryPath', 'shikari'),
    port: cfg.get('dashboardPort', 8765),
  };
}

function workspaceFolder() {
  const folders = vscode.workspace.workspaceFolders;
  if (!folders || folders.length === 0) {
    vscode.window.showErrorMessage('SHIKARI: open a folder first (the scan directory, with config/scope.yaml).');
    return null;
  }
  return folders[0].uri.fsPath;
}

// runShikari spawns the binary with the given args and streams
// stdout/stderr to the SHIKARI output channel.
function runShikari(args, channel) {
  const { binary } = getConfig();
  const cwd = workspaceFolder();
  if (!cwd) {
    return Promise.resolve(false);
  }
  channel.show(true);
  channel.appendLine('$ shikari ' + args.join(' '));
  return new Promise((resolve) => {
    const child = spawn(binary, args, { cwd, shell: false });
    child.stdout.on('data', (d) => channel.append(d.toString()));
    child.stderr.on('data', (d) => channel.append(d.toString()));
    child.on('error', (err) => {
      channel.appendLine('SHIKARI: could not start the binary (' + err.message + ').');
      vscode.window.showErrorMessage(
        'SHIKARI: binary not found at "' + binary + '". Set shikari.binaryPath or put shikari on PATH.'
      );
      resolve(false);
    });
    child.on('close', (code) => {
      channel.appendLine('SHIKARI: exit code ' + code);
      resolve(code === 0);
    });
  });
}

// runShikariWithStdin is runShikari with stdin content: the
// pasted cookie goes to the child's stdin only. The input is
// never written to the output channel or any file.
function runShikariWithStdin(args, input, channel) {
  const { binary } = getConfig();
  const cwd = workspaceFolder();
  if (!cwd) {
    return Promise.resolve(false);
  }
  channel.show(true);
  channel.appendLine('$ shikari ' + args.join(' ') + ' <paste: hidden>');
  return new Promise((resolve) => {
    const child = spawn(binary, args, { cwd, shell: false });
    child.stdout.on('data', (d) => channel.append(d.toString()));
    child.stderr.on('data', (d) => channel.append(d.toString()));
    child.on('error', (err) => {
      channel.appendLine('SHIKARI: could not start the binary (' + err.message + ').');
      vscode.window.showErrorMessage(
        'SHIKARI: binary not found at "' + binary + '". Set shikari.binaryPath or put shikari on PATH.'
      );
      resolve(false);
    });
    child.on('close', (code) => {
      channel.appendLine('SHIKARI: exit code ' + code);
      resolve(code === 0);
    });
    child.stdin.end(input);
  });
}

// serveStatus checks whether `shikari serve` is already answering on
// 127.0.0.1:<port>. Resolves true on any HTTP response (any status),
// false on connection failure / timeout.
function serveStatus(port, timeoutMs) {
  return new Promise((resolve) => {
    const req = http.get(
      { host: '127.0.0.1', port, path: '/api/status', timeout: timeoutMs },
      (res) => {
        res.resume();
        resolve(true);
      }
    );
    req.on('timeout', () => {
      req.destroy();
      resolve(false);
    });
    req.on('error', () => resolve(false));
  });
}

// ensureServe makes sure `shikari serve` is running on 127.0.0.1:<port>.
// It reuses a running server (checked via /api/status), otherwise spawns
// the binary in the background and polls until it answers. If spawning
// fails, it falls back to the visible-terminal approach used by the
// "Start Dashboard" command. Returns true when the server answers,
// false otherwise (and shows the error). `spawned` records the child
// this extension started, so deactivate() can stop it.
let serveChild = null;

async function ensureServe(channel) {
  const { binary, port } = getConfig();
  if (await serveStatus(port, 1500)) {
    return true;
  }
  const cwd = workspaceFolder();
  if (!cwd) {
    return false;
  }
  channel.appendLine('SHIKARI: dashboard not running on 127.0.0.1:' + port + ' — starting it...');
  const child = spawn(binary, ['serve', '--addr', '127.0.0.1:' + port, '--dir', '.'], {
    cwd,
    shell: false,
    detached: false,
  });
  let spawnFailed = false;
  child.on('error', (err) => {
    spawnFailed = true;
    channel.appendLine('SHIKARI: could not start serve in background (' + err.message + ').');
  });
  child.stdout.on('data', (d) => channel.append(d.toString()));
  child.stderr.on('data', (d) => channel.append(d.toString()));
  child.on('close', (code) => {
    if (serveChild === child) {
      serveChild = null;
    }
    channel.appendLine('SHIKARI: dashboard server exited (code ' + code + ').');
  });

  // Poll /api/status until the server answers (up to ~10 s).
  for (let i = 0; i < 20; i++) {
    await new Promise((r) => setTimeout(r, 500));
    if (spawnFailed) {
      break;
    }
    if (await serveStatus(port, 1000)) {
      serveChild = child;
      return true;
    }
  }

  if (spawnFailed) {
    // Fallback: visible terminal, same as "Start Dashboard".
    const term = vscode.window.createTerminal({ name: 'SHIKARI dashboard', cwd });
    term.show();
    term.sendText(binary + ' serve --addr 127.0.0.1:' + port + ' --dir .');
    for (let i = 0; i < 10; i++) {
      await new Promise((r) => setTimeout(r, 500));
      if (await serveStatus(port, 1000)) {
        return true;
      }
    }
  }

  vscode.window.showErrorMessage(
    'SHIKARI: dashboard did not start on http://127.0.0.1:' + port +
      '/ — check the SHIKARI output channel, then run "SHIKARI: Start Dashboard" and retry.'
  );
  return false;
}

function activate(context) {
  const channel = vscode.window.createOutputChannel('SHIKARI');
  let dashboardPanel = null;

  const discover = vscode.commands.registerCommand('shikari.discover', async () => {
    await runShikari(['discover'], channel);
  });

  const hunt = vscode.commands.registerCommand('shikari.hunt', async () => {
    // --safe is hardcoded: the IDE can never start an unsafe hunt.
    // Explicit module list (main.go: `hunt` without --modules defaults
    // to a01,a05,bugclasses, which would drop h02/h16/packs/ai-pack),
    // with bugclasses appended so the 46 bug-class hunters run too,
    // and psw so the 15 PortSwigger hunters run too (final-test F5:
    // the IDE hunt was silently skipping all of plan/58).
    await runShikari(
      ['hunt', '--modules', 'a01,a05,h02,h16_clientside,pack-live,pack-inventory,ai-pack,bugclasses,psw', '--safe'],
      channel
    );
  });

  const report = vscode.commands.registerCommand('shikari.report', async () => {
    const ok = await runShikari(['report'], channel);
    if (!ok) {
      return;
    }
    const cwd = workspaceFolder();
    if (!cwd) {
      return;
    }
    const uri = vscode.Uri.joinPath(vscode.Uri.file(cwd), 'reports', 'report.md');
    try {
      const doc = await vscode.workspace.openTextDocument(uri);
      await vscode.window.showTextDocument(doc);
    } catch (e) {
      vscode.window.showErrorMessage('SHIKARI: could not open reports/report.md (' + e.message + ').');
    }
  });

  const serve = vscode.commands.registerCommand('shikari.serve', async () => {
    const { binary, port } = getConfig();
    const cwd = workspaceFolder();
    if (!cwd) {
      return;
    }
    const term = vscode.window.createTerminal({ name: 'SHIKARI dashboard', cwd });
    term.show();
    term.sendText(binary + ' serve --addr 127.0.0.1:' + port + ' --dir .');
    vscode.window.showInformationMessage(
      'SHIKARI dashboard starting at http://127.0.0.1:' + port + '/ (stop it in the terminal).'
    );
  });

  const dashboard = vscode.commands.registerCommand('shikari.dashboard', async () => {
    const { port } = getConfig();
    if (dashboardPanel) {
      dashboardPanel.reveal(vscode.ViewColumn.One);
      return;
    }
    const ok = await ensureServe(channel);
    if (!ok) {
      return; // ensureServe already showed the error — no blank panel.
    }
    dashboardPanel = vscode.window.createWebviewPanel(
      'shikariDashboard',
      'SHIKARI Dashboard',
      vscode.ViewColumn.One,
      { enableScripts: false, retainContextWhenHidden: true }
    );
    dashboardPanel.onDidDispose(() => {
      dashboardPanel = null;
    });
    // The panel only frames the dashboard served by `shikari serve`
    // (dashboard/index.html, redesigned separately) — no HTML is
    // duplicated here. CSP allows framing the local server and nothing
    // else remote.
    dashboardPanel.webview.html =
      '<!DOCTYPE html>\n' +
      '<html lang="en">\n' +
      '<head>\n' +
      '<meta charset="utf-8">\n' +
      '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; frame-src http://127.0.0.1:*; style-src \'unsafe-inline\';">\n' +
      '<style>html,body{margin:0;padding:0;height:100%;overflow:hidden}iframe{border:0;width:100%;height:100%}</style>\n' +
      '</head>\n' +
      '<body>\n' +
      '<iframe src="http://127.0.0.1:' + port + '/"></iframe>\n' +
      '</body>\n' +
      '</html>';
  });

  const auto = vscode.commands.registerCommand('shikari.auto', async () => {
    const picked = await vscode.window.showOpenDialog({
      canSelectFiles: true,
      canSelectFolders: false,
      canSelectMany: false,
      openLabel: 'Run SHIKARI auto on this targets file',
      filters: { Targets: ['txt', 'json', 'md'] },
    });
    if (!picked || picked.length === 0) {
      return; // user cancelled the picker — do nothing.
    }
    // --safe is hardcoded: auto can never run an unsafe pipeline.
    // auto's own default module set already includes bugclasses
    // (main.go: cmdAuto usage), so no --modules flag is needed.
    await runShikari(['auto', '--targets', picked[0].fsPath, '--safe'], channel);
  });

  // Cookie editor (plan/56): input box for a paste, file picker
  // for a .json upload. The pasted value goes to the CLI over the
  // child process's stdin (never into the output channel, never
  // into a file the extension writes) — `shikari auth` stores it
  // 0600 and prints only the masked confirmation.
  const addSession = vscode.commands.registerCommand('shikari.addSession', async () => {
    const role = await vscode.window.showInputBox({
      prompt: 'SHIKARI: test-account role for this session (e.g. test-a)',
      placeHolder: 'test-a',
      ignoreFocusOut: true,
    });
    if (!role) {
      return; // user cancelled — do nothing.
    }
    const choice = await vscode.window.showQuickPick(
      [{ label: 'Paste a cookie', detail: 'Cookie header or JSON cookies, typed here' },
       { label: 'Pick a .json file', detail: 'Upload a JSON cookie file' }],
      { placeHolder: 'SHIKARI: how do you want to add the ' + role + ' session?' }
    );
    if (!choice) {
      return;
    }
    if (choice.label.startsWith('Pick')) {
      const picked = await vscode.window.showOpenDialog({
        canSelectFiles: true,
        canSelectFolders: false,
        canSelectMany: false,
        openLabel: 'Import this sessions file',
        filters: { JSON: ['json'] },
      });
      if (!picked || picked.length === 0) {
        return;
      }
      await runShikari(['auth', 'import', picked[0].fsPath, '--role', role], channel);
      return;
    }
    const paste = await vscode.window.showInputBox({
      prompt: 'SHIKARI: paste the ' + role + ' cookie (Cookie header or JSON)',
      placeHolder: 'session=abc123; other=xyz',
      password: true,
      ignoreFocusOut: true,
    });
    if (!paste) {
      return;
    }
    await runShikariWithStdin(['auth', 'add', '--role', role, '--paste'], paste, channel);
  });

  context.subscriptions.push(discover, hunt, report, serve, dashboard, auto, addSession, channel);
}

function deactivate() {
  if (serveChild) {
    try {
      serveChild.kill();
    } catch (e) {
      // already gone — nothing to stop.
    }
    serveChild = null;
  }
}

module.exports = { activate, deactivate };
