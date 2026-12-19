const vscode = require('vscode');
const path = require('path');
const fs = require('fs/promises');
const os = require('os');
const { randomBytes } = require('crypto');
const { spawn } = require('child_process');

function runBuildveil(executable, args, cwd, options = {}) {
  return new Promise((resolve, reject) => {
    const child = spawn(executable, args, { cwd, windowsHide: true, shell: false });
    let stdout = '';
    let stderr = '';
    let outputBytes = 0;
    let settled = false;
    const outputLimit = 32 * 1024 * 1024;
    const timeout = setTimeout(() => {
      child.kill();
      finish(new Error('Buildveil scan exceeded the 10-minute extension timeout.'));
    }, 10 * 60 * 1000);

    function finish(error, value) {
      if (settled) return;
      settled = true;
      clearTimeout(timeout);
      if (error) reject(error);
      else resolve(value);
    }

    child.stdout.setEncoding('utf8');
    child.stderr.setEncoding('utf8');
    child.stdout.on('data', chunk => {
      if (settled) return;
      outputBytes += Buffer.byteLength(chunk);
      if (outputBytes > outputLimit) {
        child.kill();
        finish(new Error('Buildveil JSON output exceeded the 32 MiB extension limit.'));
        return;
      }
      stdout += chunk;
    });
    child.stderr.on('data', chunk => {
      if (settled) return;
      stderr += chunk;
      if (stderr.length > 16384) stderr = stderr.slice(-16384);
    });
    child.on('error', error => finish(new Error(`Could not start Buildveil: ${error.message}`)));
    child.on('close', code => {
      if (settled) return;
      if (code !== 0 && !(code === 2 && options.allowIncomplete === true)) {
        finish(new Error(stderr.trim() || `Buildveil exited with status ${code}.`));
        return;
      }
      try {
        const result = JSON.parse(stdout);
        const incomplete = result?.summary?.incomplete === true
          || result?.combined?.summary?.incomplete === true
          || result?.incomplete === true;
        if (code === 2 && !incomplete) {
          finish(new Error(stderr.trim() || 'Buildveil exited with status 2 without an incomplete JSON report.'));
          return;
        }
        finish(null, result);
      } catch {
        finish(new Error(stderr.trim() || 'Buildveil returned invalid JSON.'));
      }
    });
    timeout.unref?.();
  });
}

function resolveContext(config, workspace) {
  const configured = config.get('context', '${workspaceFolder}');
  const expanded = configured.replace(/\$\{workspaceFolder\}/g, workspace.uri.fsPath);
  return path.resolve(workspace.uri.fsPath, expanded);
}

async function scanContext(config, workspace) {
  const executable = config.get('executable', 'buildveil');
  const context = resolveContext(config, workspace);
  const dockerfile = config.get('dockerfile', 'Dockerfile');
  const maxFileSize = config.get('maxFileSize', 4194304);
  const args = [
    'scan', context,
    '--file', dockerfile,
    '--max-file-size', String(maxFileSize),
    '--format', 'json',
    '--fail-on', 'none'
  ];
  const result = await runBuildveil(executable, args, workspace.uri.fsPath, { allowIncomplete: true });
  return { context, result };
}

function renderExplorer(data) {
  const nonce = randomBytes(18).toString('base64');
  const serialized = JSON.stringify(data.result).replace(/&/g, '\\u0026').replace(/</g, '\\u003c').replace(/>/g, '\\u003e').replace(/\u2028/g, '\\u2028').replace(/\u2029/g, '\\u2029');
  const context = String(data.context).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1.0">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'nonce-${nonce}';">
<title>Buildveil Context Explorer</title>
<style>
:root{color-scheme:light dark;font:13px/1.5 var(--vscode-font-family);color:var(--vscode-foreground);background:var(--vscode-editor-background)}body{margin:0;padding:24px}.shell{max-width:1180px;margin:auto}.top{display:flex;align-items:center;justify-content:space-between;gap:16px;flex-wrap:wrap}h1{font-size:21px;font-weight:600;margin:0}.muted{color:var(--vscode-descriptionForeground)}button,input,select{font:inherit;color:inherit;background:var(--vscode-input-background);border:1px solid var(--vscode-input-border);border-radius:5px;padding:7px 10px}button{cursor:pointer;background:var(--vscode-button-background);color:var(--vscode-button-foreground);border:0}button:hover{background:var(--vscode-button-hoverBackground)}.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:10px;margin:22px 0}.card,.panel{border:1px solid var(--vscode-panel-border);border-radius:8px;padding:14px}.number{font-size:23px;font-weight:650}.panel{margin-top:14px}.toolbar{display:flex;gap:8px;flex-wrap:wrap;margin-bottom:12px}input{min-width:220px;flex:1}table{width:100%;border-collapse:collapse}th,td{text-align:left;padding:8px;border-bottom:1px solid var(--vscode-panel-border);vertical-align:top}th{color:var(--vscode-descriptionForeground);font-weight:600}code{font-family:var(--vscode-editor-font-family);overflow-wrap:anywhere}.pill{display:inline-block;border:1px solid var(--vscode-panel-border);border-radius:99px;padding:2px 7px;text-transform:uppercase;font-size:10px}.warn{padding:10px 12px;border-left:3px solid var(--vscode-editorWarning-foreground);background:var(--vscode-textBlockQuote-background);margin:14px 0}.hidden{display:none}.empty{padding:20px;text-align:center;color:var(--vscode-descriptionForeground)}@media(max-width:700px){body{padding:12px}table{font-size:12px}}
</style>
</head>
<body>
<main class="shell">
  <header class="top"><div><h1>Buildveil Context Explorer</h1><div class="muted">${context}</div></div><button id="rescan">Rescan context</button></header>
  <div id="incomplete" class="warn hidden">This scan is incomplete. Review skipped filesystem entries before treating it as clean.</div>
  <section class="cards">
    <div class="card"><div class="muted">Included files</div><div class="number" id="included">0</div><div class="muted" id="includedBytes"></div></div>
    <div class="card"><div class="muted">Excluded files</div><div class="number" id="excluded">0</div><div class="muted" id="excludedBytes"></div></div>
    <div class="card"><div class="muted">Inspected</div><div class="number" id="inspected">0</div><div class="muted" id="skipped"></div></div>
    <div class="card"><div class="muted">Findings</div><div class="number" id="findings">0</div><div class="muted" id="ignoreFile"></div></div>
  </section>
  <section class="panel"><h2>Security findings</h2><table><thead><tr><th>Severity</th><th>Rule</th><th>Location</th><th>Details</th></tr></thead><tbody id="findingRows"></tbody></table><div id="noFindings" class="empty hidden">No findings were reported.</div></section>
  <section class="panel"><h2>Context inventory</h2><div class="toolbar"><input id="search" type="search" placeholder="Filter paths"><select id="state"><option value="all">All paths</option><option value="included">Included</option><option value="excluded">Excluded</option></select></div><table><thead><tr><th>State</th><th>Path</th><th>Type</th><th>Size</th><th>Ignore decision</th></tr></thead><tbody id="fileRows"></tbody></table></section>
  <section class="panel"><h2>Dockerfile source checks</h2><table><thead><tr><th>Instruction</th><th>Source</th><th>Status</th><th>Reason</th></tr></thead><tbody id="copyRows"></tbody></table></section>
</main>
<script nonce="${nonce}">
const data=${serialized};
const formatBytes=n=>{if(n<1024)return n+' B';const units=['KiB','MiB','GiB','TiB'];let i=-1;do{n/=1024;i++}while(n>=1024&&i<units.length-1);return n.toFixed(1)+' '+units[i]};
const cell=(row,value,tag='td')=>{const el=document.createElement(tag);el.textContent=value??'';row.appendChild(el);return el};
function render(){const s=data.summary||{};document.getElementById('included').textContent=s.included_files??0;document.getElementById('excluded').textContent=s.excluded_files??0;document.getElementById('includedBytes').textContent=formatBytes(s.included_bytes??0);document.getElementById('excludedBytes').textContent=formatBytes(s.excluded_bytes??0);document.getElementById('inspected').textContent=s.files_inspected??0;document.getElementById('skipped').textContent=(s.files_skipped??0)+' skipped';document.getElementById('findings').textContent=(data.findings||[]).filter(f=>!f.suppressed).length;document.getElementById('ignoreFile').textContent='Effective ignore: '+(data.ignore_file||'—');document.getElementById('incomplete').classList.toggle('hidden',!s.incomplete);
const findingRows=document.getElementById('findingRows');findingRows.replaceChildren();for(const f of (data.findings||[]).filter(x=>!x.suppressed)){const tr=document.createElement('tr');cell(tr,f.severity);cell(tr,f.rule);cell(tr,(f.path||'')+(f.line?':'+f.line:''));cell(tr,f.message||'Potential issue detected.');findingRows.appendChild(tr)}document.getElementById('noFindings').classList.toggle('hidden',findingRows.children.length>0);
const fileRows=document.getElementById('fileRows');fileRows.replaceChildren();for(const f of data.files||[]){const tr=document.createElement('tr');tr.dataset.path=f.path||'';tr.dataset.state=f.included?'included':'excluded';const badge=cell(tr,f.included?'Included':'Excluded');badge.innerHTML='';const pill=document.createElement('span');pill.className='pill';pill.textContent=f.included?'Included':'Excluded';badge.appendChild(pill);const pathCell=cell(tr,f.path||'');pathCell.replaceChildren();const code=document.createElement('code');code.textContent=f.path||'';pathCell.appendChild(code);cell(tr,f.type);cell(tr,formatBytes(f.size||0));cell(tr,f.decision?('line '+f.decision.line+': '+f.decision.pattern):'—');fileRows.appendChild(tr)}
const copyRows=document.getElementById('copyRows');copyRows.replaceChildren();for(const c of data.copy_checks||[]){const tr=document.createElement('tr');cell(tr,c.instruction+' · '+c.line);cell(tr,c.source);cell(tr,c.status);cell(tr,c.reason||'');copyRows.appendChild(tr)}applyFilter()}
function applyFilter(){const q=document.getElementById('search').value.toLowerCase();const state=document.getElementById('state').value;for(const row of document.querySelectorAll('#fileRows tr')){row.classList.toggle('hidden',!row.dataset.path.toLowerCase().includes(q)||(state!=='all'&&state!==row.dataset.state))}}
document.getElementById('search').addEventListener('input',applyFilter);document.getElementById('state').addEventListener('change',applyFilter);render();
const vscode=acquireVsCodeApi();document.getElementById('rescan').addEventListener('click',()=>vscode.postMessage({command:'rescan'}));
</script>
</body>
</html>`;
}


function renderIgnorePreview(data) {
  const nonce = randomBytes(18).toString('base64');
  const serialized = JSON.stringify(data).replace(/&/g, '\\u0026').replace(/</g, '\\u003c').replace(/>/g, '\\u003e').replace(/\u2028/g, '\\u2028').replace(/\u2029/g, '\\u2029');
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1.0">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'nonce-${nonce}';">
<title>Buildveil Ignore Preview</title>
<style>
:root{color-scheme:light dark;font:13px/1.5 var(--vscode-font-family);color:var(--vscode-foreground);background:var(--vscode-editor-background)}body{padding:24px;max-width:1100px;margin:auto}h1{font-size:21px}section{border:1px solid var(--vscode-panel-border);border-radius:8px;padding:14px;margin:14px 0}.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:10px}.card{border:1px solid var(--vscode-panel-border);border-radius:8px;padding:12px}.number{font-size:22px;font-weight:650}table{width:100%;border-collapse:collapse}td,th{text-align:left;padding:8px;border-bottom:1px solid var(--vscode-panel-border)}th{color:var(--vscode-descriptionForeground)}code{overflow-wrap:anywhere}.warn{padding:10px 12px;border-left:3px solid var(--vscode-editorWarning-foreground);background:var(--vscode-textBlockQuote-background)}.muted{color:var(--vscode-descriptionForeground)}
</style>
</head>
<body>
<h1>Ignore-file impact preview</h1>
${data.incomplete === true ? '<p class="warn">One or both context scans were incomplete. This comparison may be partial; review skipped entries before relying on these results.</p>' : ''}
<p class="muted">This report uses the unsaved editor contents. No project file was modified.</p>
<div class="cards" id="cards"></div>
<section><h2>Newly included paths</h2><table><thead><tr><th>Path</th><th>Bytes</th></tr></thead><tbody id="included"></tbody></table></section>
<section><h2>Newly excluded paths</h2><table><thead><tr><th>Path</th><th>Bytes</th></tr></thead><tbody id="excluded"></tbody></table></section>
<section><h2>New security findings</h2><table><thead><tr><th>Severity</th><th>Rule</th><th>Path</th><th>Message</th></tr></thead><tbody id="findings"></tbody></table></section>
<section><h2>Newly broken COPY/ADD sources</h2><table><thead><tr><th>Line</th><th>Instruction</th><th>Source</th><th>Status</th></tr></thead><tbody id="copy"></tbody></table></section>
<script nonce="${nonce}">
const data=${serialized};
const cell=(row,value)=>{const element=document.createElement('td');element.textContent=value??'';row.appendChild(element)};
function renderRows(id,items,fields){const body=document.getElementById(id);for(const item of items||[]){const row=document.createElement('tr');for(const value of fields(item))cell(row,value);body.appendChild(row)}}
const metrics=[['Included files',data.current.included_files+' → '+data.proposed.included_files],['Included bytes',data.current.included_bytes+' → '+data.proposed.included_bytes],['New findings',(data.new_findings||[]).length],['Broken COPY/ADD',(data.newly_broken_copy_sources||[]).length]];
for(const [label,value] of metrics){const card=document.createElement('div');card.className='card';const title=document.createElement('div');title.className='muted';title.textContent=label;const number=document.createElement('div');number.className='number';number.textContent=value;card.append(title,number);document.getElementById('cards').appendChild(card)}
renderRows('included',data.newly_included,item=>[item.path,item.size]);
renderRows('excluded',data.newly_excluded,item=>[item.path,item.size]);
renderRows('findings',data.new_findings,item=>[item.severity,item.rule,item.path,item.message]);
renderRows('copy',data.newly_broken_copy_sources,item=>[item.line,item.instruction,item.source,item.status]);
</script>
</body>
</html>`;
}

async function previewIgnore(context, workspace) {
  const editor = vscode.window.activeTextEditor;
  if (!editor) throw new Error('Open a .dockerignore file before previewing its changes.');
  const document = editor.document;
  const basename = path.basename(document.uri.fsPath);
  if (basename !== '.dockerignore' && !basename.endsWith('.dockerignore')) {
    throw new Error('The active editor must be a .dockerignore or Dockerfile-specific .dockerignore file.');
  }
  const config = vscode.workspace.getConfiguration('buildveil');
  const executable = config.get('executable', 'buildveil');
  const contextPath = resolveContext(config, workspace);
  const dockerfile = config.get('dockerfile', 'Dockerfile');
  const temporaryRoot = await fs.realpath(os.tmpdir());
  const temporaryDirectory = await fs.mkdtemp(path.join(temporaryRoot, 'buildveil-ignore-preview-'));
  const proposedFile = path.join(temporaryDirectory, 'proposed.dockerignore');
  try {
    await fs.writeFile(proposedFile, document.getText(), { mode: 0o600 });
    const result = await runBuildveil(executable, [
      'ignore', 'compare', contextPath,
      '--ignore-file', proposedFile,
      '--file', dockerfile,
      '--format', 'json',
      '--fail-on', 'none'
    ], workspace.uri.fsPath, { allowIncomplete: true });
    const panel = vscode.window.createWebviewPanel('buildveilIgnorePreview', 'Buildveil Ignore Preview', vscode.ViewColumn.Beside, { enableScripts: true, retainContextWhenHidden: true });
    panel.webview.html = renderIgnorePreview(result);
  } finally {
    await fs.rm(temporaryDirectory, { recursive: true, force: true });
  }
}

function activate(context) {
  const output = vscode.window.createOutputChannel('Buildveil');
  let panel;
  const getWorkspace = () => {
    const folder = vscode.workspace.workspaceFolders && vscode.workspace.workspaceFolders[0];
    if (!folder) throw new Error('Open a workspace folder before running Buildveil.');
    return folder;
  };
  const scan = async show => {
    const workspace = getWorkspace();
    const config = vscode.workspace.getConfiguration('buildveil');
    await vscode.window.withProgress({ location: vscode.ProgressLocation.Notification, title: 'Buildveil is scanning the Docker context' }, async () => {
      const data = await scanContext(config, workspace);
      if (data.result.summary && data.result.summary.incomplete) {
        vscode.window.showWarningMessage('Buildveil completed an incomplete scan. Review skipped entries.');
      } else {
        vscode.window.showInformationMessage(`Buildveil: ${data.result.findings.length} finding(s), ${data.result.summary.included_files} included files.`);
      }
      if (show) {
        if (!panel) {
          panel = vscode.window.createWebviewPanel('buildveilContext', 'Buildveil Context Explorer', vscode.ViewColumn.One, { enableScripts: true, retainContextWhenHidden: true });
          panel.onDidDispose(() => { panel = undefined; });
          panel.webview.onDidReceiveMessage(async message => {
            if (message.command === 'rescan') {
              try {
                const refreshed = await scanContext(config, workspace);
                panel.webview.html = renderExplorer(refreshed);
              } catch (error) {
                vscode.window.showErrorMessage(error.message);
              }
            }
          });
        }
        panel.webview.html = renderExplorer(data);
        panel.reveal(vscode.ViewColumn.One);
      }
      output.appendLine(`Scanned ${data.context}: ${data.result.summary.included_files} included, ${data.result.summary.excluded_files} excluded, ${data.result.findings.length} finding(s).`);
    });
  };
  context.subscriptions.push(output);
  context.subscriptions.push(vscode.commands.registerCommand('buildveil.scanContext', async () => {
    try { await scan(false); } catch (error) { output.appendLine(error.message); vscode.window.showErrorMessage(error.message); }
  }));
  context.subscriptions.push(vscode.commands.registerCommand('buildveil.openContextExplorer', async () => {
    try { await scan(true); } catch (error) { output.appendLine(error.message); vscode.window.showErrorMessage(error.message); }
  }));
  context.subscriptions.push(vscode.commands.registerCommand('buildveil.previewIgnoreChanges', async () => {
    try { await previewIgnore(vscode.workspace.getConfiguration('buildveil'), getWorkspace()); } catch (error) { output.appendLine(error.message); vscode.window.showErrorMessage(error.message); }
  }));
}

function deactivate() {}

module.exports = { activate, deactivate, renderExplorer, renderIgnorePreview };
