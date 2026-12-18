// Print an HTML file to PDF through Chromium's DevTools protocol.
// Usage: node print.mjs <input.html> <output.pdf> <cover|body>
import { spawn } from 'node:child_process';
import fs from 'node:fs';

const CHROME = process.env.CHROME || '/usr/bin/chromium';
const input = process.argv[2];
const output = process.argv[3];
const mode = process.argv[4] || 'body';
const PORT = 9347 + Math.floor(Math.random() * 200);
const PROFILE = `/tmp/cdp-sbx-${process.pid}`;

if (!input || !output) {
  console.error('usage: node print.mjs <input.html> <output.pdf> <cover|body>');
  process.exit(2);
}

const chrome = spawn(CHROME, [
  '--headless=new', '--no-sandbox', '--disable-gpu',
  '--disable-dev-shm-usage',
  '--remote-debugging-port=' + PORT,
  '--user-data-dir=' + PROFILE,
  '--allow-file-access-from-files',
  'about:blank'
], { stdio: ['ignore', 'ignore', 'pipe'] });

let chromeErr = '';
chrome.stderr.on('data', d => { chromeErr += d.toString(); });

const sleep = ms => new Promise(r => setTimeout(r, ms));

async function getJson(path) {
  const r = await fetch(`http://127.0.0.1:${PORT}${path}`);
  return r.json();
}

let ws;
try {
  let version;
  for (let i = 0; i < 100; i++) {
    try { version = await getJson('/json/version'); break; } catch { await sleep(250); }
  }
  if (!version) throw new Error('DevTools not reachable\n' + chromeErr);

  const url = 'file://' + encodeURI(input).replace(/#/g, '%23');
  const target = await fetch(
    `http://127.0.0.1:${PORT}/json/new?${encodeURIComponent(url)}`,
    { method: 'PUT' }
  ).then(r => r.json());

  ws = new WebSocket(target.webSocketDebuggerUrl);
  await new Promise((res, rej) => { ws.onopen = res; ws.onerror = rej; });

  let id = 0;
  const pending = new Map();
  const events = [];
  ws.onmessage = (ev) => {
    const msg = JSON.parse(ev.data);
    if (msg.id && pending.has(msg.id)) {
      const { res, rej } = pending.get(msg.id);
      pending.delete(msg.id);
      if (msg.error) rej(new Error(JSON.stringify(msg.error)));
      else res(msg.result);
    } else if (msg.method) {
      events.push(msg);
    }
  };
  const send = (method, params = {}) => new Promise((res, rej) => {
    const mid = ++id;
    pending.set(mid, { res, rej });
    ws.send(JSON.stringify({ id: mid, method, params }));
  });

  await send('Page.enable');
  await send('Page.navigate', { url });
  for (let i = 0; i < 160; i++) {
    if (events.some(e => e.method === 'Page.loadEventFired')) break;
    await sleep(100);
  }
  await send('Runtime.evaluate', { expression: 'document.fonts.ready', awaitPromise: true });
  await sleep(700);

  const header = `
    <div style="width:100%; padding:0 0.67in; font-family:'DejaVu Sans',sans-serif; font-size:7px; color:#6b7280; display:flex; justify-content:space-between; border-bottom:0.5px solid #d1d5db; padding-bottom:3px;">
      <span>SmartBox HW501 · Security Assessment</span>
      <span>Independent security research</span>
    </div>`;
  const footer = `
    <div style="width:100%; padding:0 0.67in; font-family:'DejaVu Sans',sans-serif; font-size:7px; color:#6b7280; display:flex; justify-content:space-between;">
      <span>2026 · Version 1.0</span>
      <span>Page <span class="pageNumber"></span> of <span class="totalPages"></span></span>
    </div>`;

  const opts = {
    printBackground: true,
    preferCSSPageSize: true,
    marginTop: mode === 'cover' ? 0 : 0.86,
    marginBottom: mode === 'cover' ? 0 : 0.80,
    marginLeft: mode === 'cover' ? 0 : 0.67,
    marginRight: mode === 'cover' ? 0 : 0.67,
    paperWidth: 8.2677,
    paperHeight: 11.6929,
    generateTaggedPDF: true,
    generateDocumentOutline: true,
  };
  if (mode !== 'cover') {
    opts.displayHeaderFooter = true;
    opts.headerTemplate = header;
    opts.footerTemplate = footer;
  }

  const pdf = await send('Page.printToPDF', opts);
  fs.writeFileSync(output, Buffer.from(pdf.data, 'base64'));
  console.log(`WROTE ${output} ${fs.statSync(output).size} bytes`);
} finally {
  try { ws?.close(); } catch {}
  chrome.kill('SIGTERM');
  await sleep(300);
  try { fs.rmSync(PROFILE, { recursive: true, force: true }); } catch {}
}
