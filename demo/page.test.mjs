/** La página en un navegador de verdad. `SITE=https://… node --test page.test.mjs` prueba la publicada. */
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { after, before, test } from 'node:test';
import puppeteer from 'puppeteer-core';
import { ROUNDS } from './src/rounds.js';
import { serve } from './serve.mjs';

const AXE = readFileSync(new URL('./node_modules/axe-core/axe.min.js', import.meta.url), 'utf8');
let browser;
let site;
before(async () => {
  site = process.env.SITE ? { url: process.env.SITE, close() {} } : await serve();
  browser = await puppeteer.launch({
    executablePath: process.env.CHROME ?? '/usr/bin/google-chrome',
    args: ['--no-first-run', '--disable-gpu', ...(process.env.CI ? ['--no-sandbox'] : [])],
  });
});
after(async () => { await browser?.close(); site?.close(); });

async function open(path, width = 1280, height = 860) {
  const context = await browser.createBrowserContext();
  const page = await context.newPage();
  const wrong = [];
  const asked = [];
  page.on('console', (message) => ['error', 'warn'].includes(message.type()) && wrong.push(message.text()));
  page.on('pageerror', (error) => wrong.push(String(error)));
  page.on('request', (request) => asked.push(request.url()));
  await page.setViewport({ width, height });
  await page.goto(`${site.url}${path}`, { waitUntil: 'load' });
  const settle = async () => {
    await page.waitForFunction(() => document.querySelector('.verdict').getAttribute('aria-busy') === 'false', { timeout: 120_000 });
    return page.$eval('.verdict', (node) => ({ state: node.className.split(' ').at(-1), text: node.innerText }));
  };
  const write = async (source) => {
    await page.$eval('#code', (node, text) => { node.value = text; node.dispatchEvent(new Event('input')); }, source);
    return settle();
  };
  const press = (label) => page.evaluate((text) => [...document.querySelectorAll('.verdict button')].find((each) => each.textContent === text).click(), label);
  /** Lo que está mal en cualquier página: errores, barreras y que se mueva de lado. */
  const clean = async () => {
    assert.deepEqual(wrong, []);
    assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), 'se mueve de lado');
    await page.evaluate(() => Promise.all(document.getAnimations({ subtree: true }).map((each) => each.finished)));
    const session = await page.createCDPSession();        // en un mundo aparte, para no aflojar las reglas de la página
    const { frameTree } = await session.send('Page.getFrameTree');
    const { executionContextId: contextId } = await session.send('Page.createIsolatedWorld', { frameId: frameTree.frame.id });
    await session.send('Runtime.evaluate', { expression: AXE, contextId });
    const { result } = await session.send('Runtime.evaluate', {
      contextId, awaitPromise: true, returnByValue: true,
      expression: "axe.run().then((r) => r.violations.map((v) => `${v.id}: ${v.nodes.map((n) => n.target).join(' ')}`))",
    });
    assert.deepEqual(result.value, []);
  };
  return { page, asked, settle, write, press, clean };
}

test('al abrir ya se ve una fuga, sin haber traído Python', async () => {
  const { page, asked, settle, clean } = await open('/?lang=es');
  const { state, text } = await settle();
  assert.equal(state, 'leak');
  assert.match(text, /root:x:0:0/);
  assert.equal(await page.$eval('.line.out', (node) => node.innerText.includes('open(')), true);
  assert.deepEqual(asked.filter((url) => url.includes('/python/')), []);
  await clean();
});

test('se juegan las cuatro rondas hasta secarlas, y se puede desmentir a Dowser', async () => {
  const { page, settle, press, write, clean } = await open('/?lang=es');
  for (const [i, round] of ROUNDS.entries()) {
    if (i) { await press('La siguiente fuga'); await settle(); }
    assert.equal((await write(round.source.replace(...round.wrong))).state, 'leak', round.id);
    const { state, text } = await write(round.source.replace(...round.right));
    assert.equal(state, 'dry', `${round.id}: ${text}`);
  }
  assert.match((await settle()).text, /Las cuatro están secas/);
  await page.type('#dare', '<b>hola</b>');
  await page.keyboard.press('Enter');
  await page.waitForFunction(() => document.querySelector('.result').innerText.includes('&lt;b>hola'), { timeout: 20_000 });
  assert.match(await page.$eval('.result', (node) => node.innerText), /Tampoco pasó/);
  await clean();
});

test('un programa propio, en inglés, y lo que sale mal se explica', async () => {
  const { page, write, settle, clean } = await open('/?lang=en');
  await page.click('[data-id=own]');
  assert.match((await settle()).text, /Paste a Python program/);
  const own = (line) => `import os\nfrom flask import Flask, request\n\napp = Flask(__name__)\n\n\n@app.post("/x")\ndef x():\n    text = request.form["text"]\n    ${line}\n`;
  const leak = await write(own('return "<p>" + text + "</p>"'));
  assert.equal(leak.state, 'leak');
  assert.match(leak.text, /the program answered:\s+<p>.*<script>alert\(1\)/s);
  assert.match((await write(own('return os.popen("ping " + text).read()'))).text, /couldn't run this program here/);
  assert.match((await write(own('return str(len(text))'))).text, /I found nothing/);
  assert.match((await write('def f(:')).text, /SyntaxError/);
  await clean();
});

test('un ciclo sin fin se detiene y la página sigue sirviendo', async () => {
  const { write } = await open('/?lang=es');
  const [files] = ROUNDS;
  const stuck = files.source.replace('def menu():\n', 'def menu():\n    while True: pass\n');
  assert.match((await write(stuck)).text, /Tardó demasiado/);
  assert.equal((await write(files.source.replace(...files.right))).state, 'dry');
});

test('en un teléfono', async () => {
  const { page, settle, clean } = await open('/?lang=en', 390, 844);
  assert.equal((await settle()).state, 'leak');
  await clean();
  await page.click('[data-id=redirect]');
  assert.match((await settle()).text, /not the shop any more/);
});
