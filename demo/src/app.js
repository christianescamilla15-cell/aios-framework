/** El editor, el agua y el panel. Dowser y el programa del visitante viven en worker.js; aquí sólo se pregunta y se pinta. */
import { FIRST } from './first.js';
import { ROUNDS } from './rounds.js';
import { TEXTS } from './texts.js';
import { GOT_IN, landing, outside, serves } from './verdict.js';

const english = document.documentElement.lang === 'en';
const say = TEXTS[english ? 'en' : 'es'];
const ISSUES = 'https://github.com/christianescamilla15-cell/aios-framework/issues/new';
const $ = (selector) => document.querySelector(selector);
const [tabs, code, ink, stream, panel, editor] = ['.tabs', '#code', '.ink', '.stream', '.verdict', '.editor'].map($);

const OWN = { id: 'own', source: '' };
const LEVELS = [...ROUNDS, OWN];
const written = Object.fromEntries(LEVELS.map(({ id, source }) => [id, source]));
const dry = new Set();
let level = ROUNDS[0];

/** `h('p', {class: 'x'}, 'texto', otro)`. Todo entra como texto: lo que contesta el programa trae etiquetas de ataque. */
function h(tag, options, ...inside) {
  const node = document.createElement(tag);
  for (const [name, value] of Object.entries(options ?? {})) {
    if (name.startsWith('on')) node.addEventListener(name.slice(2), value);
    else node.setAttribute(name, value);
  }
  node.append(...inside.filter((each) => each !== null && each !== undefined && each !== false));
  return node;
}

// ── Preguntarle a Python ─────────────────────────────────────────────────────────────────────────────────

const PATIENCE = 10_000;
let python = null;

function wake() {
  if (python) return python;
  const thread = new Worker('worker.js', { type: 'module' });
  const waiting = new Map();
  const here = { ready: false, waiting, stop: () => { thread.terminate(); python = null; } };
  here.started = new Promise((resolve, reject) => {
    thread.onerror = () => reject(new Error('failed'));
    thread.onmessage = ({ data }) => {
      if (data.ready) { here.ready = true; resolve(); }
      else if (data.failed) reject(new Error('failed'));
      else {
        const { resolve: tell, reject: fail } = waiting.get(data.id);
        waiting.delete(data.id);
        if (data.error) fail(new Error(data.error)); else tell(data.answer);
      }
    };
  });
  here.started.catch(() => here.stop());
  here.ask = async (call, ...given) => {
    await here.started;
    const id = crypto.randomUUID();
    const answer = new Promise((resolve, reject) => waiting.set(id, { resolve, reject }));
    thread.postMessage({ id, call, with: given });
    const clock = setTimeout(() => { waiting.get(id)?.reject(new Error('slow')); here.stop(); }, PATIENCE);
    return answer.finally(() => clearTimeout(clock));
  };
  python = here;
  return here;
}

const lineOf = (source) => source.split('\n').findIndex((line) => /^(async )?def /.test(line)) + 1;
const visit = (source, line, sent) => wake().ask('visit', source, line, JSON.stringify(sent));

/** Lo que dice Dowser y lo que pasa al correrlo: con una petición normal, y con el ataque que haya encontrado. */
async function look({ id, normal }, source) {
  const seen = await wake().ask('examine', source, english);
  if (seen.broken) return { seen };
  const usual = normal ? await visit(source, lineOf(source), normal) : null;
  const found = seen.findings[0];
  const attacked = found?.attack || (found && id !== 'own')
    ? await visit(source, found.line, { ...Object.fromEntries(found.others), [found.origin]: found.attack })
    : null;
  return { seen, usual, attacked };
}

// ── El agua ──────────────────────────────────────────────────────────────────────────────────────────────

/** Entra por el renglón donde llega el dato, baja por la orilla y sale por el renglón que hace el daño. */
function pour(found) {
  const lines = code.value.split('\n');
  const [first, last] = found ? [found.trail[0] ?? found.line, found.line] : [0, 0];
  ink.replaceChildren(...lines.map((text, i) => {
    const n = i + 1;
    const wet = n === last ? 'out' : found?.trail.includes(n) ? 'in' : '';
    return h('span', { class: `line ${wet}` }, h('i', {}, String(n)), text || ' ');
  }));
  stream.hidden = !found;
  editor.style.setProperty('--from', Math.min(first, last) - 1);
  editor.style.setProperty('--to', Math.max(first, last));
}

function fit() {
  code.style.height = 'auto';
  editor.style.setProperty('--lines', Math.max(code.value.split('\n').length, 12));
  code.style.height = '';
}
code.addEventListener('scroll', () => ink.style.setProperty('--slide', `${-code.scrollLeft}px`));

// ── El panel ─────────────────────────────────────────────────────────────────────────────────────────────

const shown = (text) => (text.length > 420 ? `${text.slice(0, 420)}…` : text) || say.nothing;
const answered = (answer) => answer.error ?? (answer.goes || shown((answer.body ?? '').trim()));
const quote = (text, name = 'answer') => h('pre', { class: name, tabindex: '0' }, text);
const button = (text, onclick, name = 'plain') => h('button', { type: 'button', class: name, onclick }, text);
const title = (text) => h('h2', {}, text);

function paint(state, ...inside) {
  panel.className = `verdict ${state}`;
  panel.setAttribute('aria-busy', 'false');
  panel.replaceChildren(...inside.flat().filter(Boolean));
}

/** Qué hizo el programa con el ataque, en palabras. */
function story({ id }, found, attacked) {
  // Aquí no hay terminal ni red, ni más bibliotecas que Flask: eso no dice nada del programa.
  if (attacked.unable || /emscripten|^ModuleNotFoundError/.test(attacked.error)) return [h('p', {}, say.did.result()), quote(shown(found.result)), h('p', { class: 'small' }, say.unable)];
  if (id === 'own') {
    return [h('p', {}, say.did.result()), quote(shown(found.result)),
      h('p', {}, attacked.error ? say.did.error() : say.did.own()), quote(answered(attacked))];
  }
  if (id === 'files') {
    const path = outside(attacked.opened) ?? '';
    return attacked.error ? [h('p', {}, say.did.missing(path))] : [h('p', {}, say.did.files(path)), quote(answered(attacked))];
  }
  if (id === 'redirect') return [h('p', {}, say.did.redirect(landing(attacked.goes).hostname))];
  return [h('p', {}, say.did[id]()), quote(answered(attacked))];
}

function helpers(found) {
  const hint = h('p', { class: 'hint', hidden: '' }, found?.fix ?? '');
  const row = h('p', { class: 'row' },
    found && button(say.hint, () => { hint.hidden = !hint.hidden; }),
    level !== OWN && button(say.solve, () => put(level.source.replace(...level.right))),
    level !== OWN && written[level.id] !== level.source && button(say.reset, () => put(level.source)));
  return [row, found && hint].filter(Boolean);
}

/** Con el programa seco, le toca intentarlo a quien no lo cree. */
function dare(round, source) {
  const [place] = Object.keys(round.normal);
  const field = h('input', { id: 'dare', autocomplete: 'off', autocapitalize: 'off', spellcheck: 'false' });
  const result = h('div', { class: 'result', 'aria-live': 'polite' });
  const form = h('form', {
    onsubmit: async (event) => {
      event.preventDefault();
      const answer = await visit(source, lineOf(source), { [place]: field.value }).catch((error) => ({ error: error.message }));
      if (GOT_IN[round.id](answer)) {
        result.replaceChildren(h('p', {}, h('strong', {}, say.beaten), ' ', h('a', { href: ISSUES }, say.report)), quote(answered(answer)));
      } else {
        result.replaceChildren(h('p', {}, say.held), quote(answer.status >= 400 ? `${answer.status} · ${answered(answer)}` : answered(answer)));
      }
    },
  }, h('label', { for: 'dare' }, say.tryIt), h('span', {}, field, h('button', { type: 'submit' }, say.send)));
  return [form, result];
}

function show(round, source, { seen, usual, attacked }) {
  const found = seen.findings?.[0];
  const own = round === OWN;
  mark(round, !seen.broken && !found && !seen.missed && !own && serves(round, usual));
  pour(found);
  if (seen.broken) return paint('off', title(say.broken), quote(seen.broken), helpers());
  if (found) {
    const more = seen.findings.length - 1;
    const rest = more > 0 && h('div', { class: 'more' }, h('p', {}, say.others(more)),
      h('ul', {}, ...seen.findings.slice(1, 9).map((each) => h('li', {}, `${say.line(each.line)}: ${each.title}`))));
    if (!found.attack) return paint('off', title(say.seen), h('p', {}, h('strong', {}, `${say.line(found.line)}: ${found.title}`)), h('p', {}, found.fix), rest);
    const sent = [h('p', {}, ...say.ifSent(h('code', {}, found.origin))), quote(found.attack, 'attack')];
    const really = own || GOT_IN[round.id](attacked);
    if (found.works && !really) {
      return paint('off', title(say.wrong), h('p', {}, say.wrongWhy), quote(found.attack, 'attack'), quote(answered(attacked)),
        h('p', {}, h('a', { href: ISSUES }, say.report)), helpers(found));
    }
    if (!found.works && !(really && !own)) return paint('off', title(say.half), sent, h('p', {}, say.halfWhy), helpers(found), rest);
    return paint('leak', title(say.leak), own && h('p', {}, h('strong', {}, found.title)), sent, story(round, found, attacked), helpers(found), rest);
  }
  if (seen.missed) return paint('off', title(say.unsure), h('p', {}, say.unsureWhy), helpers());
  if (own) return paint('dry', title(say.fine), h('p', {}, say.fineWhy));
  const [[place, text]] = Object.entries(round.normal);
  const usually = quote(`${place} = ${JSON.stringify(text)}\n→ ${answered(usual)}`);
  if (!serves(round, usual)) {
    return paint('off', title(say.nobody), h('p', {}, say.nobodyWhy),
      quote(`${place} = ${JSON.stringify(text)}\n→ ${usual.status >= 400 ? `${usual.status} ` : ''}${answered(usual)}`), helpers());
  }
  const next = ROUNDS.find(({ id }) => !dry.has(id));
  return paint('dry', title(next ? say.dry : say.all), h('p', {}, next ? say.dryWhy : say.allWhy), next && usually,
    h('p', { class: 'row' }, button(next ? say.next : say.own, () => { choose(next ?? OWN); code.focus({ preventScroll: true }); }, 'go')), dare(round, source));
}

function mark({ id }, isDry) {
  if (isDry) dry.add(id); else dry.delete(id);
  for (const tab of tabs.children) {
    const done = dry.has(tab.dataset.id);
    tab.classList.toggle('done', done);
    const note = tab.querySelector('.state');
    if (note) note.textContent = done ? say.dried : say.leaking;
  }
}

// ── Una revisión a la vez, y sólo cuenta la última ───────────────────────────────────────────────────────

let turn = 0;
async function check() {
  const mine = ++turn;
  const round = level;
  const source = written[round.id];
  if (!source.trim()) { pour(null); return paint('off', title(say.paste), h('p', {}, say.pasteWhy)); }
  if (source === round.source && FIRST[round.id]) return show(round, source, FIRST[round.id][english ? 'en' : 'es']);
  panel.setAttribute('aria-busy', 'true');
  if (!wake().ready) {
    paint('wait', h('p', {}, say.getting));
    panel.setAttribute('aria-busy', 'true');
  }
  try {
    const answer = await look(round, source);
    if (mine === turn) show(round, source, answer);
  } catch (error) {
    if (mine !== turn) return;
    pour(null);
    if (error.message === 'slow') paint('off', title(say.slow), h('p', {}, say.slowWhy), helpers());
    else if (error.message === 'failed') paint('off', title(say.failed), h('p', {}, say.failedWhy));
    else paint('off', title(say.unsure), quote(error.message));
  }
}

let pause;
function edited() {
  written[level.id] = code.value;
  fit();
  pour(null);
  panel.setAttribute('aria-busy', 'true');
  clearTimeout(pause);
  pause = setTimeout(check, 450);
}

function put(source) {
  written[level.id] = source;
  code.value = source;
  fit();
  pour(null);
  check();
}

function choose(next) {
  level = next;
  clearTimeout(pause);
  for (const tab of tabs.children) {
    const on = tab.dataset.id === next.id;
    tab.setAttribute('aria-selected', String(on));
    tab.tabIndex = on ? 0 : -1;
  }
  code.placeholder = next === OWN ? say.paste : '';
  put(written[next.id]);
  code.scrollLeft = 0;
}

tabs.append(...LEVELS.map((each) => h('button', {
  type: 'button', role: 'tab', 'data-id': each.id, 'aria-controls': 'board', onclick: () => choose(each),
}, say.tabs[each.id], each !== OWN ? h('span', { class: 'state' }, say.leaking) : null)));
tabs.addEventListener('keydown', (event) => {
  const step = { ArrowRight: 1, ArrowLeft: -1 }[event.key];
  if (!step) return;
  choose(LEVELS[(LEVELS.indexOf(level) + step + LEVELS.length) % LEVELS.length]);
  tabs.querySelector('[aria-selected=true]').focus();
});
$('.board').id = 'board';
code.setAttribute('aria-label', say.code);
code.addEventListener('input', edited);
// Tab sangra, como en cualquier editor; Escape devuelve la tecla a la página, para no dejar encerrado a quien usa el teclado.
let free = false;
code.addEventListener('keydown', (event) => {
  if (event.key === 'Escape') free = true;
  else if (event.key === 'Tab' && !free && !event.shiftKey) {
    event.preventDefault();
    code.setRangeText('    ', code.selectionStart, code.selectionEnd, 'end');
    edited();
  }
});
code.addEventListener('focus', () => { free = false; wake().started.catch(() => {}); });
document.querySelector(`[data-to=${english ? 'en' : 'es'}]`).remove();
choose(level);
