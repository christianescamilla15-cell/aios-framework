/** Juega la demo completa sin navegador: con el mismo Python y los mismos archivos que se publican. */
import assert from 'node:assert/strict';
import { before, test } from 'node:test';
import { lineOf, recipe, start } from './python.mjs';
import { ROUNDS } from './src/rounds.js';
import { GOT_IN, serves } from './src/verdict.js';

let judge;
before(async () => { judge = await start(); });
const examine = (...asked) => judge.examine(...asked);
const visit = (...asked) => judge.visit(...asked);

const works = (round, source) => serves(round, visit(source, lineOf(source), round.normal));

for (const round of ROUNDS) {
  test(`${round.id}: se entra, y el programa corrido de verdad lo confirma`, () => {
    for (const source of [round.source, round.source.replace(...round.wrong)]) {
      const { findings } = examine(source);
      assert.equal(findings.length, 1, source);
      assert.ok(findings[0].works);
      assert.ok(works(round, source), 'con una petición normal sirve');
      const answer = visit(source, findings[0].line, recipe(findings[0]));
      assert.ok(GOT_IN[round.id](answer), JSON.stringify([findings[0].attack, answer]));
    }
    assert.notEqual(round.source.replace(...round.wrong), round.source);
  });

  test(`${round.id}: bien arreglado resiste y sigue sirviendo`, () => {
    const source = round.source.replace(...round.right);
    assert.notEqual(source, round.source);
    const { findings, missed } = examine(source);
    assert.deepEqual([findings, missed], [[], 0]);
    assert.ok(works(round, source));
    // La receta de antes ya no hace nada.
    const [before] = examine(round.source).findings;
    assert.ok(!GOT_IN[round.id](visit(source, before.line, recipe(before))));
  });
}

test('un arreglo que no deja pasar a nadie se nota', () => {
  const [files] = ROUNDS;
  const source = files.source.replace(/return open.*/, 'return "no", 404');
  assert.deepEqual(examine(source).findings, []);
  assert.equal(visit(source, lineOf(source), files.normal).status, 404);
  assert.ok(!works(files, source));
});

test('lo que no es Python, lo que falla y lo que no se puede correr se dicen', () => {
  assert.match(examine('def').broken, /SyntaxError/);
  assert.match(visit(ROUNDS[0].source, 9, { 'request.args["name"]': 'nada.txt' }).error, /FileNotFoundError/);
  assert.equal(visit('x = 1\n', 1, {}).unable, 'Flask');
  assert.equal(visit(ROUNDS[0].source, 9, { 'sys.argv[1]': 'x' }).unable, 'sys.argv[1]');
});

test('las entradas que no van en la dirección también llegan a su lugar', () => {
  const source = `from flask import Flask, request
app = Flask(__name__)

@app.post("/u/<name>")
def u(name):
    return "|".join([name, request.form["a"], request.cookies["b"], request.headers["X-C"]])
`;
  const sent = { 'name (/u/<name>)': 'ñ/1'.replace('/', '-'), 'request.form["a"]': 'A&', 'request.cookies["b"]': 'B', 'request.headers["X-C"]': 'C' };
  assert.equal(visit(source, 5, sent).body, 'ñ-1|A&|B|C');
});
