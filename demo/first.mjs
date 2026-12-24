/** Lo primero que se ve ya viene resuelto, con el mismo Python de la página: así nadie espera a que lo descargue. */
import { writeFileSync } from 'node:fs';
import { lineOf, recipe, start } from './python.mjs';
import { ROUNDS } from './src/rounds.js';

const { examine, visit } = await start();
const FIRST = Object.fromEntries(ROUNDS.map(({ id, source, normal }) => [id, Object.fromEntries(['es', 'en'].map((lang) => {
  const seen = examine(source, lang === 'en');
  const [found] = seen.findings;
  return [lang, { seen, usual: visit(source, lineOf(source), normal), attacked: visit(source, found.line, recipe(found)) }];
}))]));
writeFileSync(new URL('./dist/first.js', import.meta.url), `export const FIRST = ${JSON.stringify(FIRST)};\n`);
process.exit(0);
