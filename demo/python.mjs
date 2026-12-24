/** El Python de la página, fuera de la página: los mismos archivos que se publican, para las pruebas. */
import { readFileSync } from 'node:fs';
import { loadPyodide } from './dist/python/pyodide.mjs';

const at = (path) => new URL(path, import.meta.url).pathname;

export async function start() {
  const python = await loadPyodide({ indexURL: at('./dist/python/') });
  python.FS.writeFile('/dowser.zip', readFileSync(at('./dist/python/dowser.zip')));
  python.runPython("import sys; sys.path.insert(0, '/dowser.zip')");
  const judge = python.pyimport('judge');
  return {
    examine: (source, english = true) => JSON.parse(judge.examine(source, english)),
    visit: (source, line, sent) => JSON.parse(judge.visit(source, line, JSON.stringify(sent))),
  };
}

export const lineOf = (source) => source.split('\n').findIndex((line) => line.startsWith('def ')) + 1;
export const recipe = (finding) => ({ ...Object.fromEntries(finding.others), [finding.origin]: finding.attack });
