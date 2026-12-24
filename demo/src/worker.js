/** Python dentro del navegador, en su propio hilo: aquí vive Dowser y aquí corre el programa del visitante. */
import { loadPyodide } from './python/pyodide.mjs';

const start = (async () => {
  const python = await loadPyodide({ indexURL: new URL('./python/', import.meta.url).href });
  const files = await fetch(new URL('./python/dowser.zip', import.meta.url));
  python.FS.writeFile('/dowser.zip', new Uint8Array(await files.arrayBuffer()));
  python.runPython("import sys; sys.path.insert(0, '/dowser.zip')");
  return python.pyimport('judge');
})();
start.then(() => postMessage({ ready: true }), (error) => postMessage({ failed: String(error) }));

addEventListener('message', async ({ data, origin }) => {
  if (origin) return;                       // sólo le habla la página que abrió este hilo, y sus mensajes llegan sin origen
  const judge = await start;
  try {
    postMessage({ id: data.id, answer: JSON.parse(judge[data.call](...data.with)) });
  } catch (error) {
    postMessage({ id: data.id, error: String(error).trim().split('\n').pop() });
  }
});
