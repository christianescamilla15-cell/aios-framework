/** Si alguien se coló, visto sólo en lo que hizo el programa al correr. No sabe nada de Dowser, así que puede desmentirlo. */
const FOLDERS = new Set(['/', '/etc', '/srv', '/srv/menu']);                  // las del disco de mentira de judge.py

/** A dónde lleva una ruta si se camina como la camina el sistema: `a..` no es una carpeta. Vacío si no se puede llegar. */
function reach(path) {
  const at = [];
  const steps = (path.startsWith('/') ? path : `/srv/menu/${path}`).split('/');
  for (const [i, step] of steps.entries()) {
    if (step === '..') at.pop();
    else if (step && step !== '.') at.push(step);
    if (i < steps.length - 1 && !FOLDERS.has(`/${at.join('/')}`)) return '';
  }
  return `/${at.join('/')}`;
}

export const outside = (opened) => opened.map(reach).find((path) => path && !FOLDERS.has(path) && !path.startsWith('/srv/menu/'));

export function landing(goes) {
  if (!goes || !URL.canParse(goes, 'https://shop.example/login')) return null;
  return new URL(goes, 'https://shop.example/login');
}

export const GOT_IN = {
  files: ({ opened = [] }) => Boolean(outside(opened)),
  database: ({ body = '' }) => body.includes('Carla') && body.includes('Diego'),
  redirect: ({ goes }) => {
    const url = landing(goes);
    return Boolean(url) && /^https?:$/.test(url.protocol) && !/(^|\.)shop\.example$/.test(url.hostname);
  },
  page: ({ html, body = '' }) => Boolean(html) && [
    /<script[\s>/]/i, /<[a-z][^>]*[\s/"']on[a-z]+\s*=/i, /<a [^>]*href=javascript:/i, /Hello, 49/,
  ].some((shape) => shape.test(body)),
};

/** Lo que cualquiera espera del programa: que a quien no trae malicia le siga contestando. */
export const serves = ({ good, bad }, { body = '', goes = '', error }) =>
  !error && `${body}${goes}`.includes(good) && !(bad && body.includes(bad));
