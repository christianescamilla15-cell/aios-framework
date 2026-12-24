/* Antes de pintar: el idioma de la liga, o el del navegador. */
(() => {
  const asked = new URLSearchParams(location.search).get('lang') ?? navigator.language;
  document.documentElement.lang = asked.toLowerCase().startsWith('es') ? 'es' : 'en';
  document.title = document.documentElement.lang === 'es' ? 'Dowser · Tapa la fuga' : 'Dowser · Plug the leak';
})();
