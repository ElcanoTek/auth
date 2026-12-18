(function () {
  'use strict';
  function normalize(value) {
    var base = (value || '').trim().toLowerCase().split('-')[0];
    if (base === 'iw') return 'he';
    return ['en', 'es', 'pt', 'de', 'fr', 'it', 'hi', 'bn', 'uk', 'zh', 'ja', 'ko', 'ru', 'ar', 'he', 'pl', 'nl', 'tr'].indexOf(base) >= 0 ? base : '';
  }
  function textDir(lang) {
    return lang === 'ar' || lang === 'he' ? 'rtl' : 'ltr';
  }
  var page = document.documentElement;
  if (page.lang) {
    page.dir = textDir(normalize(page.lang) || page.lang);
  }
  var url = new URL(window.location.href);
  var explicit = normalize(url.searchParams.get('lang'));
  var oidc = (url.searchParams.get('ui_locales') || '').split(/\s+/).map(normalize).filter(Boolean)[0];
  var saved = '';
  try { saved = normalize(localStorage.getItem('elcano.language')); } catch (_) { /* Storage can be unavailable. */ }
  var selected = explicit || oidc || saved;
  if (selected && page.dataset.languageSync === 'true' && selected !== page.lang) {
    url.searchParams.set('lang', selected);
    window.location.replace(url.href);
    return;
  }
  if (explicit || oidc) {
    try { localStorage.setItem('elcano.language', explicit || oidc); } catch (_) { /* The server cookie also persists the choice. */ }
  }
  document.addEventListener('DOMContentLoaded', function () {
    // Flag owns theme behavior; this adapter supplies the translated labels.
    // Its theme mutation precedes its label update, so the observer runs last.
    var toggles = document.querySelectorAll('[data-theme-label-light]');
    function syncThemeLabels() {
      toggles.forEach(function (toggle) {
        toggle.setAttribute('aria-label', page.dataset.theme === 'dark' ? toggle.dataset.themeLabelLight : toggle.dataset.themeLabelDark);
      });
    }
    if (toggles.length) {
      new MutationObserver(syncThemeLabels).observe(page, { attributes: true, attributeFilter: ['data-theme'] });
      syncThemeLabels();
    }
    var form = document.querySelector('[data-language-choice]');
    if (!form) return;
    form.addEventListener('submit', function () {
      try { localStorage.setItem('elcano.language', form.elements.lang.value); } catch (_) { /* The query parameter still works. */ }
    });
  });
}());
