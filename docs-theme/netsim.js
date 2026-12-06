/* ferro-netsim custom mdBook script
 * - Injects Home (..) and Benchmarks (../benchmarks/) links into mdBook's top bar
 * - Syncs light/dark preference cleanly between site/ (`netsim-theme`) and mdBook (`mdbook-theme`)
 */
(function () {
  var LIGHT_THEMES = { light: true, rust: true };

  function syncThemeFromSite() {
    var html = document.documentElement;
    var siteTheme = null;
    try {
      siteTheme = localStorage.getItem('netsim-theme');
    } catch (_) {}

    if (siteTheme !== 'light' && siteTheme !== 'dark') return;

    var isCurrentlyLight = html.classList.contains('light') || html.classList.contains('rust');
    var wantLight = siteTheme === 'light';
    if (isCurrentlyLight === wantLight) return;

    var target = wantLight ? 'light' : 'coal';
    var btn = document.getElementById(target);
    if (btn && typeof btn.click === 'function') {
      btn.click();
    } else {
      ['light', 'rust', 'coal', 'navy', 'ayu'].forEach(function (cls) {
        html.classList.remove(cls);
      });
      html.classList.add(target);
      try {
        localStorage.setItem('mdbook-theme', target);
      } catch (_) {}
    }
  }

  function watchMdbookThemeChanges() {
    var list = document.getElementById('theme-list');
    if (!list) return;
    list.addEventListener('click', function (ev) {
      var target = ev.target && ev.target.closest ? ev.target.closest('button') : null;
      if (!target || !target.id) return;
      var mode = LIGHT_THEMES[target.id] ? 'light' : 'dark';
      try {
        localStorage.setItem('netsim-theme', mode);
      } catch (_) {}
    });
  }

  function injectTopLinks() {
    var rightButtons = document.querySelector('#menu-bar .right-buttons');
    if (!rightButtons || rightButtons.querySelector('.netsim-top-links')) return;

    var prefix = (typeof window.path_to_root === 'string' ? window.path_to_root : '') + '../';

    var nav = document.createElement('span');
    nav.className = 'netsim-top-links';
    nav.setAttribute('aria-label', 'Site navigation');

    var homeLink = document.createElement('a');
    homeLink.className = 'netsim-top-link';
    homeLink.href = prefix;
    homeLink.textContent = 'Home';

    var benchLink = document.createElement('a');
    benchLink.className = 'netsim-top-link';
    benchLink.href = prefix + 'benchmarks/';
    benchLink.textContent = 'Benchmarks';

    nav.appendChild(homeLink);
    nav.appendChild(benchLink);
    rightButtons.insertBefore(nav, rightButtons.firstChild);
  }

  function init() {
    syncThemeFromSite();
    watchMdbookThemeChanges();
    injectTopLinks();
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', init);
  } else {
    init();
  }
})();
