// Sets data-theme on <html> before the application loads, so the first paint uses the right theme.
(function () {
  try {
    var stored = window.localStorage.getItem('rsh.theme');
    var pref = stored === 'light' || stored === 'dark' ? stored : 'system';
    var dark =
      pref === 'dark' ||
      (pref === 'system' && window.matchMedia('(prefers-color-scheme: dark)').matches);
    document.documentElement.dataset.theme = dark ? 'dark' : 'light';
  } catch (e) {
    document.documentElement.dataset.theme = 'light';
  }
})();
