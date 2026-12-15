// Single sign-on callback: posts the authorization code and state to the console window that
// opened this pop-up (same origin only), removes them from the address bar, and closes.
(function () {
  var params = new URLSearchParams(window.location.search);
  var message = {
    type: 'rsh-oidc-callback',
    code: params.get('code'),
    state: params.get('state'),
    error: params.get('error'),
  };
  window.history.replaceState(null, '', window.location.pathname);
  if (window.opener && window.opener !== window) {
    window.opener.postMessage(message, window.location.origin);
  }
  window.close();
})();
