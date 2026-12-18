// Single sign-on callback: posts the authorization code and state to the console window that
// started the request (same origin only), removes them from the address bar, and closes. The
// request came either from a pop-up (`window.opener`) or, for a silent renewal, from a hidden
// frame (`window.parent`).
(function () {
  var params = new URLSearchParams(window.location.search);
  var message = {
    type: 'rsh-oidc-callback',
    code: params.get('code'),
    state: params.get('state'),
    error: params.get('error'),
  };
  window.history.replaceState(null, '', window.location.pathname);
  var popup = window.opener && window.opener !== window;
  var framed = !popup && window.parent && window.parent !== window;
  var target = popup ? window.opener : framed ? window.parent : null;
  if (target) {
    target.postMessage(message, window.location.origin);
  }
  if (popup) window.close();
})();
