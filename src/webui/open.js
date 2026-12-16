'use strict';
// Run once, by the page a link from NetSentinel opens. That page carries the
// token every request to the dashboard's API must send. It is kept in this
// browser's storage for this address and port, which no other local server's
// pages can read (a cookie alone is sent to every port on 127.0.0.1), and then
// the dashboard is opened at the page the link named (#audit).
(function () {
  const meta = document.querySelector('meta[name="netsentinel-token"]');
  const token = meta ? meta.getAttribute('content') || '' : '';
  try {
    localStorage.setItem('netsentinel-token', token);
  } catch (e) {
    // Storage off for this site: this tab alone, until it is closed.
    try { sessionStorage.setItem('netsentinel-token', token); } catch (e2) { /* nothing to keep it in */ }
  }
  location.replace('/' + location.hash);
})();
