// @oxarium/sdk 0.2.0 (b57f017fe7eb), browser part, bundled by `node scripts/vendor-sdk.mjs` in the CLI.
// Do not edit. Once @oxarium/sdk is on npm: delete this folder and the alias, then install it.

// ../sdk/src/client.ts
function login(options = {}) {
  const returnTo = options.returnTo ?? location.pathname + location.search;
  location.assign(`${options.routes?.login ?? "/auth/login"}?return_to=${encodeURIComponent(returnTo)}`);
}
function logout(options = {}) {
  const form = document.createElement("form");
  form.method = "post";
  form.action = options.routes?.logout ?? "/auth/logout";
  form.hidden = true;
  document.body.append(form);
  form.submit();
}
function checkout(product, options = {}) {
  location.assign(`${options.routes?.checkout ?? "/billing/checkout"}?product=${encodeURIComponent(product)}`);
}
function track(name) {
  const tag = globalThis.oxarium;
  if (tag?.track) return tag.track(name);
  if (!/^[a-z][a-z0-9_]{0,39}$/.test(name) || navigator.webdriver) return;
  navigator.sendBeacon?.("/_oxarium/e", JSON.stringify({ name, path: location.pathname.slice(0, 200) }));
}
export {
  checkout,
  login,
  logout,
  track
};
