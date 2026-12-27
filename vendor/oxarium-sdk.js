// @oxarium/sdk 0.2.0 (b57f017fe7eb), server part, bundled by `node scripts/vendor-sdk.mjs` in the CLI.
// Do not edit. Once @oxarium/sdk is on npm: delete this folder and the alias, then install it.

// ../sdk/src/errors.ts
var OxariumError = class extends Error {
  name = "OxariumError";
  code;
  /** HTTP status of the API answer; 0 when the failure is local. */
  status;
  errors;
  requestId;
  /** For `Retry-After` answers (429, 503): seconds to wait. */
  retryAfter;
  /** The API's whole problem document, e.g. `balance` on `insufficient_balance`. */
  problem;
  /** For `signed_out`: the answer to give (401 for an API call, a redirect for a page). */
  response;
  constructor(code, message, options = {}) {
    super(message, options.cause === void 0 ? void 0 : { cause: options.cause });
    this.code = code;
    this.status = options.status ?? 0;
    this.errors = options.errors ?? [];
    this.requestId = options.requestId;
    this.retryAfter = options.retryAfter;
    this.problem = options.problem ?? {};
    this.response = options.response;
  }
};
var isOxariumError = (error, code) => error instanceof OxariumError && (code === void 0 || error.code === code);

// ../sdk/src/config.ts
function processEnv() {
  const scope = globalThis;
  return scope.process?.env ?? {};
}
var isLoopback = (url) => url.protocol === "http:" && /^(localhost|127\.\d+\.\d+\.\d+|\[::1\])$/.test(url.hostname);
function address(value, name) {
  let url;
  try {
    url = new URL(value);
  } catch {
    throw new OxariumError("configuration", `${name} is not a URL: ${value}`);
  }
  if (url.protocol !== "https:" && !isLoopback(url)) {
    throw new OxariumError("configuration", `${name} must use https`);
  }
  if (url.search || url.hash || url.username || url.password) {
    throw new OxariumError("configuration", `${name} must be an address without a query or a login`);
  }
  return url.origin + url.pathname.replace(/\/+$/, "");
}
function origin(value, name) {
  const found = address(value, name);
  if (found !== new URL(found).origin) {
    throw new OxariumError("configuration", `${name} must be an origin without a path: ${value}`);
  }
  return found;
}
function resolveConfig(options = {}) {
  const env = options.env ?? processEnv();
  const recent = (name, given) => {
    const value = given ?? env[name];
    if (value) return value;
    throw new OxariumError(
      "configuration",
      `${name} is not set. The server sets it from 0.1.0-rc.4 on, while sign-in is on; an app gets it when it is deployed again`
    );
  };
  const apiUrl = address(recent("OXARIUM_API_URL", options.apiUrl), "apiUrl");
  const signInUrl = origin(recent("OXARIUM_SIGN_IN_URL", options.signInUrl), "signInUrl");
  const clientId = options.clientId ?? env.OXARIUM_CLIENT_ID;
  if (!clientId) throw new OxariumError("configuration", "OXARIUM_CLIENT_ID is not set");
  const appUrl = options.appUrl ?? env.OXARIUM_URL;
  const fetcher = options.fetch ?? globalThis.fetch;
  const webOrigins = (options.webOrigins ?? []).map((value) => origin(value, "webOrigins"));
  return {
    apiUrl,
    signInUrl,
    issuer: `${apiUrl}/auth/v1`,
    clientId,
    secretKey: options.secretKey ?? env.OXARIUM_SECRET_KEY,
    appUrl: appUrl ? origin(appUrl, "appUrl") : void 0,
    // Unbound `fetch` throws "Illegal invocation" on some runtimes.
    fetch: (input, init) => fetcher(input, init),
    routes: {
      login: "/auth/login",
      callback: "/auth/callback",
      logout: "/auth/logout",
      checkout: "/billing/checkout",
      home: webOrigins[0] ? `${webOrigins[0]}/` : "/",
      ...options.routes
    },
    webOrigins,
    scopes: [.../* @__PURE__ */ new Set(["openid", ...options.scopes ?? ["email", "profile", "offline_access", "attributes"]])],
    now: options.now ?? Date.now
  };
}
function requireSecretKey(config) {
  if (!config.secretKey) throw new OxariumError("configuration", "OXARIUM_SECRET_KEY is not set");
  return config.secretKey;
}

// ../sdk/src/cookies.ts
function readCookies(header2) {
  const cookies = /* @__PURE__ */ new Map();
  for (const pair of (header2 ?? "").split(";")) {
    const index = pair.indexOf("=");
    if (index < 1) continue;
    const name = pair.slice(0, index).trim();
    if (!cookies.has(name)) cookies.set(name, pair.slice(index + 1).trim());
  }
  return cookies;
}
function cookie(name, value, maxAge) {
  return `${name}=${value}; Path=/; Max-Age=${maxAge}; HttpOnly; Secure; SameSite=Lax`;
}
var CHUNK = 3800;
var MAX_CHUNKS = 4;
function chunked(name, value, maxAge, previous) {
  const parts = [];
  for (let at = 0; at < value.length; at += CHUNK) parts.push(value.slice(at, at + CHUNK));
  if (parts.length > MAX_CHUNKS) throw new RangeError("session too large for cookies");
  const out = parts.map((part, index) => cookie(index ? `${name}.${index}` : name, part, maxAge));
  for (let index = Math.max(parts.length, 1); index < MAX_CHUNKS; index++) {
    if (previous.has(`${name}.${index}`)) out.push(cookie(`${name}.${index}`, "", 0));
  }
  return out;
}
function readChunked(name, cookies) {
  let value = cookies.get(name);
  if (!value) return void 0;
  for (let index = 1; index < MAX_CHUNKS; index++) {
    const part = cookies.get(`${name}.${index}`);
    if (!part) break;
    value += part;
  }
  return value;
}
function clearChunked(name, cookies) {
  const out = [cookie(name, "", 0)];
  for (let index = 1; index < MAX_CHUNKS; index++) {
    if (cookies.has(`${name}.${index}`)) out.push(cookie(`${name}.${index}`, "", 0));
  }
  return out;
}
function applySetCookies(header2, setCookies) {
  const cookies = readCookies(header2);
  for (const line of setCookies) {
    const pair = line.split(";", 1)[0];
    const index = pair.indexOf("=");
    if (index < 1) continue;
    const name = pair.slice(0, index).trim();
    const value = pair.slice(index + 1).trim();
    if (value === "" || /;\s*max-age=0\b/i.test(line)) cookies.delete(name);
    else cookies.set(name, value);
  }
  return [...cookies].map(([name, value]) => `${name}=${value}`).join("; ");
}

// ../sdk/src/encoding.ts
var encoder = new TextEncoder();
var decoder = new TextDecoder();
var utf8 = (text2) => encoder.encode(text2);
var text = (bytes) => decoder.decode(bytes);
function base64(bytes) {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary);
}
function base64url(bytes) {
  return base64(bytes).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
function fromBase64(value) {
  if (!/^[A-Za-z0-9+/_-]*={0,2}$/.test(value)) throw new TypeError("not base64");
  const binary = atob(value.replace(/-/g, "+").replace(/_/g, "/").replace(/=+$/, ""));
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes;
}
function randomToken(bytes = 32) {
  return base64url(crypto.getRandomValues(new Uint8Array(bytes)));
}
function timingSafeEqual(a, b) {
  const left = utf8(a);
  const right = utf8(b);
  let difference = left.length ^ right.length;
  for (let i = 0; i < left.length; i++) difference |= left[i] ^ (right[i % (right.length || 1)] ?? 0);
  return difference === 0;
}
async function sha256(data) {
  const bytes = typeof data === "string" ? utf8(data) : data;
  return new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
}

// ../sdk/src/http.ts
async function fail(response) {
  let problem = {};
  try {
    const body = await response.json();
    if (body && typeof body === "object") problem = body;
  } catch {
  }
  const code = typeof problem.code === "string" ? problem.code : typeof problem.error === "string" ? problem.error : response.status === 401 ? "unauthenticated" : response.status === 429 ? "rate_limited" : `http_${response.status}`;
  const message = [problem.detail, problem.title, problem.error_description].find((v) => typeof v === "string") ?? `request failed with ${response.status}`;
  const retryAfter = Number(response.headers.get("retry-after"));
  throw new OxariumError(code, message, {
    status: response.status,
    errors: Array.isArray(problem.errors) ? problem.errors : [],
    requestId: typeof problem.request_id === "string" ? problem.request_id : response.headers.get("x-request-id") ?? void 0,
    retryAfter: Number.isFinite(retryAfter) && retryAfter > 0 ? retryAfter : void 0,
    problem
  });
}
async function send(config, input, init) {
  try {
    return await config.fetch(input, { ...init, redirect: "manual" });
  } catch (cause) {
    throw new OxariumError("network", `could not reach ${new URL(input).host}`, { cause });
  }
}
async function api(config, method, path, request = {}) {
  if (/\/\.\.?(\/|$)/.test(path)) throw new OxariumError("not_found", "no such id", { status: 404 });
  const url = new URL(config.apiUrl + path);
  for (const [name, value] of Object.entries(request.query ?? {})) {
    if (value !== void 0) url.searchParams.set(name, String(value));
  }
  const headers = {
    accept: "application/json",
    authorization: `Bearer ${request.bearer ?? requireSecretKey(config)}`,
    ...request.headers
  };
  if (request.body !== void 0) headers["content-type"] = "application/json";
  const response = await send(config, url.href, {
    method,
    headers,
    body: request.body === void 0 ? void 0 : JSON.stringify(request.body)
  });
  if (!response.ok) return fail(response);
  if (response.status === 204 || response.status === 202) return void 0;
  return await response.json();
}
var segment = (value) => encodeURIComponent(value);

// ../sdk/src/jwt.ts
var ACCESS_AUDIENCE = "authenticated";
var JWKS_TTL = 10 * 6e4;
var REFETCH_INTERVAL = 6e4;
var MAX_TOKEN_LENGTH = 16384;
var invalid = (reason, cause) => new OxariumError("invalid_token", `invalid token: ${reason}`, { cause });
function json(part, what) {
  try {
    const value = JSON.parse(text(fromBase64(part)));
    if (value && typeof value === "object" && !Array.isArray(value)) return value;
  } catch {
  }
  throw invalid(`${what} is not a JSON object`);
}
function createTokenCheck(options) {
  const fetcher = options.fetch ?? ((input, init) => fetch(input, init));
  const now = options.now ?? Date.now;
  const skew = options.clockSkew ?? 30;
  const keys = /* @__PURE__ */ new Map();
  let fetchedAt = -Infinity;
  let pending;
  async function load() {
    let body;
    try {
      const response = await fetcher(`${options.issuer}/.well-known/jwks.json`, {
        headers: { accept: "application/json" },
        redirect: "error"
      });
      if (!response.ok) throw new Error(`HTTP ${response.status}`);
      body = await response.json();
    } catch (cause) {
      throw new OxariumError("network", "could not fetch the signing keys", { cause });
    }
    const next = /* @__PURE__ */ new Map();
    for (const jwk of body.keys ?? []) {
      if (!jwk.kid || jwk.kty !== "EC" || jwk.crv !== "P-256" || !jwk.x || !jwk.y) continue;
      if (jwk.use && jwk.use !== "sig") continue;
      try {
        next.set(
          jwk.kid,
          await crypto.subtle.importKey(
            "jwk",
            { kty: "EC", crv: "P-256", x: jwk.x, y: jwk.y },
            { name: "ECDSA", namedCurve: "P-256" },
            false,
            ["verify"]
          )
        );
      } catch {
      }
    }
    keys.clear();
    for (const [kid, key] of next) keys.set(kid, key);
    fetchedAt = now();
  }
  function refresh() {
    pending ??= load().finally(() => pending = void 0);
    return pending;
  }
  async function keyFor(kid) {
    if (now() - fetchedAt > JWKS_TTL) await refresh();
    let key = keys.get(kid);
    if (!key && now() - fetchedAt >= REFETCH_INTERVAL) {
      await refresh();
      key = keys.get(kid);
    }
    if (!key) throw invalid("signed with an unknown key");
    return key;
  }
  return async (token, audience) => {
    if (typeof token !== "string" || token.length > MAX_TOKEN_LENGTH) throw invalid("malformed");
    const parts = token.split(".");
    if (parts.length !== 3 || parts.some((part) => !part)) throw invalid("malformed");
    const [head, body, signature] = parts;
    const header2 = json(head, "header");
    if (header2.alg !== "ES256") throw invalid("algorithm is not ES256");
    if (typeof header2.kid !== "string" || !header2.kid) throw invalid("no key id");
    if (header2.crit !== void 0) throw invalid("unsupported critical header");
    const key = await keyFor(header2.kid);
    let signed;
    try {
      signed = await crypto.subtle.verify(
        { name: "ECDSA", hash: "SHA-256" },
        key,
        fromBase64(signature),
        utf8(`${head}.${body}`)
      );
    } catch (cause) {
      throw invalid("signature unreadable", cause);
    }
    if (!signed) throw invalid("signature mismatch");
    const claims = json(body, "payload");
    const seconds = now() / 1e3;
    if (claims.iss !== options.issuer) throw invalid("wrong issuer");
    const audiences = Array.isArray(claims.aud) ? claims.aud : [claims.aud];
    if (!audiences.includes(audience)) throw invalid("wrong audience");
    if (audiences.length > 1 && claims.azp !== audience) throw invalid("wrong audience");
    if (typeof claims.exp !== "number" || claims.exp + skew <= seconds) throw invalid("expired");
    if (typeof claims.nbf === "number" && claims.nbf - skew > seconds) throw invalid("not valid yet");
    if (typeof claims.iat === "number" && claims.iat - skew > seconds) throw invalid("issued in the future");
    if (typeof claims.sub !== "string" || !claims.sub) throw invalid("no subject");
    return claims;
  };
}

// ../sdk/src/seal.ts
var VERSION = "v1";
function createSealer(secretKey, purpose) {
  let key;
  const derive = () => key ??= crypto.subtle.importKey("raw", utf8(secretKey), "HKDF", false, ["deriveKey"]).then(
    (material) => crypto.subtle.deriveKey(
      { name: "HKDF", hash: "SHA-256", salt: utf8("oxarium-sdk"), info: utf8(`${VERSION}:${purpose}`) },
      material,
      { name: "AES-GCM", length: 256 },
      false,
      ["encrypt", "decrypt"]
    )
  );
  const aad = utf8(purpose);
  return {
    async seal(value) {
      const iv = crypto.getRandomValues(new Uint8Array(12));
      const sealed = await crypto.subtle.encrypt(
        { name: "AES-GCM", iv, additionalData: aad },
        await derive(),
        utf8(JSON.stringify(value))
      );
      return `${VERSION}.${base64url(iv)}.${base64url(new Uint8Array(sealed))}`;
    },
    async open(sealed) {
      if (!sealed) return void 0;
      const [version, iv, data, ...rest] = sealed.split(".");
      if (version !== VERSION || !iv || !data || rest.length) return void 0;
      try {
        const plain = await crypto.subtle.decrypt(
          { name: "AES-GCM", iv: fromBase64(iv), additionalData: aad },
          await derive(),
          fromBase64(data)
        );
        return JSON.parse(text(new Uint8Array(plain)));
      } catch {
        return void 0;
      }
    }
  };
}

// ../sdk/src/auth.ts
var SESSION_COOKIE = "__Host-oxa_session";
var TRANSACTION_COOKIE = "__Host-oxa_tx";
var SESSION_MAX_AGE = 30 * 24 * 3600;
var TRANSACTION_MAX_AGE = 600;
var REFRESH_BEFORE = 60;
var REFRESH_SHARE = 3e4;
function issuedElsewhere(token, issuer) {
  try {
    const claims = JSON.parse(text(fromBase64(token.split(".")[1] ?? "")));
    return typeof claims.iss === "string" && claims.iss !== issuer;
  } catch {
    return false;
  }
}
var headersOnly = (input) => !(input instanceof Request) && !("req" in input) && typeof input.get === "function";
var toRequest = (input) => {
  if (input instanceof Request) return input;
  if (headersOnly(input)) return new Request("http://localhost/", { headers: { cookie: input.get("cookie") ?? "" } });
  return input.req.raw;
};
function safeReturnTo(value, fallback, origins = []) {
  if (!value || value.length > 2048) return fallback;
  if (/^https?:\/\//i.test(value) && !/[\u0000-\u001f\u007f\\]/.test(value)) {
    try {
      const url = new URL(value);
      return origins.includes(url.origin) && !url.username && !url.password ? url.href : fallback;
    } catch {
      return fallback;
    }
  }
  if (!value.startsWith("/") || value.startsWith("//")) return fallback;
  if (/[\u0000-\u001f\u007f\\]/.test(value)) return fallback;
  try {
    const probe = "https://oxarium.invalid";
    const url = new URL(value, probe);
    if (url.origin !== probe) return fallback;
    const path = url.pathname + url.search + url.hash;
    return path.startsWith("//") ? fallback : path;
  } catch {
    return fallback;
  }
}
function createAuth(config, check, balances) {
  let sealers;
  const seal = () => {
    const key = requireSecretKey(config);
    return sealers ??= {
      session: createSealer(key, "session"),
      transaction: createSealer(key, "transaction")
    };
  };
  const pending = /* @__PURE__ */ new WeakMap();
  function setCookies(input, values) {
    if (headersOnly(input)) return;
    const context = input;
    if (!(input instanceof Request) && typeof context.header === "function") {
      for (const value of values) context.header("set-cookie", value, { append: true });
      return;
    }
    const request = toRequest(input);
    pending.set(request, [...pending.get(request) ?? [], ...values]);
  }
  const appUrl = (request) => config.appUrl ?? new URL(request.url).origin;
  const absolute = (request, target) => target.startsWith("/") ? appUrl(request) + target : target;
  const now = () => Math.floor(config.now() / 1e3);
  async function oauth(path, parameters) {
    const form = (value) => encodeURIComponent(value).replace(/%20/g, "+");
    return send(config, `${config.issuer}/oauth/${path}`, {
      method: "POST",
      headers: {
        accept: "application/json",
        "content-type": "application/x-www-form-urlencoded",
        authorization: `Basic ${base64(utf8(`${form(config.clientId)}:${form(requireSecretKey(config))}`))}`
      },
      body: new URLSearchParams(parameters).toString()
    });
  }
  async function token(parameters) {
    const response = await oauth("token", parameters);
    if (!response.ok) return fail(response);
    return await response.json();
  }
  async function sessionCookies(session, previous) {
    return chunked(SESSION_COOKIE, await seal().session.seal(session), SESSION_MAX_AGE, previous);
  }
  async function renew(session) {
    try {
      const tokens = await token({ grant_type: "refresh_token", refresh_token: session.rt });
      return tokens.access_token ? { ...session, at: tokens.access_token, rt: tokens.refresh_token ?? session.rt } : null;
    } catch (error) {
      if (error instanceof OxariumError && error.status >= 400 && error.status < 500 && error.status !== 429) {
        return null;
      }
      throw error;
    }
  }
  const refreshes = /* @__PURE__ */ new Map();
  function refresh(session) {
    const key = session.rt;
    const known = refreshes.get(key);
    if (known) return known.result;
    const result = (async () => {
      let renewed = await renew(session);
      if (renewed && issuedElsewhere(renewed.at, config.issuer)) renewed = await renew(renewed);
      return renewed && { ...renewed, exp: (await check(renewed.at, ACCESS_AUDIENCE)).exp };
    })();
    refreshes.set(key, { result, at: config.now() });
    result.catch(() => refreshes.delete(key));
    for (const [old, entry] of refreshes) {
      if (config.now() - entry.at > REFRESH_SHARE) refreshes.delete(old);
    }
    return result;
  }
  async function current(input) {
    const request = toRequest(input);
    const cookies = readCookies(request.headers.get("cookie"));
    let session = await seal().session.open(readChunked(SESSION_COOKIE, cookies));
    if (!session || typeof session.at !== "string") return null;
    const elsewhere = issuedElsewhere(session.at, config.issuer);
    if ((elsewhere || session.exp - now() < REFRESH_BEFORE) && session.rt && !headersOnly(input)) {
      let renewed;
      try {
        renewed = await refresh(session);
      } catch (error) {
        if (elsewhere || session.exp <= now()) throw error;
        renewed = session;
      }
      if (!renewed) {
        setCookies(input, clearChunked(SESSION_COOKIE, cookies));
        return null;
      }
      if (renewed !== session) {
        session = renewed;
        setCookies(input, await sessionCookies(session, cookies));
      }
    }
    try {
      return { session, claims: await check(session.at, ACCESS_AUDIENCE) };
    } catch (error) {
      if (error instanceof OxariumError && error.code === "invalid_token") {
        setCookies(input, clearChunked(SESSION_COOKIE, cookies));
        return null;
      }
      throw error;
    }
  }
  function toUser(session, claims, record) {
    const attrs = claims.attrs && typeof claims.attrs === "object" ? claims.attrs : {};
    let lazy;
    return {
      id: claims.sub,
      email: record?.email ?? session.profile.email,
      emailVerified: record?.email_verified ?? session.profile.email_verified ?? false,
      name: record?.name ?? session.profile.name,
      picture: record?.picture ?? session.profile.picture,
      attributes: record?.attributes ?? attrs,
      sessionId: typeof claims.sid === "string" ? claims.sid : void 0,
      environment: typeof claims.env === "string" ? claims.env : void 0,
      scopes: typeof claims.scope === "string" ? claims.scope.split(" ").filter(Boolean) : [],
      accessToken: session.at,
      get balances() {
        return lazy ??= balances(claims.sub);
      }
    };
  }
  function signedOut(request) {
    const page = request.method === "GET" && (request.headers.get("accept") ?? "").includes("text/html");
    const url = new URL(request.url);
    const response = page ? redirect(`${config.routes.login}?return_to=${encodeURIComponent(url.pathname + url.search)}`) : new Response(
      JSON.stringify({ type: "about:blank", title: "Not signed in", status: 401, code: "unauthenticated" }),
      { status: 401, headers: { "content-type": "application/problem+json", "cache-control": "no-store" } }
    );
    return new OxariumError("signed_out", "not signed in", { status: 401, response });
  }
  let discovered;
  async function authorizationEndpoint(app) {
    if (!isLoopback(new URL(app))) return new URL(`${config.signInUrl}/oauth/authorize`);
    discovered ??= discover().catch((error) => {
      discovered = void 0;
      throw error;
    });
    return new URL(await discovered);
  }
  async function discover() {
    const response = await send(config, `${config.issuer}/.well-known/openid-configuration`, {
      headers: { accept: "application/json" }
    });
    if (!response.ok) return fail(response);
    const found = await response.json();
    if (found.issuer !== config.issuer || !found.authorization_endpoint) {
      throw new OxariumError("configuration", `the server names ${found.issuer} as the issuer, not ${config.issuer}`);
    }
    return found.authorization_endpoint;
  }
  const auth = {
    login(options = {}) {
      return async (input) => {
        const request = toRequest(input);
        const url = new URL(request.url);
        const transaction = {
          state: randomToken(),
          nonce: randomToken(),
          verifier: randomToken(48),
          returnTo: safeReturnTo(url.searchParams.get("return_to"), config.routes.home, config.webOrigins),
          redirectUri: appUrl(request) + config.routes.callback
        };
        const authorize = await authorizationEndpoint(appUrl(request));
        const parameters = {
          response_type: "code",
          client_id: config.clientId,
          redirect_uri: transaction.redirectUri,
          scope: config.scopes.join(" "),
          state: transaction.state,
          nonce: transaction.nonce,
          code_challenge: base64url(await sha256(transaction.verifier)),
          code_challenge_method: "S256",
          ...options.prompt ? { prompt: options.prompt } : {},
          ...options.loginHint ? { login_hint: options.loginHint } : {}
        };
        for (const [name, value] of Object.entries(parameters)) authorize.searchParams.set(name, value);
        return redirect(authorize.href, [
          cookie(TRANSACTION_COOKIE, await seal().transaction.seal(transaction), TRANSACTION_MAX_AGE)
        ]);
      };
    },
    callback() {
      return async (input) => {
        const request = toRequest(input);
        const url = new URL(request.url);
        const cookies = readCookies(request.headers.get("cookie"));
        const clear = cookie(TRANSACTION_COOKIE, "", 0);
        const failed = (code2) => new Response(`Sign-in did not complete (${code2}). Start again at ${config.routes.login}
`, {
          status: 400,
          headers: { "content-type": "text/plain; charset=utf-8", "cache-control": "no-store", "set-cookie": clear }
        });
        const transaction = await seal().transaction.open(cookies.get(TRANSACTION_COOKIE));
        const state = url.searchParams.get("state") ?? "";
        if (!transaction || !state || !timingSafeEqual(state, transaction.state)) return failed("invalid_state");
        if (url.searchParams.get("iss") !== config.issuer) return failed("invalid_issuer");
        const refused = url.searchParams.get("error");
        if (refused) return failed(/^[a-z_]{1,40}$/.test(refused) ? refused : "sign_in_failed");
        const code = url.searchParams.get("code");
        if (!code) return failed("sign_in_failed");
        let session;
        try {
          const tokens = await token({
            grant_type: "authorization_code",
            code,
            redirect_uri: transaction.redirectUri,
            code_verifier: transaction.verifier
          });
          if (!tokens.access_token || !tokens.id_token) return failed("sign_in_failed");
          const [id, access] = await Promise.all([
            check(tokens.id_token, config.clientId),
            check(tokens.access_token, ACCESS_AUDIENCE)
          ]);
          if (typeof id.nonce !== "string" || !timingSafeEqual(id.nonce, transaction.nonce)) {
            return failed("invalid_state");
          }
          if (id.sub !== access.sub) return failed("sign_in_failed");
          const string = (value) => typeof value === "string" ? value : void 0;
          session = {
            at: tokens.access_token,
            rt: tokens.refresh_token,
            exp: access.exp,
            profile: {
              email: string(id.email),
              email_verified: id.email_verified === true,
              name: string(id.name),
              picture: string(id.picture)
            }
          };
        } catch (error) {
          if (error instanceof OxariumError && error.code === "configuration") throw error;
          return failed(error instanceof OxariumError && error.code === "network" ? "network" : "sign_in_failed");
        }
        return redirect(absolute(request, transaction.returnTo), [clear, ...await sessionCookies(session, cookies)]);
      };
    },
    logout() {
      return async (input) => {
        const request = toRequest(input);
        if (request.method !== "POST") return new Response(null, { status: 405, headers: { allow: "POST" } });
        const origin2 = request.headers.get("origin");
        const site = request.headers.get("sec-fetch-site");
        if (origin2 && origin2 !== appUrl(request) && !config.webOrigins.includes(origin2) || !origin2 && site && site !== "same-origin" && site !== "none") {
          return new Response(null, { status: 403 });
        }
        const cookies = readCookies(request.headers.get("cookie"));
        const session = await seal().session.open(readChunked(SESSION_COOKIE, cookies));
        if (session?.rt) {
          await oauth("revoke", { token: session.rt, token_type_hint: "refresh_token" }).catch(() => void 0);
        }
        const end = new URL(`${config.signInUrl}/logout`);
        end.search = new URLSearchParams({
          client_id: config.clientId,
          post_logout_redirect_uri: absolute(request, config.routes.home)
        }).toString();
        return redirect(end.href, clearChunked(SESSION_COOKIE, cookies), 303);
      };
    },
    async getUser(input, options = {}) {
      const found = await current(input);
      if (!found) return null;
      if (!options.fresh) return toUser(found.session, found.claims);
      try {
        const record = await api(config, "GET", "/v1/me", { bearer: found.session.at });
        return toUser(found.session, found.claims, record);
      } catch (error) {
        if (error instanceof OxariumError && (error.status === 401 || error.status === 403)) {
          setCookies(input, clearChunked(SESSION_COOKIE, readCookies(toRequest(input).headers.get("cookie"))));
          return null;
        }
        throw error;
      }
    },
    async requireUser(input, options) {
      const user = await auth.getUser(input, options);
      if (!user) throw signedOut(toRequest(input));
      return user;
    },
    respond(input, response) {
      const cookies = pending.get(toRequest(input));
      if (!cookies?.length) return response;
      const out = new Response(response.body, response);
      for (const value of cookies) out.headers.append("set-cookie", value);
      return out;
    },
    middleware(options = {}) {
      const guarded = (pathname) => typeof options.protect === "function" ? options.protect(pathname) : (options.protect ?? []).some((prefix) => pathname === prefix || pathname.startsWith(`${prefix.replace(/\/$/, "")}/`));
      return async (request) => {
        const user = await auth.getUser(request);
        if (!user && guarded(new URL(request.url).pathname)) return auth.respond(request, signedOut(request).response);
        const headers = new Headers({ "x-middleware-next": "1" });
        const refreshed = pending.get(request);
        if (refreshed?.length) {
          const forwarded = new Headers(request.headers);
          forwarded.set("cookie", applySetCookies(request.headers.get("cookie"), refreshed));
          const names = [];
          for (const [name, value] of forwarded) {
            headers.set(`x-middleware-request-${name}`, value);
            names.push(name);
          }
          headers.set("x-middleware-override-headers", names.join(","));
        }
        return auth.respond(request, new Response(null, { headers }));
      };
    }
  };
  return auth;
}
function redirect(location, cookies = [], status = 302) {
  const headers = new Headers({ location, "cache-control": "no-store" });
  for (const value of cookies) headers.append("set-cookie", value);
  return new Response(null, { status, headers });
}

// ../sdk/src/types.ts
var userId = (user) => typeof user === "string" ? user : user.id;

// ../sdk/src/services.ts
function createUsers(config) {
  return {
    get: (user) => api(config, "GET", `/v1/users/${segment(userId(user))}`),
    list: (filter = {}) => api(config, "GET", "/v1/users", { query: filter }),
    setAttributes: (user, attributes) => api(config, "PATCH", `/v1/users/${segment(userId(user))}/attributes`, { body: attributes }),
    verifySession: (sessionId) => api(config, "POST", "/v1/sessions/verify", { body: { session_id: sessionId } })
  };
}
var ACCESS_TTL = 3e4;
var ACCESS_NO_TTL = 3e3;
var ACCESS_CACHE_SIZE = 5e3;
function list(body) {
  return Array.isArray(body) ? body : body.data ?? [];
}
function createBilling(config, auth) {
  const access = /* @__PURE__ */ new Map();
  const billing = {
    async createCheckout(request) {
      if (!Number.isSafeInteger(request.amount ?? 1) || (request.amount ?? 1) <= 0) {
        throw new OxariumError("validation_failed", "amount must be a positive whole number of the minor unit");
      }
      const body = await api(config, "POST", "/v1/checkouts", {
        body: {
          product: request.product,
          user_id: request.user === void 0 ? void 0 : userId(request.user),
          customer: request.customer,
          amount: request.amount,
          success_url: request.successUrl,
          cancel_url: request.cancelUrl,
          metadata: request.metadata
        }
      });
      const url = body.checkout_url ?? body.url;
      if (!url) throw new OxariumError("network", "the checkout answer has no link");
      if (request.user !== void 0) access.delete(userId(request.user));
      return {
        url,
        expiresAt: body.expires_at ?? body.payment?.expires_at,
        paymentId: body.payment_id ?? body.payment?.id,
        payment: body.payment
      };
    },
    getPayment: (id) => api(config, "GET", `/v1/payments/${segment(id)}`),
    listPayments: (filter = {}) => api(config, "GET", "/v1/payments", {
      query: {
        user_id: filter.user === void 0 ? void 0 : userId(filter.user),
        status: filter.status,
        cursor: filter.cursor
      }
    }),
    entitlements: async (user) => list(await api(config, "GET", `/v1/users/${segment(userId(user))}/entitlements`)),
    subscriptions: async (user) => list(await api(config, "GET", `/v1/users/${segment(userId(user))}/subscriptions`)),
    async hasAccess(user, entitlement) {
      const id = userId(user);
      const holds = (granted) => granted.some(
        (grant) => grant.entitlement === entitlement && (grant.expires_at === null || Date.parse(grant.expires_at) > config.now())
      );
      const cached = access.get(id);
      if (cached && config.now() - cached.at <= ACCESS_TTL) {
        const age = config.now() - cached.at;
        const yes = holds(await cached.list);
        if (yes || age <= ACCESS_NO_TTL) return yes;
      }
      const entry = { at: config.now(), list: billing.entitlements(id) };
      access.delete(id);
      access.set(id, entry);
      entry.list.catch(() => access.delete(id));
      if (access.size > ACCESS_CACHE_SIZE) access.delete(access.keys().next().value);
      return holds(await entry.list);
    },
    checkout(options = {}) {
      return async (input) => {
        const request = input instanceof Request ? input : input.req.raw;
        if (request.headers.get("sec-fetch-site") === "cross-site") return new Response(null, { status: 403 });
        const url = new URL(request.url);
        const product = url.searchParams.get("product") ?? "";
        if (!/^[a-z0-9][a-z0-9_-]{0,63}$/.test(product)) return new Response(null, { status: 400 });
        let user;
        try {
          user = await auth.requireUser(input);
        } catch (error) {
          if (error instanceof OxariumError && error.response) return auth.respond(input, error.response);
          throw error;
        }
        const origin2 = config.appUrl ?? url.origin;
        const referer = request.headers.get("referer");
        const home = config.routes.home.startsWith("/") ? origin2 + config.routes.home : config.routes.home;
        const back = [origin2, ...config.webOrigins].some((allowed) => referer?.startsWith(`${allowed}/`)) ? referer : home;
        const made = await billing.createCheckout({
          product,
          user,
          successUrl: options.successUrl ?? back,
          cancelUrl: options.cancelUrl ?? back
        });
        return auth.respond(
          input,
          new Response(null, { status: 303, headers: { location: made.url, "cache-control": "no-store" } })
        );
      };
    }
  };
  return billing;
}
function createLedger(config) {
  async function move(direction, name, user, amount, options) {
    if (!Number.isSafeInteger(amount) || amount <= 0) {
      throw new OxariumError("validation_failed", "amount must be a positive whole number");
    }
    const key = options?.idempotencyKey;
    if (typeof key !== "string" || key.length < 8 || key.length > 100) {
      throw new OxariumError("validation_failed", "idempotencyKey must have 8 to 100 characters");
    }
    return api(config, "POST", `/v1/ledgers/${segment(name)}/${direction}`, {
      headers: { "idempotency-key": key },
      body: { user_id: userId(user), amount, reason: options.reason, reference: options.reference }
    });
  }
  const ledger = {
    async balances(user) {
      const body = await api(config, "GET", `/v1/users/${segment(userId(user))}/balances`);
      const rows = Array.isArray(body) ? body : Array.isArray(body.data) ? body.data : void 0;
      const out = /* @__PURE__ */ Object.create(null);
      if (rows) for (const row of rows) out[row.ledger] = row.balance;
      else for (const [name, value] of Object.entries(body)) if (typeof value === "number") out[name] = value;
      return out;
    },
    balance: async (name, user) => (await ledger.balances(user))[name] ?? 0,
    credit: (name, user, amount, options) => move("credit", name, user, amount, options),
    debit: (name, user, amount, options) => move("debit", name, user, amount, options),
    entries: (name, filter = {}) => api(config, "GET", `/v1/ledgers/${segment(name)}/entries`, {
      query: { user_id: filter.user === void 0 ? void 0 : userId(filter.user), cursor: filter.cursor }
    })
  };
  return ledger;
}
var EVENT_NAME = /^[a-z][a-z0-9_]{0,39}$/;
function createAnalytics(config) {
  return {
    async track(name, options = {}) {
      if (!EVENT_NAME.test(name)) return false;
      try {
        await api(config, "POST", "/v1/events", {
          body: {
            name,
            user_id: options.user === void 0 ? void 0 : userId(options.user),
            props: options.props,
            revenue_minor: options.revenue?.minor,
            currency: options.revenue?.currency
          }
        });
        return true;
      } catch {
        return false;
      }
    }
  };
}

// ../sdk/src/webhooks.ts
var KEYS_TTL = 10 * 6e4;
var REFETCH_INTERVAL2 = 6e4;
var MAX_BODY = 1048576;
var refuse = (reason) => new OxariumError("invalid_signature", `webhook refused: ${reason}`);
function header(headers, name) {
  if (headers instanceof Headers) return headers.get(name) ?? "";
  for (const [key, value] of Object.entries(headers)) {
    if (key.toLowerCase() === name) return value ?? "";
  }
  return "";
}
async function importKey(key) {
  try {
    const raw = fromBase64(key.public_key);
    if (raw.length !== 32) return void 0;
    return await crypto.subtle.importKey("raw", raw, { name: "Ed25519" }, false, ["verify"]);
  } catch {
    return void 0;
  }
}
function createWebhookVerifier(options) {
  const fetcher = options.fetch ?? ((input, init) => fetch(input, init));
  const now = options.now ?? Date.now;
  const tolerance = Math.min(options.tolerance ?? 300, 300);
  const keys = /* @__PURE__ */ new Map();
  let loadedAt = -Infinity;
  let pending;
  const pinned = options.keys;
  const given = options.environment ?? (options.env ?? globalThis.process?.env)?.OXARIUM_ENVIRONMENT_KIND;
  const kind = given === "production" || given === "preview" ? given : void 0;
  async function load() {
    let list2;
    if (pinned) {
      list2 = pinned;
    } else {
      if (!options.apiUrl) {
        throw new OxariumError("configuration", "webhooks need keys, or the address to read them from (apiUrl)");
      }
      try {
        const response = await fetcher(`${options.apiUrl}/.well-known/oxarium-webhook-keys`, {
          headers: { accept: "application/json" },
          redirect: "error"
        });
        if (!response.ok) throw new Error(`HTTP ${response.status}`);
        const body = await response.json();
        list2 = Array.isArray(body) ? body : body.keys ?? [];
      } catch (cause) {
        throw new OxariumError("network", "could not fetch the webhook keys", { cause });
      }
    }
    const next = /* @__PURE__ */ new Map();
    for (const key of list2) {
      const imported = await importKey(key);
      if (imported && key.key_id) next.set(key.key_id, imported);
    }
    keys.clear();
    for (const [id, key] of next) keys.set(id, key);
    loadedAt = now();
  }
  const refresh = () => pending ??= load().finally(() => pending = void 0);
  async function candidates(keyId) {
    if (keys.size === 0 || !pinned && now() - loadedAt > KEYS_TTL) await refresh();
    if (!keyId) return [...keys.values()];
    let key = keys.get(keyId);
    if (!key && !pinned && now() - loadedAt >= REFETCH_INTERVAL2) {
      await refresh();
      key = keys.get(keyId);
    }
    return key ? [key] : [];
  }
  return {
    async verify(body, headers) {
      if (!kind) {
        throw new OxariumError(
          "configuration",
          given ? `unknown environment kind: ${given}` : "webhooks need the environment kind (OXARIUM_ENVIRONMENT_KIND)"
        );
      }
      const raw = typeof body === "string" ? utf8(body) : new Uint8Array(body);
      if (raw.length > MAX_BODY) throw refuse("body too large");
      const eventId = header(headers, "x-event-id");
      const timestamp = header(headers, "x-timestamp");
      const signature = header(headers, "x-signature");
      if (!eventId || !signature || !/^\d{1,12}$/.test(timestamp)) throw refuse("headers missing");
      if (Math.abs(now() / 1e3 - Number(timestamp)) > tolerance) throw refuse("timestamp too old");
      let signed;
      try {
        signed = fromBase64(signature);
      } catch {
        throw refuse("signature malformed");
      }
      if (signed.length !== 64) throw refuse("signature malformed");
      const prefix = utf8(`${timestamp}.`);
      const message = new Uint8Array(prefix.length + raw.length);
      message.set(prefix);
      message.set(raw, prefix.length);
      let valid = false;
      for (const key of await candidates(header(headers, "x-signature-key"))) {
        if (await crypto.subtle.verify({ name: "Ed25519" }, key, signed, message)) {
          valid = true;
          break;
        }
      }
      if (!valid) throw refuse("signature mismatch");
      let event;
      try {
        event = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(raw));
      } catch {
        throw refuse("body is not JSON");
      }
      if (!event || typeof event !== "object" || typeof event.type !== "string") throw refuse("not an event");
      if (event.id !== eventId) throw refuse("event id mismatch");
      if (event.environment !== kind) throw refuse("environment mismatch");
      return event;
    }
  };
}
function memoryEventStore(limit = 1e4) {
  const seen = /* @__PURE__ */ new Set();
  return {
    has: (id) => seen.has(id),
    add(id) {
      seen.add(id);
      if (seen.size > limit) seen.delete(seen.values().next().value);
    }
  };
}
function webhookHandler(verifier, handlers, store = memoryEventStore()) {
  const running = /* @__PURE__ */ new Map();
  return async (request) => {
    if (request.method !== "POST") return new Response(null, { status: 405, headers: { allow: "POST" } });
    let event;
    try {
      event = await verifier.verify(new Uint8Array(await request.arrayBuffer()), request.headers);
    } catch (error) {
      if (error instanceof OxariumError && error.code === "invalid_signature") {
        return new Response(null, { status: 400 });
      }
      return new Response(null, { status: 503, headers: { "retry-after": "30" } });
    }
    try {
      if (await store.has(event.id)) return new Response(null, { status: 200 });
      let run = running.get(event.id);
      if (!run) {
        const handle = handlers[event.type] ?? handlers["*"];
        run = (async () => {
          await handle?.(event);
          await store.add(event.id);
        })().finally(() => running.delete(event.id));
        running.set(event.id, run);
      }
      await run;
      return new Response(null, { status: 200 });
    } catch {
      return new Response(null, { status: 500 });
    }
  };
}

// ../sdk/src/index.ts
function oxarium(options = {}) {
  const config = resolveConfig(options);
  const check = createTokenCheck({ issuer: config.issuer, fetch: config.fetch, now: config.now });
  const ledger = createLedger(config);
  const auth = createAuth(config, check, (id) => ledger.balances(id));
  const webhooks = createWebhookVerifier({
    apiUrl: config.apiUrl,
    keys: options.webhookKeys,
    environment: options.environment,
    env: options.env,
    fetch: config.fetch,
    now: config.now
  });
  return {
    auth,
    users: createUsers(config),
    billing: createBilling(config, auth),
    ledger,
    analytics: createAnalytics(config),
    webhooks: {
      verify: (body, headers) => webhooks.verify(body, headers),
      handler(handlers, handlerOptions = {}) {
        const handle = webhookHandler(webhooks, handlers, handlerOptions.store);
        return (input) => handle(input instanceof Request ? input : input.req.raw);
      }
    },
    verifyToken: (token) => check(token, ACCESS_AUDIENCE)
  };
}
export {
  OxariumError,
  SESSION_COOKIE,
  isOxariumError,
  memoryEventStore,
  oxarium,
  safeReturnTo
};
