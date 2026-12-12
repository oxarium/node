// Development shim in front of the control plane's registry token endpoint
// (dev/int-apps.sh, only after the unshimmed attempt has been recorded as failed).
//
// Docker with the containerd image store and BuildKit ask for a token the
// OAuth2 way first (POST) and fall back to the Docker token GET only when the
// POST answers 404, 405 or 401. The control plane answers it with
// 403 csrf_rejected, so they give up. This shim answers every non-GET with
// 404 and passes GET through unchanged: tokens are still minted by the real
// control plane.
const http = require('http');
const upstream = new URL(process.env.UPSTREAM);
http
  .createServer((req, res) => {
    if (req.method !== 'GET') {
      req.resume();
      res.writeHead(404, { 'content-type': 'application/json' });
      res.end('{"errors":[{"code":"NOT_FOUND","message":"use GET"}]}');
      return;
    }
    const headers = { accept: 'application/json' };
    if (req.headers.authorization) headers.authorization = req.headers.authorization;
    const up = http.request(
      { host: upstream.hostname, port: upstream.port, path: req.url, method: 'GET', headers },
      (r) => {
        const out = { 'content-type': r.headers['content-type'] || 'application/json' };
        if (r.headers['www-authenticate']) out['www-authenticate'] = r.headers['www-authenticate'];
        res.writeHead(r.statusCode, out);
        r.pipe(res);
      },
    );
    up.on('error', () => {
      res.writeHead(502);
      res.end();
    });
    up.end();
  })
  .listen(8080, '0.0.0.0');
