"""Reads two ES256 JWS (one per line) signed by the same key and prints that
key as a JWKS. An ECDSA signature fits two public keys; the one whose RFC 7638
thumbprint is the tokens' `kid` (and that both signatures agree on) is the
signer's. Used by dev/int-lib.sh to configure the registry of the integration
stack; only public material is handled."""
import base64, hashlib, json, sys

P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
A = P - 3
B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
G = (0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
     0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5)


def add(p, q):
    if p is None: return q
    if q is None: return p
    if p[0] == q[0] and (p[1] + q[1]) % P == 0: return None
    if p == q: l = (3 * p[0] * p[0] + A) * pow(2 * p[1], -1, P) % P
    else: l = (q[1] - p[1]) * pow(q[0] - p[0], -1, P) % P
    x = (l * l - p[0] - q[0]) % P
    return (x, (l * (p[0] - x) - p[1]) % P)


def mul(k, p):
    out = None
    while k:
        if k & 1: out = add(out, p)
        p = add(p, p)
        k >>= 1
    return out


def b64d(s): return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))
def b64e(b): return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def candidates(jws):
    head, body, sig = jws.split(".")
    sig = b64d(sig)
    r, s = int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big")
    e = int.from_bytes(hashlib.sha256(f"{head}.{body}".encode()).digest(), "big")
    out = set()
    y2 = (pow(r, 3, P) + A * r + B) % P
    y = pow(y2, (P + 1) // 4, P)
    if y * y % P != y2: return out
    for ry in (y, P - y):
        # Q = r^-1 (s R - e G)
        q = mul(pow(r, -1, N), add(mul(s, (r, ry)), mul((N - e) % N, G)))
        if q: out.add(q)
    return out


def main():
    tokens = [line.strip() for line in sys.stdin if line.strip()]
    kid = json.loads(b64d(tokens[0].split(".")[0]))["kid"]
    keys = candidates(tokens[0])
    for t in tokens[1:]: keys &= candidates(t)
    for x, y in keys:
        xs, ys = b64e(x.to_bytes(32, "big")), b64e(y.to_bytes(32, "big"))
        thumb = b64e(hashlib.sha256(f'{{"crv":"P-256","kty":"EC","x":"{xs}","y":"{ys}"}}'.encode()).digest())
        if thumb == kid:
            print(json.dumps({"keys": [{"kty": "EC", "crv": "P-256", "alg": "ES256", "use": "sig", "kid": kid, "x": xs, "y": ys}]}))
            return 0
    return 1


sys.exit(main())
