// Lists or deletes the objects under a prefix of an S3 bucket (Cloudflare R2 or any S3 API),
// for test stacks that keep their files under a prefix of their own.
//
//   node dev/s3-prefix.mjs list|delete|probe PREFIX   (probe: writes PREFIX.probe, an empty object)
//
// Endpoint, region, bucket and keys come from BACKUP_S3_ENDPOINT, BACKUP_S3_REGION,
// BACKUP_S3_BUCKET, BACKUP_S3_ACCESS_KEY_ID, BACKUP_S3_SECRET_ACCESS_KEY (path-style requests).
// Prints keys and counts only, never a credential. No dependencies: AWS Signature V4 by hand.
import { createHash, createHmac } from 'node:crypto';

const [action, prefix] = process.argv.slice(2);
if (!['list', 'delete', 'probe'].includes(action) || !prefix || !/^[A-Za-z0-9._-]+(\/[A-Za-z0-9._-]+)*\/$/.test(prefix)) {
	console.error('usage: node dev/s3-prefix.mjs list|delete|probe PREFIX/   (segments of [A-Za-z0-9._-], ending in /)');
	process.exit(2);
}
const env = (name) => {
	const value = process.env[name];
	if (!value) {
		console.error(`s3-prefix: ${name} is not set`);
		process.exit(2);
	}
	return value;
};
const endpoint = new URL(env('BACKUP_S3_ENDPOINT'));
const region = process.env.BACKUP_S3_REGION || 'auto';
const bucket = env('BACKUP_S3_BUCKET');
const keyId = env('BACKUP_S3_ACCESS_KEY_ID');
const secret = env('BACKUP_S3_SECRET_ACCESS_KEY');

const sha256 = (data) => createHash('sha256').update(data).digest('hex');
const hmac = (key, data) => createHmac('sha256', key).update(data).digest();
// RFC 3986 unreserved characters stay; everything else is percent-encoded (S3's canonical form).
const encode = (text, slash = true) =>
	encodeURIComponent(text).replace(/[!'()*]/g, (c) => `%${c.charCodeAt(0).toString(16).toUpperCase()}`).replace(slash ? /%2F/g : /$^/, '/');

async function request(method, key, query = {}) {
	const now = new Date().toISOString().replace(/[:-]|\.\d{3}/g, '');
	const day = now.slice(0, 8);
	const path = `/${bucket}/${key ? encode(key) : ''}`;
	const canonicalQuery = Object.keys(query)
		.sort()
		.map((name) => `${encode(name, false)}=${encode(query[name], false)}`)
		.join('&');
	const headers = { host: endpoint.host, 'x-amz-content-sha256': sha256(''), 'x-amz-date': now };
	const signed = Object.keys(headers).sort();
	const canonical = [method, path, canonicalQuery, ...signed.map((h) => `${h}:${headers[h]}`), '', signed.join(';'), headers['x-amz-content-sha256']].join('\n');
	const scope = `${day}/${region}/s3/aws4_request`;
	const toSign = ['AWS4-HMAC-SHA256', now, scope, sha256(canonical)].join('\n');
	const signingKey = ['s3', 'aws4_request'].reduce((k, part) => hmac(k, part), hmac(hmac(`AWS4${secret}`, day), region));
	const signature = createHmac('sha256', signingKey).update(toSign).digest('hex');
	headers.authorization = `AWS4-HMAC-SHA256 Credential=${keyId}/${scope}, SignedHeaders=${signed.join(';')}, Signature=${signature}`;
	const url = `${endpoint.origin}${path}${canonicalQuery ? `?${canonicalQuery}` : ''}`;
	const response = await fetch(url, { method, headers });
	const body = await response.text();
	if (!response.ok) throw new Error(`${method} ${key || '(list)'}: HTTP ${response.status} ${body.match(/<Code>([^<]+)/)?.[1] ?? ''}`);
	return body;
}

if (action === 'probe') {
	await request('PUT', `${prefix}.probe`);
	console.log(`s3-prefix: wrote ${prefix}.probe`);
	process.exit(0);
}

const unxml = (text) => text.replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&apos;/g, "'").replace(/&amp;/g, '&');
let token;
let count = 0;
do {
	const query = { 'list-type': '2', prefix, 'max-keys': '1000', ...(token ? { 'continuation-token': token } : {}) };
	const page = await request('GET', '', query);
	const keys = [...page.matchAll(/<Key>([^<]*)<\/Key>/g)].map((m) => unxml(m[1]));
	for (const key of keys) {
		if (!key.startsWith(prefix)) throw new Error(`refusing a key outside the prefix: ${key}`);
		if (action === 'delete') await request('DELETE', key);
		else console.log(key);
	}
	count += keys.length;
	token = /<IsTruncated>true<\/IsTruncated>/.test(page) ? unxml(page.match(/<NextContinuationToken>([^<]*)/)?.[1] ?? '') : undefined;
	// A delete changes the listing: start over until nothing is left.
	if (action === 'delete' && keys.length) token = undefined;
	if (action === 'delete' && !keys.length) break;
} while (token !== undefined || action === 'delete');
console.log(`s3-prefix: ${action === 'delete' ? 'deleted' : 'listed'} ${count} objects under ${prefix}`);
