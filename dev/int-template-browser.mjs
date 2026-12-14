// The end user's part of scenario T1 (dev/int-apps-scenarios.sh), in Chromium through the edge:
// open the deployed template, sign up (mailed code, password, consent), back on the app, Upgrade
// to Pro, pay with QRIS on the hosted pay page (the Xendit stand-in pays and its notification is
// posted to the connection's webhook), back on the app, use the Pro feature. Prints one JSON line:
// the seconds each step took, and where it failed if it did.
//
// Environment: APP_URL, EDGE_IP, CA (PEM file), EMAIL, PASSWORD, CONNECTION_ID, XENDIT_URL
// (the stand-in's host port), MAIL_CMD (a command that prints the newest raw message to EMAIL;
// EMAIL is in its environment), PLAYWRIGHT (path of a `playwright` package; ../dashboard's).
import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { request as httpsRequest } from 'node:https';
import { createRequire } from 'node:module';

const env = (name) => process.env[name] ?? (console.error(`int-template-browser: ${name} is not set`), process.exit(2));
const APP = new URL(env('APP_URL'));
const EDGE = env('EDGE_IP');
const CA = readFileSync(env('CA'));
const EMAIL = env('EMAIL');
const PASSWORD = env('PASSWORD');
const { chromium } = createRequire(import.meta.url)(env('PLAYWRIGHT'));

const steps = {};
let step = 'start';
let mark = Date.now();
const done = (name) => {
	steps[name] = Math.round((Date.now() - mark) / 100) / 10;
	mark = Date.now();
};
const problems = [];

/** POST through the edge to a host by name, the stack's CA checked (what the provider does). */
function postVia(host, path, headers, body) {
	return new Promise((resolve, reject) => {
		const req = httpsRequest(
			{ host, servername: host, path, method: 'POST', headers, ca: CA, lookup: (_h, opts, cb) => (opts?.all ? cb(null, [{ address: EDGE, family: 4 }]) : cb(null, EDGE, 4)) },
			(res) => {
				let text = '';
				res.on('data', (c) => (text += c));
				res.on('end', () => resolve({ status: res.statusCode, text }));
			}
		);
		req.on('error', reject);
		req.end(body);
	});
}

/** The text/plain part of a raw message, decoded (the code is never looked for in headers). */
function plainText(raw) {
	for (const part of raw.replace(/\r\n/g, '\n').split(/\n--[^\n]+\n/)) {
		const [head, ...rest] = part.split('\n\n');
		if (!/content-type:\s*text\/plain/i.test(head)) continue;
		const body = rest.join('\n\n');
		return /transfer-encoding:\s*base64/i.test(head) ? Buffer.from(body.replace(/\s/g, ''), 'base64').toString('utf8') : body;
	}
	return '';
}

function mailCode() {
	for (let i = 0; i < 60; i++) {
		const raw = execFileSync('sh', ['-c', env('MAIL_CMD')], { env: { ...process.env, EMAIL }, encoding: 'utf8' });
		const code = plainText(raw).match(/\b(\d{6})\b/)?.[1];
		if (code) return code;
		execFileSync('sleep', ['0.5']);
	}
	throw new Error(`no 6-digit code mailed to ${EMAIL}`);
}

const browser = await chromium.launch({
	args: [`--host-resolver-rules=MAP *.test ${EDGE}, EXCLUDE localhost`]
});
const context = await browser.newContext({ ignoreHTTPSErrors: true, locale: 'en-US' });
const page = await context.newPage();
page.on('pageerror', (e) => problems.push(`[${step}] page error: ${e.message.slice(0, 200)}`));
page.on('console', (m) => m.type() === 'error' && problems.push(`[${step}] console: ${m.text().slice(0, 200)}`));
page.on('response', (r) => r.status() >= 500 && problems.push(`[${step}] HTTP ${r.status()} ${r.url().slice(0, 120)}`));

let failed = null;
try {
	step = 'open the app';
	await page.goto(APP.href);
	await page.getByRole('button', { name: 'Sign in' }).waitFor({ timeout: 60_000 });
	done('open_app');

	step = 'sign up';
	await page.getByRole('button', { name: 'Sign in' }).click();
	await page.getByRole('link', { name: 'Create an account' }).click();
	await page.getByLabel('Email').fill(EMAIL);
	await page.getByRole('button', { name: 'Continue' }).click();
	await page.getByRole('heading', { name: 'Check your email' }).waitFor();
	await page.getByLabel('Code').fill(mailCode());
	await page.getByRole('button', { name: 'Verify' }).click();
	await page.getByLabel('New password').fill(PASSWORD);
	await page.getByRole('button', { name: 'Continue' }).click();
	await page.getByRole('button', { name: 'Allow' }).click();
	await page.waitForURL((url) => url.host === APP.host, { timeout: 30_000 });
	await page.getByRole('button', { name: 'Upgrade to Pro' }).waitFor({ timeout: 30_000 });
	done('sign_up');

	step = 'checkout';
	await page.getByRole('button', { name: 'Upgrade to Pro' }).click();
	await page.getByRole('heading', { name: 'How do you want to pay?' }).waitFor({ timeout: 30_000 });
	const payHost = new URL(page.url()).host;
	await page.getByRole('button', { name: /Pay with QRIS/ }).click();
	await page.waitForLoadState();
	done('checkout_to_qr');

	step = 'pay';
	const xendit = `http://${env('XENDIT_URL')}`;
	const open = (await (await fetch(`${xendit}/_int/requests`)).json()).filter((r) => r.status !== 'SUCCEEDED');
	if (open.length !== 1) throw new Error(`expected one open payment request at the stand-in, found ${open.length}`);
	const hook = await (await fetch(`${xendit}/_int/pay/${open[0].payment_request_id}`, { method: 'POST' })).json();
	const delivered = await postVia(payHost, `/webhooks/${env('CONNECTION_ID')}`, { ...hook.headers, 'content-length': Buffer.byteLength(hook.body) }, hook.body);
	if (delivered.status >= 300) throw new Error(`the notification answered HTTP ${delivered.status}: ${delivered.text.slice(0, 200)}`);
	await page.getByRole('heading', { name: 'Payment received' }).waitFor({ timeout: 60_000 });
	done('paid');

	step = 'back on the app';
	await page.getByRole('link', { name: 'Continue' }).click();
	await page.waitForURL((url) => url.host === APP.host, { timeout: 30_000 });
	// The app may still say "Upgrade" while it remembers the old answer: reload until it does not.
	const shown = Date.now();
	for (;;) {
		if (await page.getByRole('button', { name: 'Use a Pro feature' }).isVisible()) break;
		if (Date.now() - shown > 90_000) throw new Error('the Pro feature did not appear within 90 s of paying');
		await page.waitForTimeout(1000);
		await page.reload();
	}
	steps.pro_visible_after_return_s = Math.round((Date.now() - shown) / 100) / 10;
	await page.getByRole('button', { name: 'Use a Pro feature' }).click();
	await page.getByText(`Pro feature for ${EMAIL}`).waitFor({ timeout: 15_000 });
	done('pro_feature');
} catch (error) {
	failed = `${step}: ${error.message.split('\n')[0].slice(0, 300)}`;
	await page.screenshot({ path: process.env.SHOT ?? '/dev/null' }).catch(() => {});
}
await browser.close();
console.log(JSON.stringify({ ok: !failed, failed, steps, problems }));
process.exit(failed ? 1 : 0);
