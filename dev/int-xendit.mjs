// A stand-in for Xendit's Payments API v3 on the int stack (INT_BILLING=1), so checkout can be
// paid without a provider account: the backend's BILLING_XENDIT_URL points here. It speaks the
// shapes of backend/tests/common/providers.rs (create, status, refunds, balance) and checks the
// secret key and api-version as Xendit does.
//
//   GET  /_int/requests[?reference_id=]  the payment requests (of one checkout)
//   GET  /v3/payment_requests?reference_id=  as Xendit: { data, has_more } (reconciliation by reference)
//   POST /_int/pay/{payment_request_id}   the payer pays: the request turns SUCCEEDED and the
//                                         answer is the notification Xendit would send
//                                         ({ headers, body }), for the caller to post to the
//                                         connection's /webhooks/{id} on the sign-in host.
//
// XENDIT_SECRET_KEY and XENDIT_CALLBACK_TOKEN are fixed test values (no real account). Node 22+,
// no dependencies.
import { randomUUID } from 'node:crypto';
import { createServer } from 'node:http';

const KEY = process.env.XENDIT_SECRET_KEY || 'xnd_development_int0001';
const TOKEN = process.env.XENDIT_CALLBACK_TOKEN || 'xendit-callback-token-int';
const PORT = Number(process.env.PORT || 9101);
const requests = new Map();

const reply = (res, status, body) => {
	res.writeHead(status, { 'content-type': 'application/json' });
	res.end(JSON.stringify(body));
};
const authorized = (req) => req.headers.authorization === `Basic ${Buffer.from(`${KEY}:`).toString('base64')}`;

function view(r) {
	const actions =
		r.channel_code === 'QRIS'
			? [{ type: 'PRESENT_TO_CUSTOMER', descriptor: 'QR_STRING', value: `00020101021226XENDITINT${r.reference_id}6304ABCD` }]
			: r.channel_code.endsWith('_VIRTUAL_ACCOUNT')
				? [{ type: 'PRESENT_TO_CUSTOMER', descriptor: 'VIRTUAL_ACCOUNT_NUMBER', value: `9088${String(r.request_amount).padStart(12, '0')}` }]
				: [{ type: 'REDIRECT_CUSTOMER', descriptor: 'WEB_URL', value: `https://redirect.xendit.test/${r.id}` }];
	const pending = r.channel_code === 'QRIS' || r.channel_code.endsWith('_VIRTUAL_ACCOUNT') ? 'ACCEPTING_PAYMENTS' : 'REQUIRES_ACTION';
	return {
		payment_request_id: r.id,
		reference_id: r.reference_id,
		type: 'PAY',
		country: 'ID',
		currency: r.currency,
		request_amount: r.request_amount,
		channel_code: r.channel_code,
		status: r.paid ? 'SUCCEEDED' : pending,
		actions,
		latest_payment_id: r.payment_id ?? null
	};
}

const server = createServer(async (req, res) => {
	const chunks = [];
	for await (const chunk of req) chunks.push(chunk);
	const raw = Buffer.concat(chunks).toString();
	const { pathname, searchParams } = new URL(req.url, 'http://x');
	console.log(`${req.method} ${pathname}`);

	const pay = pathname.match(/^\/_int\/pay\/([A-Za-z0-9_-]+)$/);
	if (req.method === 'POST' && pay) {
		const r = requests.get(pay[1]);
		if (!r) return reply(res, 404, { error_code: 'DATA_NOT_FOUND' });
		r.paid = true;
		r.payment_id ??= `py-${randomUUID()}`;
		const body = {
			event: 'payment.capture',
			business_id: 'int',
			data: { payment_id: r.payment_id, payment_request_id: r.id, reference_id: r.reference_id, status: 'SUCCEEDED', request_amount: r.request_amount, currency: r.currency }
		};
		return reply(res, 200, { headers: { 'content-type': 'application/json', 'x-callback-token': TOKEN }, body: JSON.stringify(body) });
	}
	if (req.method === 'GET' && pathname === '/_int/requests') {
		// ?reference_id=: only that checkout's requests (load tests with many payments).
		const ref = searchParams.get('reference_id');
		return reply(res, 200, [...requests.values()].filter((r) => !ref || r.reference_id === ref).map(view));
	}

	if (!authorized(req)) return reply(res, 401, { error_code: 'INVALID_API_KEY', message: 'API key is not valid.' });
	if (req.method === 'GET' && pathname === '/balance') return reply(res, 200, { balance: 0 });
	if (req.headers['api-version'] !== '2024-11-11') return reply(res, 400, { error_code: 'API_VALIDATION_ERROR', message: 'api-version is required' });

	if (req.method === 'POST' && pathname === '/v3/payment_requests') {
		let body;
		try {
			body = JSON.parse(raw);
		} catch {
			return reply(res, 400, { error_code: 'API_VALIDATION_ERROR', message: 'invalid JSON' });
		}
		const ok = body.type === 'PAY' && body.country === 'ID' && body.currency === 'IDR' && typeof body.reference_id === 'string';
		if (!ok || !(body.request_amount > 0) || typeof body.channel_code !== 'string') {
			return reply(res, 400, { error_code: 'API_VALIDATION_ERROR', message: 'reference_id, type, country, currency, request_amount and channel_code are required' });
		}
		const r = { id: `pr-${randomUUID()}`, ...body, paid: false };
		requests.set(r.id, r);
		return reply(res, 201, view(r));
	}
	if (req.method === 'GET' && pathname === '/v3/payment_requests') {
		// ?reference_id=: how the backend finds a request whose id it did not store.
		const ref = searchParams.get('reference_id');
		return reply(res, 200, { data: [...requests.values()].filter((r) => r.reference_id === ref).map(view), has_more: false });
	}
	const get = pathname.match(/^\/v3\/payment_requests\/([A-Za-z0-9_-]+)$/);
	if (req.method === 'GET' && get) {
		const r = requests.get(get[1]);
		return r ? reply(res, 200, view(r)) : reply(res, 404, { error_code: 'DATA_NOT_FOUND', message: 'Payment request not found' });
	}
	if (req.method === 'GET' && pathname === '/v3/refunds') return reply(res, 200, []);
	return reply(res, 404, { error_code: 'NOT_FOUND' });
});

server.listen(PORT, '0.0.0.0', () => console.log(`xendit stand-in on :${PORT}`));
for (const signal of ['SIGTERM', 'SIGINT']) process.on(signal, () => server.close(() => process.exit(0)));
