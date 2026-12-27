import { handler } from '../../../lib/oxarium.js';

// /billing/checkout?product=pro_monthly: creates the payment and sends the user to pay.
export const GET = handler((ox) => ox.billing.checkout());
