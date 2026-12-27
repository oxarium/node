import { handler } from '../../../lib/oxarium.js';

export const POST = handler((ox) => ox.auth.logout());
