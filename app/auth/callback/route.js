import { handler } from '../../../lib/oxarium.js';

export const GET = handler((ox) => ox.auth.callback());
