import { loadMe, ox } from '../../../lib/oxarium.js';

export const GET = async (request) => {
  const sdk = ox();
  const me = await loadMe(request);
  return sdk ? sdk.auth.respond(request, Response.json(me)) : Response.json(me);
};
