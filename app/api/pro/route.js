import { route } from '../../../lib/oxarium.js';
import { ENTITLEMENT } from '../../../lib/product.js';

// A paid feature: signed out 401, without the entitlement 402.
export const GET = route(async (ox, request) => {
  const user = await ox.auth.requireUser(request);
  if (!(await ox.billing.hasAccess(user, ENTITLEMENT))) {
    return Response.json({ code: 'upgrade_required' }, { status: 402 });
  }
  return Response.json({ message: `Pro feature for ${user.email}` });
});
