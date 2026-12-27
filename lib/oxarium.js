import { isOxariumError, oxarium } from '@oxarium/sdk';
import { ENTITLEMENT } from './product.js';

let client;

/**
 * The SDK, or null while sign-in is off for the project: the platform sets OXARIUM_CLIENT_ID once it
 * is on, with OXARIUM_API_URL, OXARIUM_SIGN_IN_URL and OXARIUM_SECRET_KEY (a server of 0.1.0-rc.4 or
 * newer). Made on first use, so `next build` and a project without sign-in run too.
 */
export function ox() {
  client ??= process.env.OXARIUM_CLIENT_ID ? oxarium() : null;
  return client;
}

const off = () => Response.json({ code: 'sign_in_off' }, { status: 503 });

/** One of the SDK's own handlers (login, callback, logout, checkout). */
export const handler = (make) => (request) => {
  const sdk = ox();
  return sdk ? make(sdk)(request) : off();
};

/** A route handler of the app; a signed-out caller gets the SDK's answer (401, or the way to sign in). */
export const route = (handle) => async (request) => {
  const sdk = ox();
  if (!sdk) return off();
  try {
    return sdk.auth.respond(request, await handle(sdk, request));
  } catch (error) {
    if (isOxariumError(error) && error.response) return error.response;
    throw error;
  }
};

/** Who is signed in and whether they paid. Takes a request, or the headers of a server component. */
export async function loadMe(input) {
  const sdk = ox();
  if (!sdk) return { signIn: false, user: null };
  const user = await sdk.auth.getUser(input);
  if (!user) return { signIn: true, user: null };
  return {
    signIn: true,
    user: { email: user.email, name: user.name },
    pro: await sdk.billing.hasAccess(user, ENTITLEMENT),
  };
}
