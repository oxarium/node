'use client';

import { checkout, login, logout } from '@oxarium/sdk/client';
import { useState } from 'react';
import { PRODUCT } from '../lib/product.js';

export default function Home({ initial }) {
  const [me, setMe] = useState(initial);
  const [message, setMessage] = useState('');

  async function usePro() {
    const response = await fetch('/api/pro');
    const body = await response.json();
    setMessage(response.ok ? body.message : body.code);
    if (response.status === 402) setMe((current) => ({ ...current, pro: false }));
  }

  if (!me.signIn) {
    return (
      <main>
        <h1>Next.js on Oxarium, version 2</h1>
        <p>Sign-in is off for this project.</p>
      </main>
    );
  }
  if (!me.user) {
    return (
      <main>
        <h1>Next.js on Oxarium, version 2</h1>
        <button onClick={() => login()}>Sign in</button>
      </main>
    );
  }
  return (
    <main>
      <h1>{me.user.name ?? me.user.email}</h1>
      {me.pro ? (
        <button onClick={usePro}>Use a Pro feature</button>
      ) : (
        <button onClick={() => checkout(PRODUCT)}>Upgrade to Pro</button>
      )}
      <p role="status">{message}</p>
      <button onClick={() => logout()}>Sign out</button>
    </main>
  );
}
