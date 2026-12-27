# A value that the build writes into the pages, and another one the second time.
node "npx create-next-app@latest next-public --yes --ts --app --no-src-dir --disable-git --use-npm --skip-install && cd next-public && npm install --package-lock-only --ignore-scripts"
put app/page.tsx <<'P'
export default function Page() { return <p>it says {process.env.NEXT_PUBLIC_GREETING ?? "nothing"}</p>; }
P
seen=("NEXT_PUBLIC_GREETING=the first word" "SENTRY_AUTH_TOKEN=it's nobody's") seen_then=("NEXT_PUBLIC_GREETING=the second word" "SENTRY_AUTH_TOKEN=x")
text="the second word"
