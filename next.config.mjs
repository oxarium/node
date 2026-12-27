/** @type {import('next').NextConfig} */
const config = {
  // One self-contained server in .next/standalone: the runtime image needs no node_modules.
  output: 'standalone',
  poweredByHeader: false,
};

export default config;
