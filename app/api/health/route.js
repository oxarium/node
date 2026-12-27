// The platform's health check (oxarium.toml: health.path).
export const dynamic = 'force-dynamic';

export function GET() {
  return Response.json({ status: 'ok' });
}
