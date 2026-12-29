if (process.env.GROQ_API_KEY || process.env.SESSION_SIGNING_SECRET || process.env.DATABASE_URL) process.exit(1);
let input = '';
process.stdin.setEncoding('utf8');
process.stdin.on('data', d => input += d);
process.stdin.on('end', () => {
  let payload = {};
  try { payload = JSON.parse(input || '{}'); } catch {}
  const out = { ok: true, status: 'executed', error: null, message: 'Action executed.', output: { action: payload.action, healthy: true } };
  process.stdout.write(JSON.stringify(out));
});
