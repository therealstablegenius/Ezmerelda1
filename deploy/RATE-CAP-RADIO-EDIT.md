# Ezmerelda rate cap — Blueback Radio targeted edit packet

Status: prepared, NOT live. bluebackradio.com is served by Worker
`misty-poetry-a973blueback` in the separate Cloudflare account;
deploying needs Howard signed into that account. Targeted edit only —
never push a local copy wholesale over the live Worker.

## The cap
- Per client: burst 10, refill 10/minute, 200/day
- Global: 5,000 model calls/day hard ceiling
- Input ≤1,000 chars, history ≤10 messages (matches ask.js today)
- Checked before the model call; 429 + Retry-After when capped;
  fails closed (503) if the limiter binding/secret is missing
- Client IPs hashed with a secret salt; raw IPs never stored

## Edit steps (in the Radio Worker)
1. Add `ezmerelda_mission/rate_limit_worker.js` contents to the Worker
   (export `EzmereldaRateLimiter` class from the entry module).
2. Bindings: Durable Object `EZMERELDA_RATE_LIMITER` →
   `EzmereldaRateLimiter`, migration `new_classes`.
3. Secret: `RATE_CAP_SALT` (random 32+ bytes, never in source).
4. At the top of `POST /api/ask` (and any other model-backed route),
   after parsing the JSON body:
   ```js
   const capped = await enforceRateCap(request, env, body);
   if (capped) return capped;
   ```
5. Verify live: normal ask replies; 11 rapid asks → 429 with
   Retry-After; ask.js shows the breather message gracefully.
6. Watch the first day: global counter vs. real listener volume;
   tune `RATE_CAP` numbers with Howard before expanding Ezmerelda
   to World News / ELI / Broadcast.
