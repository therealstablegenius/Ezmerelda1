// Ezmerelda rate cap for Cloudflare Workers (Blueback Radio /api/ask).
// Targeted-edit snippet: call enforceRateCap() at the top of every
// model-backed endpoint, BEFORE the model call. Returns a 429 Response
// when capped, or null to proceed.
//
// Bindings (wrangler.toml):
//   [[durable_objects.bindings]]
//   name = "EZMERELDA_RATE_LIMITER"
//   class_name = "EzmereldaRateLimiter"
//   [[migrations]] tag = "v1" new_classes = ["EzmereldaRateLimiter"]
// Secret: RATE_CAP_SALT (wrangler secret put RATE_CAP_SALT)

export const RATE_CAP = {
  burst: 10,
  refillPerMinute: 10,
  perClientDaily: 200,
  globalDaily: 5000,
  maxInputChars: 1000,
  maxHistoryMessages: 10,
};

async function hashClient(salt, clientId) {
  const data = new TextEncoder().encode(salt + clientId);
  const digest = await crypto.subtle.digest("SHA-256", data);
  return [...new Uint8Array(digest)]
    .map((b) => b.toString(16).padStart(2, "0")).join("").slice(0, 32);
}

export class EzmereldaRateLimiter {
  constructor(state) {
    this.state = state;
  }

  async fetch(request) {
    const { key, day } = await request.json();
    const now = Date.now() / 1000;
    const cfg = RATE_CAP;
    let result;
    // Single-threaded DO storage transaction: check-and-consume is atomic.
    await this.state.storage.transaction(async (txn) => {
      const globalKey = `global:${day}`;
      const clientDayKey = `day:${key}:${day}`;
      const bucketKey = `bucket:${key}`;
      const globalCount = (await txn.get(globalKey)) || 0;
      const clientDay = (await txn.get(clientDayKey)) || 0;
      if (globalCount >= cfg.globalDaily) {
        result = { allowed: false, reason: "global_daily_cap", retryAfter: 3600 };
        return;
      }
      if (clientDay >= cfg.perClientDaily) {
        result = { allowed: false, reason: "client_daily_cap", retryAfter: 3600 };
        return;
      }
      const bucket = (await txn.get(bucketKey)) || { tokens: cfg.burst, last: now };
      const tokens = Math.min(
        cfg.burst, bucket.tokens + (now - bucket.last) * cfg.refillPerMinute / 60);
      if (tokens < 1) {
        const retryAfter = Math.ceil((1 - tokens) * 60 / cfg.refillPerMinute);
        await txn.put(bucketKey, { tokens, last: now });
        result = { allowed: false, reason: "burst_rate_cap", retryAfter };
        return;
      }
      await txn.put(bucketKey, { tokens: tokens - 1, last: now });
      await txn.put(clientDayKey, clientDay + 1);
      await txn.put(globalKey, globalCount + 1);
      result = { allowed: true, reason: "ok", remaining: Math.floor(tokens - 1) };
    });
    return Response.json(result);
  }
}

export async function enforceRateCap(request, env, body) {
  const inputChars = (body?.message || body?.question || "").length;
  const history = Array.isArray(body?.history) ? body.history.length : 0;
  if (inputChars > RATE_CAP.maxInputChars || history > RATE_CAP.maxHistoryMessages) {
    return Response.json(
      { error: "Message too long. Keep it under 1,000 characters." },
      { status: 413 });
  }
  if (!env.EZMERELDA_RATE_LIMITER || !env.RATE_CAP_SALT) {
    // Fail closed on model spend: no limiter, no model call.
    return Response.json(
      { error: "Ezmerelda is resting. Try again shortly." }, { status: 503 });
  }
  const clientId = request.headers.get("cf-connecting-ip") || "unknown";
  const key = await hashClient(env.RATE_CAP_SALT, clientId);
  const day = Math.floor(Date.now() / 86_400_000);
  // One DO instance serializes the global counter correctly.
  const stub = env.EZMERELDA_RATE_LIMITER.get(
    env.EZMERELDA_RATE_LIMITER.idFromName("ezmerelda-global"));
  const decision = await (await stub.fetch("https://rate-limiter/check", {
    method: "POST",
    body: JSON.stringify({ key, day }),
  })).json();
  if (!decision.allowed) {
    return Response.json(
      { error: "Ezmerelda needs a breather — too many messages. Try again soon." },
      { status: 429, headers: { "Retry-After": String(decision.retryAfter || 60) } });
  }
  return null;
}
