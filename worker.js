
function json(data, status = 200) {
  return Response.json(data, {
    status,
    headers: {
      "Cache-Control": "no-store"
    }
  });
}

async function hmac(key, message) {
  const encoder = new TextEncoder();

  const cryptoKey = await crypto.subtle.importKey(
    "raw",
    typeof key === "string" ? encoder.encode(key) : key,
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );

  return new Uint8Array(
    await crypto.subtle.sign(
      "HMAC",
      cryptoKey,
      encoder.encode(message)
    )
  );
}

async function verifyTelegram(initData, token) {
  if (!initData || !token) return null;

  const params = new URLSearchParams(initData);
  const hash = params.get("hash");

  if (!hash || !/^[a-f0-9]{64}$/.test(hash)) {
    return null;
  }

  params.delete("hash");

  const authDate = Number(params.get("auth_date"));
  const now = Math.floor(Date.now() / 1000);

  if (
    !Number.isFinite(authDate) ||
    authDate <= 0 ||
    authDate > now + 60 ||
    now - authDate > 3600
  ) {
    return null;
  }

  params.sort();

  const data = [...params.entries()]
    .map(([key, value]) => `${key}=${value}`)
    .join("\n");

  const secret = await hmac(
    "WebAppData",
    token.trim()
  );

  const signature = await hmac(secret, data);

  let difference = 0;

  for (let i = 0; i < 32; i++) {
    difference |= signature[i] ^
      parseInt(hash.slice(i * 2, i * 2 + 2), 16);
  }

  if (difference !== 0) return null;

  try {
    const user = JSON.parse(params.get("user"));

    return Number.isSafeInteger(user?.id) &&
      user.id > 0 ? user : null;

  } catch {
    return null;
  }
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    try {

      if (url.pathname === "/api/health") {
        return json({
          app: "Своя лига",
          status: "ok",
          database: Boolean(env.DB),
          bot: Boolean(env.BOT_TOKEN),
          auth: true
        });
      }

      if (url.pathname === "/api/checkbot") {

        const raw = String(env.BOT_TOKEN || "");
        const token = raw.trim();

        const diagnostics = {
          version: "diagnostic-2",
          token_exists: raw.length > 0,
          original_length: raw.length,
          trimmed_length: token.length,
          colon_position: token.indexOf(":") + 1,
          colon_count: (token.match(/:/g) || []).length,
          has_spaces: /\s/.test(token),
          has_non_ascii: /[^\x00-\x7F]/.test(token),
          has_quotes: /["']/.test(token),
          has_bot_prefix: token.startsWith("bot"),
          valid_format: /^\d+:[A-Za-z0-9_-]+$/.test(token)
        };

        if (!diagnostics.valid_format) {
          return json({
            ok: false,
            ...diagnostics
          });
        }

        const response = await fetch(
          "https://api.telegram.org/bot" +
          token + "/getMe"
        );

        const result = await response.json();

        return json({
          ...diagnostics,
          ok: result.ok === true,
          http_status: response.status,
          error_code: result.error_code || null,
          username: result.result?.username || null,
          correct_bot:
            result.result?.username?.toLowerCase() ===
            "svoyaligasundaybot"
        });
      }

      if (url.pathname === "/api/auth") {

        if (request.method !== "POST") {
          return json({
            error: "Method not allowed"
          }, 405);
        }

        const body = await request.json()
          .catch(() => null);

        if (
          typeof body?.initData !== "string" ||
          body.initData.length > 16384
        ) {
          return json({
            error: "Invalid request"
          }, 400);
        }

        const user = await verifyTelegram(
          body.initData,
          env.BOT_TOKEN
        );

        if (!user) {
          return json({
            error: "Ошибка авторизации Telegram"
          }, 401);
        }

        await env.DB.prepare(`
          INSERT INTO users (
            telegram_id,
            telegram_username,
            first_name
          )
          VALUES (?, ?, ?)
          ON CONFLICT(telegram_id) DO UPDATE SET
            telegram_username = excluded.telegram_username,
            first_name = excluded.first_name
        `).bind(
          String(user.id),
          user.username || null,
          user.first_name || null
        ).run();

        const profile = await env.DB.prepare(`
          SELECT * FROM users
          WHERE telegram_id = ?
        `).bind(
          String(user.id)
        ).first();

        return json({
          success: true,
          user: profile
        });
      }

      if (url.pathname.startsWith("/api/")) {
        return json({
          error: "Not found"
        }, 404);
      }

      return env.ASSETS.fetch(request);

    } catch (error) {
      return json({
        success: false,
        error: "Ошибка сервера"
      }, 500);
    }
  }
};
