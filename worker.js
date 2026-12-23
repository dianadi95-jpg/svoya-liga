function json(data, status = 200) {
  return Response.json(data, {
    status,
    headers: { "Cache-Control": "no-store" }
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
      "HMAC", cryptoKey, encoder.encode(message)
    )
  );
}

async function verifyTelegram(initData, token) {
  if (typeof initData !== "string" ||
      initData.length > 16384 || !token) return null;

  const params = new URLSearchParams(initData);
  const hash = params.get("hash");

  if (!hash || !/^[a-f0-9]{64}$/.test(hash)) return null;

  params.delete("hash");

  const date = Number(params.get("auth_date"));
  const now = Math.floor(Date.now() / 1000);

  if (!Number.isFinite(date) || date <= 0 ||
      date > now + 60 || now - date > 3600) return null;

  params.sort();

  const data = [...params.entries()]
    .map(([k, v]) => `${k}=${v}`).join("\n");

  const secret = await hmac("WebAppData", token.trim());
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

function clean(value, max = 200) {
  return typeof value === "string"
    ? value.trim().slice(0, max) : "";
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const path = url.pathname;

    try {
      if (path === "/api/health") {
        return json({
          app: "Своя лига",
          status: "ok",
          database: Boolean(env.DB),
          bot: Boolean(env.BOT_TOKEN),
          version: "4.0"
        });
      }

      if (!path.startsWith("/api/")) {
        return env.ASSETS.fetch(request);
      }

      if (request.method !== "POST") {
        return json({ error: "Method not allowed" }, 405);
      }

      const body = await request.json().catch(() => null);

      const tg = await verifyTelegram(
        body?.initData, env.BOT_TOKEN
      );

      if (!tg) {
        return json({
          error: "Откройте приложение заново через Telegram"
        }, 401);
      }

      const db = env.DB;

      const stmt = (sql, ...args) =>
        db.prepare(sql).bind(...args);

      const run = (sql, ...args) =>
        stmt(sql, ...args).run();

      const first = (sql, ...args) =>
        stmt(sql, ...args).first();

      const all = async (sql, ...args) =>
        (await stmt(sql, ...args).all()).results;

      await run(`
        INSERT INTO users
          (telegram_id, telegram_username, first_name)
        VALUES (?, ?, ?)
        ON CONFLICT(telegram_id) DO UPDATE SET
          telegram_username = excluded.telegram_username,
          first_name = excluded.first_name
      `, String(tg.id), tg.username || null,
         tg.first_name || null);

      const me = await first(`
        SELECT * FROM users WHERE telegram_id = ?
      `, String(tg.id));

      const ownerSetting = await first("SELECT value FROM settings WHERE key='owner_user_id'");
      const owner = String(me.id) === String(ownerSetting?.value);
      const clubAccess = Number(me.club_member) === 1 || owner;
      const admin = owner || me.role === "admin";
      const moderator = me.role === "moderator";
      me.is_owner = owner;
      me.is_staff = admin || moderator;
      const ok = data => json({ success: true, ...data });
      const fail = (error, status = 400) =>
        json({ success: false, error }, status);

      if (path.startsWith("/api/admin/") && !admin && !(moderator && ["/api/admin/users","/api/admin/verify","/api/admin/rules","/api/admin/party/create","/api/admin/party/status","/api/admin/party/edit","/api/admin/booking/cancel"].includes(path))) {
        return fail("Нет доступа", 403);
      }

      if (path === "/api/auth") {
        return ok({ user: me });
      }


      const log = (action, details) => run("INSERT INTO admin_logs(admin_id,action,details) VALUES(?,?,?)",me.id,action,JSON.stringify(details));
      if (path === "/api/admin/team") {
        if (!owner) return fail("Только владелец",403);
        return ok({users:await all("SELECT id,game_nickname,first_name,role FROM users ORDER BY id")});
      }
      if (path === "/api/admin/team/save") {
        if (!owner) return fail("Только владелец",403);
        const id=Number(body.id), role=body.role;
        if(id===me.id || !["user","admin","moderator"].includes(role)) return fail("Недопустимая роль");
        await db.batch([stmt("UPDATE users SET role=? WHERE id=?",role,id),stmt("INSERT INTO admin_logs(admin_id,action,details) VALUES(?,?,?)",me.id,"team/save",JSON.stringify({id,role}))]);
        return ok({});
      }
      if(path === "/api/admin/logs") {
        if(!owner)return fail("Только владелец",403);
        return ok({logs:await all("SELECT l.*,COALESCE(u.game_nickname,u.first_name) AS game_nickname,p.title AS party_title FROM admin_logs l JOIN users u ON u.id=l.admin_id LEFT JOIN parties p ON l.action IN ('party/status','party/edit') AND p.id=CASE WHEN json_valid(l.details) THEN json_extract(l.details,'$.id') END ORDER BY l.id DESC LIMIT 100")});
      }
      if(path === "/api/chats") return ok({chats:await all("SELECT * FROM chats WHERE is_visible=1 AND (club_only=0 OR ?=1) ORDER BY sort_order,id",clubAccess?1:0)});
      if(path === "/api/admin/chats") return ok({chats:await all("SELECT * FROM chats ORDER BY sort_order,id")});
      if(path === "/api/admin/chats/save") {
        const title=clean(body.title,150), link=clean(body.link,500);
        if(!title || !/^https:\/\/t\.me\/[A-Za-z0-9_+/-]+$/.test(link))return fail("Укажите название и ссылку https://t.me/...");
        const args=[title,clean(body.description,1000),clean(body.icon,40),link,body.club_only?1:0,body.is_visible?1:0,Math.trunc(Number(body.sort_order)||0)];
        if(body.id)await run("UPDATE chats SET title=?,description=?,icon=?,link=?,club_only=?,is_visible=?,sort_order=? WHERE id=?",...args,Number(body.id));
        else await run("INSERT INTO chats(title,description,icon,link,club_only,is_visible,sort_order) VALUES(?,?,?,?,?,?,?)",...args);
        await log("chats/save",{title});return ok({});
      }
      if(path === "/api/admin/chats/delete") {await run("DELETE FROM chats WHERE id=?",Number(body.id));await log("chats/delete",{id:body.id});return ok({});}
      // КОСТРЫ: личные ответы и закрытая статистика

      if (path.startsWith("/api/campfires/") && !clubAccess && !(admin && path === "/api/campfires/list")) {
        return fail("Раздел для участников клуба", 403);
      }
      if (path === "/api/campfires/list") {
        return ok({ campfires: await all(`
          SELECT c.*, r.response AS my_response FROM campfires c
          LEFT JOIN campfire_responses r ON r.campfire_id=c.id AND r.user_id=?
          ORDER BY c.start_at DESC`, me.id) });
      }
      if (path === "/api/campfires/respond") {
        const id = Number(body.campfire_id);
        if (!Number.isSafeInteger(id) || !["yes","no","maybe"].includes(body.response)) return fail("Неверный ответ");
        const result = await run(`INSERT INTO campfire_responses (campfire_id,user_id,response)
          SELECT id,?,? FROM campfires WHERE id=? AND status='active' AND julianday(start_at)>julianday('now')
          ON CONFLICT(campfire_id,user_id) DO UPDATE SET response=excluded.response,updated_at=CURRENT_TIMESTAMP`, me.id,body.response,id);
        if (!result.meta.changes) return fail("Сбор закрыт");
        return ok({});
      }
      if (path === "/api/admin/campfires/save") {
        const title=clean(body.title,150)||"Сбор у костра";
        const date=new Date(body.start_at);
        if (!Number.isFinite(date.getTime()) || date.getTime()<=Date.now()) return fail("Укажите будущую дату");
        const args=[title,date.toISOString(),clean(body.organizer,150)||me.game_nickname||me.first_name||"Организатор",clean(body.description,4000)];
        if (body.id) {
          const result=await run("UPDATE campfires SET title=?,start_at=?,organizer=?,description=? WHERE id=? AND status='active' AND julianday(start_at)>julianday('now')",...args,Number(body.id));
          if (!result.meta.changes) return fail("Сбор недоступен для изменения");
        } else await run("INSERT INTO campfires(title,start_at,organizer,description) VALUES(?,?,?,?)",...args);
        await log('campfires/save', {id:body.id||body.party_id||body.user_id||body.poll_id||null});
        return ok({});
      }
      if (path === "/api/admin/campfires/cancel") {
        await run("UPDATE campfires SET status='cancelled' WHERE id=? AND status='active' AND julianday(start_at)>julianday('now')",Number(body.id));
        await log('campfires/cancel', {id:body.id||body.party_id||body.user_id||body.poll_id||null});
        return ok({});
      }
      if (path === "/api/admin/campfires/stats") {
        if (!owner) return fail("Только владелец",403);
        const id=Number(body.campfire_id);
        const campfire=await first("SELECT * FROM campfires WHERE id=?",id);
        if (!campfire) return fail("Сбор не найден",404);
        const members=await all(`SELECT u.id,u.game_nickname,u.first_name,r.response
          FROM users u LEFT JOIN campfire_responses r ON r.user_id=u.id AND r.campfire_id=?
          WHERE u.club_member=1 ORDER BY u.game_nickname,u.id`,id);
        return ok({campfire,members,total:members.length,counts:{yes:members.filter(u=>u.response==='yes').length,no:members.filter(u=>u.response==='no').length,maybe:members.filter(u=>u.response==='maybe').length,unanswered:members.filter(u=>!u.response).length}});
      }

      // ОБЩИЕ ПРАВИЛА ПАТИ

      if (path === "/api/admin/rules") {
        const setting = await first(`
          SELECT value FROM settings
          WHERE key = 'party_rules'
        `);

        return ok({
          rules: setting?.value || ""
        });
      }

      if (path === "/api/admin/rules/save") {
        const rules = clean(body.rules, 4000);

        if (!rules) {
          return fail("Введите правила пати");
        }

        await run(`
          INSERT INTO settings (key, value)
          VALUES ('party_rules', ?)
          ON CONFLICT(key) DO UPDATE SET
            value = excluded.value
        `, rules);

        await log('rules/save', {id:body.id||body.party_id||body.user_id||body.poll_id||null});
        return ok({});
      }

      // ПРОФИЛЬ

      if (path === "/api/profile") {
        const friends = await all(`
          SELECT * FROM friends
          WHERE user_id = ? ORDER BY id
        `, me.id);

        return ok({
          user: me,
          friends,
          verification_contact: "Diawert"
        });
      }

      if (path === "/api/profile/save") {
        const nick = clean(body.game_nickname, 80);
        const tag = clean(body.game_tag, 80).toUpperCase();

        if (!nick || !tag) {
          return fail("Укажите игровой ник и тег");
        }

        const duplicate = await first(`
          SELECT id FROM users
          WHERE game_tag = ? COLLATE NOCASE AND id != ?
        `, tag, me.id);

        if (duplicate) return fail("Этот тег уже занят");

        await run(`
          UPDATE users SET
            game_nickname = ?,
            game_tag = ?,
            birthday = NULL,
            verification_status = CASE
              WHEN game_tag = ? COLLATE NOCASE
              THEN verification_status
              ELSE 'pending'
            END
          WHERE id = ?
        `, nick, tag, tag, me.id);

        return ok({
          user: await first(
            "SELECT * FROM users WHERE id = ?", me.id
          )
        });
      }

      // ДРУЗЬЯ

      if (path === "/api/friends/add") {
        const nick = clean(body.game_nickname, 80);
        const tag = clean(body.game_tag, 80).toUpperCase();

        if (!nick || !tag) {
          return fail("Укажите ник и тег друга");
        }

        if (tag === String(me.game_tag || "").toUpperCase()) {
          return fail("Нельзя добавить самого себя");
        }

        const existing = await first(`
          SELECT id FROM friends
          WHERE user_id = ? AND game_tag = ?
        `, me.id, tag);

        if (existing) return fail("Друг уже добавлен");

        await run(`
          INSERT INTO friends
            (user_id, game_nickname, game_tag,
             verification_status)
          VALUES (?, ?, ?, 'pending')
        `, me.id, nick, tag);

        return ok({});
      }

      // ГЛАВНАЯ И НОВОСТИ

      if (path === "/api/home") {
        return ok({
          user: me,
          news: await all(`
            SELECT * FROM news
            ORDER BY id DESC LIMIT 30
          `),
          notifications: await all(`
            SELECT * FROM notifications
            WHERE user_id = ?
            ORDER BY id DESC LIMIT 30
          `, me.id)
        });
      }

      if (path === "/api/notifications/read") {
        await run(`
          UPDATE notifications SET is_read = 1
          WHERE user_id = ?
        `, me.id);

        return ok({});
      }

      // ПАТИ

      if (path === "/api/parties") {
        const parties = await all(`
          SELECT * FROM parties
          ORDER BY start_at ASC
        `);

        const bookings = await all(`
          SELECT b.id, b.party_id, b.game_nickname,
            b.status, b.confirmed_at,
            CASE WHEN b.user_id = ?
              THEN 1 ELSE 0 END AS mine,
            CASE WHEN b.user_id = ?
              THEN COALESCE(b.friend_id, 0)
              ELSE NULL END AS my_player_id
          FROM bookings b
          WHERE b.status != 'cancelled'
          ORDER BY b.created_at, b.id
        `, me.id, me.id);

        const blockedPlayers = await all(`
          SELECT DISTINCT
            b.party_id,
            0 AS player_id
          FROM bookings b
          JOIN users u
            ON b.game_tag = u.game_tag COLLATE NOCASE
          WHERE u.id = ?
            AND b.status != 'cancelled'

          UNION

          SELECT DISTINCT
            b.party_id,
            f.id AS player_id
          FROM bookings b
          JOIN friends f
            ON b.game_tag = f.game_tag COLLATE NOCASE
          WHERE f.user_id = ?
            AND b.status != 'cancelled'
        `, me.id, me.id);

        return ok({
          parties,
          bookings,
          blockedPlayers
        });
      }

      if (path === "/api/parties/book") {
        const partyId = Number(body.party_id);
        const friendId = Number(body.friend_id || 0);

        if (body.rules_accepted !== true) {
          return fail("Необходимо принять правила");
        }

        if (me.verification_status !== "approved") {
          return fail("Сначала пройдите верификацию");
        }

        const party = await first(`
          SELECT * FROM parties WHERE id = ?
        `, partyId);

        if (!party || party.status !== "open" ||
            Date.parse(party.start_at) <= Date.now()) {
          return fail("Запись закрыта");
        }

        if (Number(body.rules_version) !== party.rules_version) {
          return fail("Правила изменились. Обновите страницу");
        }

        let player = me;

        if (friendId) {
          player = await first(`
            SELECT * FROM friends
            WHERE id = ? AND user_id = ?
          `, friendId, me.id);
        }

        if (!player ||
            player.verification_status !== "approved") {
          return fail("Игрок не прошёл верификацию");
        }

        if (!player.game_nickname || !player.game_tag) {
          return fail("Заполните игровой профиль");
        }

        const existing = await first(`
          SELECT id FROM bookings
          WHERE party_id = ?
            AND game_tag = ? COLLATE NOCASE
            AND status != 'cancelled'
        `, partyId, player.game_tag);

        if (existing) {
          return fail("Этот игрок уже записан на пати");
        }

        const result = await run(`
          INSERT INTO bookings (
            party_id, user_id, friend_id,
            game_nickname, game_tag, status,
            rules_accepted_at, rules_version
          )
          SELECT p.id, ?, ?, ?, ?,
            CASE WHEN (
              SELECT COUNT(*) FROM bookings
              WHERE party_id = p.id
              AND status IN ('booked', 'confirmed')
            ) < p.capacity
            THEN 'booked' ELSE 'reserve' END,
            CURRENT_TIMESTAMP, p.rules_version
          FROM parties p
          WHERE p.id = ?
            AND p.status = 'open'
            AND p.rules_version = ?
            AND julianday(p.start_at) > julianday('now')
            AND (
              SELECT COUNT(*) FROM bookings
              WHERE party_id = p.id
              AND user_id = ?
              AND status != 'cancelled'
            ) < 3
          ON CONFLICT(party_id, game_tag) DO UPDATE SET
            user_id = excluded.user_id,
            friend_id = excluded.friend_id,
            game_nickname = excluded.game_nickname,
            status = excluded.status,
            rules_accepted_at = excluded.rules_accepted_at,
            rules_version = excluded.rules_version,
            confirmed_at = NULL,
            confirmation_deadline = NULL,
            created_at = CURRENT_TIMESTAMP
          WHERE bookings.status = 'cancelled'
        `, me.id, friendId || null,
           player.game_nickname, player.game_tag,
           partyId, party.rules_version, me.id);

        if (!result.meta.changes) {
          return fail(
            "Игрок уже записан, лимит достигнут или запись закрыта"
          );
        }

        const booking = await first(`
          SELECT * FROM bookings
          WHERE party_id = ? AND game_tag = ?
        `, partyId, player.game_tag);

        return ok({ booking });
      }

      if (path === "/api/parties/cancel" || path === "/api/admin/booking/cancel") {
        const booking = await first(`
          SELECT * FROM bookings
          WHERE id = ? AND (user_id = ? OR ? = 1)
          AND status != 'cancelled'
        `, Number(body.booking_id), me.id, path.startsWith("/api/admin/")?1:0);

        if (!booking) return fail("Запись не найдена");

        await db.batch([
          stmt(`
            UPDATE bookings SET status = 'cancelled'
            WHERE id = ? AND user_id = ?
          `, booking.id, booking.user_id),

          stmt(`
            UPDATE bookings SET status = 'booked'
            WHERE id IN (
              SELECT b.id FROM bookings b
              JOIN parties p ON p.id = b.party_id
              WHERE b.party_id = ?
                AND b.status = 'reserve'
                AND p.status = 'open'
                AND julianday(p.start_at) > julianday('now')
              ORDER BY b.created_at, b.id
              LIMIT MAX(0, (
                SELECT capacity FROM parties WHERE id = ?
              ) - (
                SELECT COUNT(*) FROM bookings
                WHERE party_id = ?
                AND status IN ('booked', 'confirmed')
              ))
            )
          `, booking.party_id,
             booking.party_id, booking.party_id)
        ]);
        if(path.startsWith("/api/admin/"))await log("booking/cancel",{id:booking.id});

        return ok({});
      }

      if (path === "/api/parties/confirm") {
        const result = await run(`
          UPDATE bookings SET
            status = 'confirmed',
            confirmed_at = CURRENT_TIMESTAMP
          WHERE id = ? AND user_id = ?
            AND status = 'booked'
            AND EXISTS (
              SELECT 1 FROM parties p
              WHERE p.id = bookings.party_id
                AND p.status = 'open'
                AND julianday(p.start_at) > julianday('now')
                AND p.rules_version = bookings.rules_version
            )
            AND (
              confirmation_deadline IS NULL OR
              julianday(confirmation_deadline) >= julianday('now')
            )
        `, Number(body.booking_id), me.id);

        if (!result.meta.changes) {
          return fail("Подтверждение недоступно");
        }

        return ok({});
      }

      // ОПРОСЫ

      if (path === "/api/polls") {
        const polls = await all(`
          SELECT * FROM polls ORDER BY id DESC
        `);

        const options = await all(`
          SELECT o.*, COUNT(v.id) AS votes
          FROM poll_options o
          LEFT JOIN poll_votes v ON v.option_id = o.id
          GROUP BY o.id
          ORDER BY o.id
        `);

        const myVotes = await all(`
          SELECT poll_id, option_id FROM poll_votes
          WHERE user_id = ?
        `, me.id);

        return ok({ polls, options, myVotes });
      }

      if (path === "/api/polls/vote") {
        const result = await run(`
          INSERT INTO poll_votes
            (poll_id, option_id, user_id)
          SELECT p.id, o.id, ?
          FROM polls p
          JOIN poll_options o ON o.poll_id = p.id
          WHERE p.id = ? AND o.id = ?
            AND p.status = 'open'
          ON CONFLICT(poll_id, user_id) DO NOTHING
        `, me.id, Number(body.poll_id),
           Number(body.option_id));

        if (!result.meta.changes) {
          return fail("Опрос закрыт или вы уже голосовали");
        }

        return ok({});
      }

      // УЧАСТНИКИ

      if (path === "/api/members") {
        return ok({
          members: await all(`
            SELECT id, game_nickname, club_member,
              verification_status
            FROM users
            WHERE game_nickname IS NOT NULL
              AND verification_status = 'approved'
            ORDER BY game_nickname
          `)
        });
      }

      // МОЙ КЛУБ

      if (path === "/api/club") {
        if (!me.club_member && !owner) {
          return fail("Раздел для участников клуба", 403);
        }

        const period = clean(body.period, 20) ||
          new Date().toISOString().slice(0, 7);

        const rating = await all(`
          SELECT u.id, u.game_nickname,
            COALESCE(r.points, 0) AS points,
            r.target_points
          FROM users u
          LEFT JOIN club_rating r
            ON r.user_id = u.id AND r.period = ?
          WHERE u.club_member = 1
          ORDER BY points DESC, u.id
        `, period);

        return ok({
          period,
          rating,
          top: rating.slice(0, 5),
          behind: rating.filter(r =>
            r.target_points !== null &&
            r.points < r.target_points
          ),
          chats: await all("SELECT * FROM chats WHERE is_visible=1 ORDER BY sort_order,id")
        });
      }

      // АДМИН-ПАНЕЛЬ

      if (path === "/api/admin/users") {
        return ok({
          users: await all(`
            SELECT *, CASE WHEN id = ? THEN 1 ELSE 0 END AS is_owner FROM users ORDER BY id DESC
          `, Number(ownerSetting?.value || 0)),
          friends: await all(`
            SELECT f.*, u.telegram_username
            FROM friends f
            JOIN users u ON u.id = f.user_id
            ORDER BY f.id DESC
          `)
        });
      }

      if (path === "/api/admin/verify") {
        const status = body.status;

        if (!["approved", "rejected", "pending"].includes(status)) {
          return fail("Неверный статус");
        }

        const table = body.type === "friend"
          ? "friends" : "users";

        const player = await first(
          `SELECT * FROM ${table} WHERE id = ?`,
          Number(body.id)
        );

        if (!player) return fail("Игрок не найден");
        if(table==="users" && String(player.id)===String(ownerSetting?.value) && !owner)return fail("Нет доступа",403);

        if (status === "approved" &&
            (!player.game_tag || !player.game_nickname)) {
          return fail("Игровой профиль не заполнен");
        }

        await db.batch([
          stmt(`
            UPDATE ${table}
            SET verification_status = ?
            WHERE id = ?
          `, status, player.id),

          stmt(`
            INSERT INTO notifications
              (user_id, title, message)
            VALUES (?, ?, ?)
          `, table === "friends" ? player.user_id : player.id,
             "Верификация",
             status === "approved"
               ? "Проверка пройдена: " + player.game_nickname
               : "Статус проверки: " + status)
        ]);

        await log('verify', {id:body.id||body.party_id||body.user_id||body.poll_id||null});
        return ok({});
      }

      if (path === "/api/admin/club-member") {
        if(String(body.user_id)===String(ownerSetting?.value) && (body.club_member !== true || !owner))return fail("Нельзя исключить владельца клуба",403);
        await run(`
          UPDATE users SET club_member = ?
          WHERE id = ?
        `, body.club_member === true ? 1 : 0,
           Number(body.user_id));

        await log('club-member', {id:body.id||body.party_id||body.user_id||body.poll_id||null});
        return ok({});
      }

      // СОЗДАНИЕ ПАТИ

      if (path === "/api/admin/party/create" || path === "/api/admin/party/edit") {
        const title = clean(body.title, 150);
        const date = new Date(body.start_at);
        const capacity = Number(body.capacity || 23);
        const reward = Number(body.reward || 0);

        const defaultRules = await first(`
          SELECT value FROM settings
          WHERE key = 'party_rules'
        `);

        const partyRules =
          clean(body.rules, 4000) ||
          clean(defaultRules?.value, 4000);

        if (!partyRules) {
          return fail("Необходимо указать правила пати");
        }

        if (!title || !Number.isFinite(date.getTime()) ||
            date.getTime() <= Date.now() ||
            !Number.isInteger(capacity) ||
            capacity < 1 || capacity > 500 ||
            !Number.isSafeInteger(reward) || reward < 0) {
          return fail("Проверьте данные пати");
        }

        if(path.endsWith('/edit')) {
          const id=Number(body.party_id);
          const old=await first("SELECT * FROM parties WHERE id=?",id);
          if(!old)return fail("Пати не найдено");
          if(old.status!=="open" || new Date(old.start_at).getTime()<=Date.now())return fail("Редактировать можно только предстоящие открытые пати");
          const count=await first("SELECT COUNT(*) n FROM bookings WHERE party_id=? AND status IN ('booked','confirmed')",id);
          if(capacity<count.n)return fail("Мест меньше, чем записей");
          await run("UPDATE parties SET title=?,start_at=?,organizer=?,reward=?,capacity=?,description=? WHERE id=?",title,date.toISOString(),clean(body.organizer,150)||me.game_nickname,reward,capacity,clean(body.description,4000),id);
          await log('party/edit',{id});return ok({});
        }
        await run(`
          INSERT INTO parties (
            title, start_at, organizer, reward,
            capacity, description, rules, status
          ) VALUES (?, ?, ?, ?, ?, ?, ?, 'open')
        `, title, date.toISOString(),
           clean(body.organizer,150)||me.game_nickname||me.first_name||"Организатор", reward, capacity,
           clean(body.description, 4000),
           partyRules);

        await log('party/create', {title,start_at:date.toISOString()});
        return ok({});
      }

      if (path === "/api/admin/party/status") {
        if (!["open", "closed", "completed", "cancelled"]
            .includes(body.status)) {
          return fail("Неверный статус");
        }

        await run(`
          UPDATE parties SET status = ?
          WHERE id = ?
        `, body.status, Number(body.party_id));

        await log('party/status', {id:body.party_id,status:body.status});
        return ok({});
      }

      // УПРАВЛЕНИЕ НОВОСТЯМИ

      if (path === "/api/admin/news/create") {
        const title = clean(body.title, 200);
        const content = clean(body.content, 10000);

        if (!title || !content) {
          return fail("Заполните новость");
        }

        await run(`
          INSERT INTO news (title, content)
          VALUES (?, ?)
        `, title, content);

        await log('news/create', {id:body.id||body.party_id||body.user_id||body.poll_id||null});
        return ok({});
      }

      if (path === "/api/admin/news/delete") {
        await run(`
          DELETE FROM news WHERE id = ?
        `, Number(body.id));

        await log('news/delete', {id:body.id||body.party_id||body.user_id||body.poll_id||null});
        return ok({});
      }

      // УПРАВЛЕНИЕ ГОЛОСОВАНИЯМИ

      if (path === "/api/admin/poll/create") {
        const question = clean(body.question, 500);

        const options = Array.isArray(body.options)
          ? [...new Set(body.options
              .map(v => clean(v, 200))
              .filter(Boolean))].slice(0, 10)
          : [];

        if (!question || options.length < 2) {
          return fail("Нужны вопрос и минимум два варианта");
        }

        await db.batch([
          stmt(`
            INSERT INTO polls (question, status)
            VALUES (?, 'open')
          `, question),

          stmt(`
            INSERT INTO poll_options (poll_id, title)
            SELECT (SELECT MAX(id) FROM polls), value
            FROM json_each(?)
          `, JSON.stringify(options))
        ]);

        await log('poll/create', {id:body.id||body.party_id||body.user_id||body.poll_id||null});
        return ok({});
      }

      if (path === "/api/admin/poll/close") {
        await run(`
          UPDATE polls SET status = 'closed'
          WHERE id = ?
        `, Number(body.poll_id));

        await log('poll/close', {id:body.id||body.party_id||body.user_id||body.poll_id||null});
        return ok({});
      }

      // УПРАВЛЕНИЕ РЕЙТИНГОМ

      if (path === "/api/admin/rating/save") {
        const points = Number(body.points);
        const target = Number(body.target_points);
        const period = clean(body.period, 20);

        if (!/^\d{4}-(0[1-9]|1[0-2])$/.test(period) ||
            !Number.isSafeInteger(points) || points < 0 ||
            !Number.isSafeInteger(target) || target < 0) {
          return fail("Проверьте данные рейтинга");
        }

        const member = await first(`
          SELECT id FROM users
          WHERE id = ? AND club_member = 1
        `, Number(body.user_id));

        if (!member) return fail("Участник клуба не найден");

        await run(`
          INSERT INTO club_rating (
            user_id, period, points, target_points
          ) VALUES (?, ?, ?, ?)
          ON CONFLICT(user_id, period) DO UPDATE SET
            points = excluded.points,
            target_points = excluded.target_points,
            updated_at = CURRENT_TIMESTAMP
        `, member.id, period, points, target);

        await log('rating/save', {id:body.id||body.party_id||body.user_id||body.poll_id||null});
        return ok({});
      }

      return fail("Раздел не найден", 404);

    } catch (error) {
      console.error("API error", error.message);
      return json({
        success: false,
        error: "Ошибка сервера"
      }, 500);
    }
  }
};
