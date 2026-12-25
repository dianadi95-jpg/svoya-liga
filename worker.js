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


// Browser authentication: randomly generated 192-bit secrets, never user-chosen weak passwords.
const WEB_COOKIE='__Host-svoya_session';
const WEB_LIFETIME=30*24*60*60;
const webNow=()=>Math.floor(Date.now()/1000);
function webSecret(){const bytes=crypto.getRandomValues(new Uint8Array(24));return btoa(String.fromCharCode(...bytes)).replace(/\+/g,'-').replace(/\//g,'_').replace(/=/g,'');}
async function webHash(kind,value){const d=await crypto.subtle.digest('SHA-256',new TextEncoder().encode('svoya-liga:web:v1:'+kind+':'+value));return Array.from(new Uint8Array(d),b=>b.toString(16).padStart(2,'0')).join('');}
function webEqual(a,b){if(typeof a!=='string'||typeof b!=='string'||a.length!==b.length)return false;let diff=0;for(let i=0;i<a.length;i++)diff|=a.charCodeAt(i)^b.charCodeAt(i);return diff===0;}
function webCookie(request){return (request.headers.get('Cookie')||'').split(';').map(x=>x.trim()).find(x=>x.startsWith(WEB_COOKIE+'='))?.slice(WEB_COOKIE.length+1)||'';}
function webReply(data,status=200,session){const headers={'Cache-Control':'no-store','Content-Type':'application/json; charset=utf-8'};if(session!==undefined)headers['Set-Cookie']=WEB_COOKIE+'='+session+'; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age='+(session?WEB_LIFETIME:0);return new Response(JSON.stringify(data),{status,headers});}
const webFail=(error,status=400)=>webReply({success:false,error},status);
const webEmail=v=>typeof v==='string'?v.trim().toLowerCase():'';
const webEmailValid=v=>v.length<=254&&/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(v);
const webSecretValid=v=>typeof v==='string'&&/^[A-Za-z0-9_-]{32}$/.test(v);
async function webLimit(db,request,kind,email=''){
  const now=webNow(), ip=request.headers.get('CF-Connecting-IP')||'unknown';
  const limits=kind==='register'?[[`reg:${ip}`,8,86400]]:kind==='enable'?[[`enable:${ip}`,12,3600]]:[[`${kind}:ip:${ip}`,40,900],[`${kind}:email:${email}`,12,900]];
  for(const [raw,max,window] of limits){const key=await webHash('rate',raw);const row=await db.prepare(`INSERT INTO web_auth_limits(key,attempts,expires_at) VALUES(?,1,?) ON CONFLICT(key) DO UPDATE SET attempts=CASE WHEN expires_at<=? THEN 1 ELSE attempts+1 END,expires_at=CASE WHEN expires_at<=? THEN excluded.expires_at ELSE expires_at END RETURNING attempts`).bind(key,now+window,now,now).first();if(!row||row.attempts>max)return false;}
  if(crypto.getRandomValues(new Uint8Array(1))[0]<16){await db.batch([db.prepare('DELETE FROM web_auth_limits WHERE expires_at<=?').bind(now),db.prepare('DELETE FROM web_sessions WHERE expires_at<=?').bind(now)]);}
  return true;
}
async function webUser(db,request){const token=webCookie(request);if(!webSecretValid(token))return null;return db.prepare('SELECT u.* FROM web_sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=? AND s.expires_at>?').bind(await webHash('session',token),webNow()).first();}
async function webCredentials(){const password=webSecret(),recovery=webSecret(),session=webSecret();return {password,recovery,session,pwHash:await webHash('password',password),recHash:await webHash('recovery',recovery),sessionHash:await webHash('session',session)};}
async function webAuth(path,request,db,body){
  if(path==='/api/web/logout'){const token=webCookie(request);if(webSecretValid(token))await db.prepare('DELETE FROM web_sessions WHERE token_hash=?').bind(await webHash('session',token)).run();return webReply({success:true},200,'');}
  const email=webEmail(body.email);if(!webEmailValid(email))return webFail('Укажите корректный email');
  const kind=path.slice('/api/web/'.length);if(!['register','login','recover'].includes(kind))return webFail('Раздел не найден',404);
  if(!await webLimit(db,request,kind,email))return webFail('Слишком много попыток. Попробуйте позже.',429);
  const account=await db.prepare('SELECT a.*,u.role FROM web_accounts a JOIN users u ON u.id=a.user_id WHERE a.email=? COLLATE NOCASE').bind(email).first();
  if(kind==='register'){
    const nick=clean(body.game_nickname,80),tag=clean(body.game_tag,80).toUpperCase();if(!nick||!tag)return webFail('Укажите игровой ник и тег');
    if(account||await db.prepare('SELECT 1 FROM users WHERE game_tag=? COLLATE NOCASE').bind(tag).first())return webFail('Email или игровой тег уже используются. Войдите в существующий аккаунт или обратитесь к администрации.',409);
    const c=await webCredentials(),id='web:'+webSecret(),now=webNow();
    try{await db.batch([db.prepare(`INSERT INTO users(telegram_id,first_name,game_nickname,game_tag,verification_status,role,club_member) VALUES(?,?,?,?,'pending','user',0)`).bind(id,nick,nick,tag),db.prepare('INSERT INTO web_accounts(user_id,email,password_hash,recovery_hash,created_at) SELECT id,?,?,?,? FROM users WHERE telegram_id=?').bind(email,c.pwHash,c.recHash,now,id),db.prepare('INSERT INTO web_sessions(token_hash,user_id,expires_at) SELECT ?,id,? FROM users WHERE telegram_id=?').bind(c.sessionHash,now+WEB_LIFETIME,id)]);}catch(e){if(/unique|constraint/i.test(e.message))return webFail('Email или тег уже используются',409);throw e;}
    return webReply({success:true,password:c.password,recovery_code:c.recovery,email},200,c.session);
  }
  const secret=kind==='recover'?body.recovery_code:body.password;
  const candidate=await webHash(kind==='recover'?'recovery':'password',webSecretValid(secret)?secret:'invalid');
  const expected=account?(kind==='recover'?account.recovery_hash:account.password_hash):'0'.repeat(64);
  if(!webEqual(candidate,expected)||!account)return webFail('Неверный email или код входа',401);
  if(await db.prepare("SELECT 1 FROM hidden_players WHERE kind='user' AND player_id=?").bind(account.user_id).first())return webFail('Доступ аккаунта закрыт',403);
  const now=webNow();
  if(kind==='recover'){
    const c=await webCredentials();
    // Compare-and-swap and invalidate all old browser sessions in the same transaction.
    const changes=await db.batch([db.prepare('UPDATE web_accounts SET password_hash=?,recovery_hash=? WHERE user_id=? AND recovery_hash=?').bind(c.pwHash,c.recHash,account.user_id,expected),db.prepare('DELETE FROM web_sessions WHERE user_id=? AND EXISTS(SELECT 1 FROM web_accounts WHERE user_id=? AND recovery_hash=?)').bind(account.user_id,account.user_id,c.recHash),db.prepare('INSERT INTO web_sessions(token_hash,user_id,expires_at) SELECT ?,user_id,? FROM web_accounts WHERE user_id=? AND recovery_hash=?').bind(c.sessionHash,now+WEB_LIFETIME,account.user_id,c.recHash)]);
    if(!changes[0].meta.changes)return webFail('Код восстановления уже использован',401);
    return webReply({success:true,password:c.password,recovery_code:c.recovery,email},200,c.session);
  }
  const session=webSecret();await db.prepare('INSERT INTO web_sessions(token_hash,user_id,expires_at) SELECT ?,user_id,? FROM web_accounts WHERE user_id=? AND password_hash=?').bind(await webHash('session',session),now+WEB_LIFETIME,account.user_id,expected).run();return webReply({success:true},200,session);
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
          version: "5.2.3"
        });
      }

      if (!path.startsWith("/api/")) {
        return env.ASSETS.fetch(request);
      }

      if (request.method !== "POST") {
        return json({ error: "Method not allowed" }, 405);
      }

      const body = await request.json().catch(() => null);
      if(!body || typeof body!=='object' || Array.isArray(body))return webFail('Неверный запрос');
      const db = env.DB;
      const stmt = (sql, ...args) => db.prepare(sql).bind(...args);
      const run = (sql, ...args) => stmt(sql, ...args).run();
      const first = (sql, ...args) => stmt(sql, ...args).first();
      const all = async (sql, ...args) => (await stmt(sql, ...args).all()).results;
      const sameOrigin=request.headers.get('Origin')===url.origin;
      if(['/api/web/register','/api/web/login','/api/web/recover','/api/web/logout'].includes(path)){
        if(!sameOrigin)return webFail('Недопустимый источник запроса',403);
        return await webAuth(path,request,db,body);
      }
      let me, tg=null;
      if(body.initData){
        tg=await verifyTelegram(body.initData,env.BOT_TOKEN);
        if(!tg)return webFail('Откройте приложение заново через Telegram',401);
        await run(`INSERT INTO users(telegram_id,telegram_username,first_name) VALUES(?,?,?) ON CONFLICT(telegram_id) DO UPDATE SET telegram_username=excluded.telegram_username,first_name=excluded.first_name`,String(tg.id),tg.username||null,tg.first_name||null);
        me=await first('SELECT * FROM users WHERE telegram_id=?',String(tg.id));
      }else if(sameOrigin){me=await webUser(db,request);}
      if(!me)return webFail('Войдите в приложение',401);
      const browserOnly=String(me.telegram_id).startsWith('web:');
      me.browser_only=browserOnly;
      me.web_login=!!await first('SELECT 1 FROM web_accounts WHERE user_id=?',me.id);
      me.login_mode=tg?'telegram':'browser';

      const ownerSetting = await first("SELECT value FROM settings WHERE key='owner_user_id'");
      const owner = String(me.id) === String(ownerSetting?.value);
      if(!owner && await first("SELECT 1 FROM hidden_players WHERE kind='user' AND player_id=?",me.id))return json({error:'Доступ аккаунта закрыт'},403);
      if (me.verification_status === 'approved' && me.game_tag) {
        await run('UPDATE club_roster SET user_id=NULL WHERE user_id=? AND active=0 AND game_tag!=? COLLATE NOCASE',me.id,me.game_tag);
        const candidate=await first('SELECT game_nickname FROM club_roster WHERE game_tag=? COLLATE NOCASE AND active=1 AND user_id IS NULL',me.game_tag);
        if(candidate && clean(candidate.game_nickname,80).toLocaleLowerCase('ru')===clean(me.game_nickname,80).toLocaleLowerCase('ru'))await run(`UPDATE club_roster SET user_id=? WHERE game_tag=? COLLATE NOCASE AND active=1 AND user_id IS NULL AND NOT EXISTS (SELECT 1 FROM club_roster WHERE user_id=?)`,me.id,me.game_tag,me.id);
      }
      const clubAccess = owner || (me.verification_status === 'approved' && !!await first(`SELECT id FROM club_roster WHERE active=1 AND user_id=? AND game_tag=? COLLATE NOCASE`,me.id,me.game_tag));
      me.club_member = clubAccess ? 1 : 0;
      if(!owner) await run('UPDATE users SET club_member=? WHERE id=? AND club_member!=?',me.club_member,me.id,me.club_member);
      const admin = owner || me.role === "admin";
      const moderator = me.role === "moderator";
      me.is_owner = owner;
      me.is_staff = admin || moderator;
      const ok = data => json({ success: true, ...data });
      const fail = (error, status = 400) =>
        json({ success: false, error }, status);

      if(path==='/api/web/enable'){
        if(!tg)return fail('Подключение входа доступно только из Telegram',403);
        if(!me.game_tag || !me.game_nickname)return fail('Сначала заполните игровой профиль');
        if(me.web_login)return fail('Вход через браузер уже подключён. Используйте сохранённый код восстановления.');
        const email=webEmail(body.email);if(!webEmailValid(email))return fail('Укажите корректный email');
        if(!sameOrigin)return fail('Недопустимый источник запроса',403);
        if(!await webLimit(db,request,'enable',email))return fail('Слишком много попыток',429);
        const c=await webCredentials();try{await run('INSERT INTO web_accounts(user_id,email,password_hash,recovery_hash,created_at) VALUES(?,?,?,?,?)',me.id,email,c.pwHash,c.recHash,webNow());}catch(e){if(/unique|constraint/i.test(e.message))return fail('Email уже используется или вход подключён',409);throw e;}
        return ok({email,password:c.password,recovery_code:c.recovery});
      }
      if(path==='/api/web/verification-photo'){
        if(!me.game_tag||!me.game_nickname||me.verification_status==='approved')return fail('Загрузка доступна только до одобрения заполненного профиля');
        const data=body.data;if(typeof data!=='string'||data.length>500000||!/^\/9j\/[A-Za-z0-9+/]+={0,2}$/.test(data))return fail('Загрузите изображение JPEG');
        await run(`INSERT INTO web_verification_photos(user_id,game_tag,game_nickname,image_data) VALUES(?,?,?,?) ON CONFLICT(user_id) DO UPDATE SET game_tag=excluded.game_tag,game_nickname=excluded.game_nickname,image_data=excluded.image_data,updated_at=CURRENT_TIMESTAMP`,me.id,me.game_tag,me.game_nickname,data);
        if(me.verification_status==='rejected')await run("UPDATE users SET verification_status='pending' WHERE id=? AND verification_status='rejected'",me.id);
        return ok({});
      }
      if(path==='/api/admin/verification-photo'){
        if(!admin&&!moderator)return fail('Нет доступа',403);
        const photo=await first(`SELECT p.image_data,p.updated_at FROM web_verification_photos p JOIN users u ON u.id=p.user_id WHERE p.user_id=? AND p.game_tag=u.game_tag COLLATE NOCASE AND p.game_nickname=u.game_nickname`,Number(body.id));
        if(!photo)return fail('Скриншот не найден',404);return ok({photo});
      }

      if (path.startsWith("/api/admin/") && !admin && !(moderator && ["/api/admin/users","/api/admin/verify","/api/admin/rules","/api/admin/party/create","/api/admin/party/status","/api/admin/party/edit","/api/admin/booking/cancel","/api/admin/attendance"].includes(path))) {
        return fail("Нет доступа", 403);
      }


      const log = (action, details) => run("INSERT INTO admin_logs(admin_id,action,details) VALUES(?,?,?)",me.id,action,JSON.stringify(details));
      // A verified, unblocked account can claim an unbound roster entry only when nick and tag match.
      const syncRoster = async (id) => {
        const u=await first(`SELECT u.id,u.game_tag,u.game_nickname,u.verification_status FROM users u WHERE u.id=? AND NOT EXISTS(SELECT 1 FROM hidden_players h WHERE h.kind='user' AND h.player_id=u.id)`,id);
        if(!u||!u.game_tag||u.verification_status!=='approved')return;
        await run('UPDATE club_roster SET user_id=NULL WHERE user_id=? AND active=0 AND game_tag!=? COLLATE NOCASE',u.id,u.game_tag);
        const c=await first('SELECT game_nickname FROM club_roster WHERE game_tag=? COLLATE NOCASE AND active=1 AND user_id IS NULL',u.game_tag);
        if(c && clean(c.game_nickname,80).toLocaleLowerCase('ru')===clean(u.game_nickname,80).toLocaleLowerCase('ru'))await run(`UPDATE club_roster SET user_id=? WHERE game_tag=? COLLATE NOCASE AND active=1 AND user_id IS NULL AND NOT EXISTS(SELECT 1 FROM club_roster WHERE user_id=?)`,u.id,u.game_tag,u.id);
        const allowed=String(u.id)===String(ownerSetting?.value)||!!await first('SELECT 1 FROM club_roster WHERE active=1 AND user_id=? AND game_tag=? COLLATE NOCASE',u.id,u.game_tag);
        await run('UPDATE users SET club_member=? WHERE id=? AND club_member!=?',allowed?1:0,u.id,allowed?1:0);
      };

      const historyFor = tag => all(`SELECT b.id,b.status AS booking_status,p.title,p.start_at,a.status AS attendance FROM bookings b JOIN parties p ON p.id=b.party_id LEFT JOIN party_attendance a ON a.booking_id=b.id WHERE b.game_tag=? COLLATE NOCASE ORDER BY p.start_at DESC`,tag);
      const ruleFor = a => {
        if(a.rule_json){try{return JSON.parse(a.rule_json)}catch{}}
        return a.party_threshold?{type:'party',target:a.party_threshold}:a.code==='camp10'?{type:'camp',target:10}:a.code==='month1'?{type:'rating',target:1}:a.code==='club6'?{type:'months',target:6}:{type:'manual',target:0};
      };
      const catalog = async () => (await all(`SELECT a.*,s.value AS rule_json FROM awards a LEFT JOIN settings s ON s.key='award_rule:'||a.id WHERE a.active=1 ORDER BY a.id`)).map(a=>({...a,rule:ruleFor(a)}));
      const awardsFor = async tag => {
        const rows=await catalog();
        const u=tag?await first("SELECT id FROM users WHERE game_tag=? COLLATE NOCASE AND verification_status='approved'",tag):null;
        const partyCount=tag?Number((await first(`SELECT COUNT(DISTINCT b.party_id) AS n FROM bookings b JOIN party_attendance a ON a.booking_id=b.id WHERE b.game_tag=? COLLATE NOCASE AND a.status='present'`,tag)).n):0;
        const campCount=u?Number((await first('SELECT COUNT(*) AS n FROM campfire_attendance WHERE user_id=?',u.id)).n):0;
        const monthWin=u?!!await first(`SELECT 1 FROM club_rating r WHERE r.user_id=? AND r.period<strftime('%Y-%m','now','+3 hours') AND r.points>0 AND NOT EXISTS (SELECT 1 FROM club_rating x WHERE x.period=r.period AND x.points>r.points)`,u.id):false;
        const tenure=u?await first(`SELECT created_at FROM club_roster WHERE user_id=? AND game_tag=? COLLATE NOCASE AND active=1`,u.id,tag):null;
        let months=0;if(tenure){const t=new Date(tenure.created_at.replace(' ','T')+(tenure.created_at.endsWith('Z')?'':'Z'));const now=new Date();months=Math.max(0,(now.getUTCFullYear()-t.getUTCFullYear())*12+now.getUTCMonth()-t.getUTCMonth()-(now.getUTCDate()<t.getUTCDate()?1:0));}
        const grants=tag?await all('SELECT award_id,granted_at FROM player_awards WHERE game_tag=? COLLATE NOCASE',tag):[];
        const revoked=new Set(tag?(await all('SELECT award_id FROM award_revocations WHERE game_tag=? COLLATE NOCASE',tag)).map(x=>x.award_id):[]);
        const result=rows.map(a=>{const r=a.rule,g=grants.find(x=>x.award_id===a.id),progress=({party:partyCount,camp:campCount,rating:Number(monthWin),months})[r.type]??null;return {...a,earned:Number(!revoked.has(a.id)&&!!(g||(tag&&r.type!=='manual'&&progress>=r.target))),progress,target:r.type==='manual'?null:r.target,granted_at:g?.granted_at||null};});
        if(tag){const earned=result.filter(a=>a.earned&&!grants.some(g=>g.award_id===a.id));if(earned.length)await db.batch(earned.map(a=>stmt('INSERT OR IGNORE INTO player_awards(game_tag,award_id) VALUES(?,?)',tag,a.id)));}
        return result;
      };
      if(path==='/api/my-achievements') { const tag=me.verification_status==='approved'?me.game_tag:null; return ok({awards:await awardsFor(tag),history:tag?(await historyFor(tag)).filter(x=>x.attendance==='present'):[]}); }
      if(path==='/api/admin/player-base') {const players=await all(`WITH tags AS (SELECT game_tag FROM users UNION SELECT game_tag FROM friends WHERE NOT EXISTS (SELECT 1 FROM hidden_players h WHERE h.kind='friend' AND h.player_id=friends.id) UNION SELECT game_tag FROM club_roster WHERE active=1) SELECT t.game_tag,COALESCE(u.game_nickname,(SELECT f.game_nickname FROM friends f WHERE f.game_tag=t.game_tag COLLATE NOCASE AND NOT EXISTS (SELECT 1 FROM hidden_players h WHERE h.kind='friend' AND h.player_id=f.id) ORDER BY f.id DESC LIMIT 1),(SELECT b.game_nickname FROM bookings b WHERE b.game_tag=t.game_tag COLLATE NOCASE ORDER BY b.id DESC LIMIT 1),(SELECT c.game_nickname FROM club_roster c WHERE c.game_tag=t.game_tag COLLATE NOCASE)) AS nickname,u.id AS user_id,u.created_at,u.verification_status,(SELECT COUNT(DISTINCT b.party_id) FROM bookings b JOIN party_attendance a ON a.booking_id=b.id WHERE b.game_tag=t.game_tag COLLATE NOCASE AND a.status='present') AS visits,CASE WHEN u.id=CAST((SELECT value FROM settings WHERE key='owner_user_id') AS INTEGER) OR (u.verification_status='approved' AND EXISTS (SELECT 1 FROM club_roster cr WHERE cr.active=1 AND cr.user_id=u.id AND cr.game_tag=u.game_tag COLLATE NOCASE)) THEN 1 ELSE 0 END AS club_member FROM tags t LEFT JOIN users u ON u.game_tag=t.game_tag COLLATE NOCASE WHERE trim(t.game_tag)<>'' AND (u.id IS NULL OR NOT EXISTS (SELECT 1 FROM hidden_players hp WHERE hp.kind='user' AND hp.player_id=u.id)) AND (u.id IS NOT NULL OR (NOT EXISTS (SELECT 1 FROM settings s WHERE s.key='archived_player_tag:'||upper(t.game_tag)) AND (EXISTS (SELECT 1 FROM club_roster c WHERE c.game_tag=t.game_tag COLLATE NOCASE AND c.active=1) OR (EXISTS (SELECT 1 FROM friends f WHERE f.game_tag=t.game_tag COLLATE NOCASE AND NOT EXISTS (SELECT 1 FROM hidden_players hp WHERE hp.kind='friend' AND hp.player_id=f.id)) AND NOT EXISTS (SELECT 1 FROM bookings b JOIN users old ON old.id=b.user_id WHERE b.game_tag=t.game_tag COLLATE NOCASE AND b.friend_id IS NULL AND CAST(old.telegram_id AS TEXT) LIKE 'deleted:%'))))) GROUP BY t.game_tag COLLATE NOCASE ORDER BY nickname`);const untagged=await all(`SELECT id AS user_id,COALESCE(game_nickname,first_name,telegram_username,'Игрок') AS nickname,NULL AS game_tag,created_at,verification_status,0 AS visits,0 AS club_member FROM users WHERE (game_tag IS NULL OR trim(game_tag)='') AND NOT EXISTS(SELECT 1 FROM hidden_players h WHERE h.kind='user' AND h.player_id=users.id)`);return ok({players:[...players,...untagged]});}
      if(path==='/api/admin/player-hide-tag'){
        if(!owner)return fail('Нет доступа',403);
        const tag=clean(body.tag,200).toUpperCase();if(!tag||body.confirm!==true)return fail('Подтвердите скрытие из базы');
        if(await first('SELECT 1 FROM users WHERE game_tag=? COLLATE NOCASE',tag))return fail('У игрока есть аккаунт. Управляйте им в разделе верификации.');
        if(await first('SELECT 1 FROM club_roster WHERE game_tag=? COLLATE NOCASE AND active=1',tag))return fail('Сначала исключите игрока из клуба');
        await db.batch([stmt('INSERT OR IGNORE INTO settings(key,value) VALUES(?,?)','archived_player_tag:'+tag,'1'),stmt('INSERT INTO admin_logs(admin_id,action,details) VALUES(?,?,?)',me.id,'player-hide-tag',JSON.stringify({tag}))]);return ok({});
      }
      if(path==='/api/admin/player-detail'){const tag=clean(body.tag,200);return ok({history:await historyFor(tag),awards:await awardsFor(tag),catalog:await catalog()});}
      if(path==='/api/admin/attendance'){if(!['present','absent'].includes(body.status))return fail('Неверный статус');const b=await first(`SELECT b.id,b.game_tag FROM bookings b JOIN parties p ON p.id=b.party_id WHERE b.id=? AND b.status IN ('booked','confirmed') AND julianday(p.start_at)<=julianday('now') AND p.status!='cancelled'`,Number(body.id));if(!b)return fail('Нельзя отметить эту запись');await run(`INSERT INTO party_attendance(booking_id,status,marked_by) VALUES(?,?,?) ON CONFLICT(booking_id) DO UPDATE SET status=excluded.status,marked_by=excluded.marked_by,marked_at=CURRENT_TIMESTAMP`,b.id,body.status,me.id);await awardsFor(b.game_tag);await log("attendance",{id:b.id,status:body.status});return ok({});}
      if(path==='/api/admin/award-grant'){if(!owner)return fail('Нет доступа',403);const tag=clean(body.tag,200),id=Number(body.award_id);if(!tag||!await first(`SELECT 1 FROM (SELECT game_tag FROM users UNION SELECT game_tag FROM friends UNION SELECT game_tag FROM bookings UNION SELECT game_tag FROM club_roster) WHERE game_tag=? COLLATE NOCASE`,tag)||!await first('SELECT id FROM awards WHERE id=? AND active=1',id))return fail('Неверная награда');if(body.revoke===true){await db.batch([stmt('DELETE FROM player_awards WHERE game_tag=? AND award_id=?',tag,id),stmt('INSERT OR IGNORE INTO award_revocations(game_tag,award_id) VALUES(?,?)',tag,id)]);}else{await db.batch([stmt('DELETE FROM award_revocations WHERE game_tag=? AND award_id=?',tag,id),stmt('INSERT OR IGNORE INTO player_awards(game_tag,award_id,granted_by) VALUES(?,?,?)',tag,id,me.id)]);}await log("award-grant",{tag,id,revoke:body.revoke===true});return ok({});}
      if(path==='/api/admin/awards'){if(!owner)return fail('Нет доступа',403);return ok({awards:await catalog()});}
      if(path==='/api/admin/award-refresh'){if(!owner)return fail('Нет доступа',403);const tag=clean(body.tag,200);if(!tag||!await first(`SELECT 1 FROM (SELECT game_tag FROM users UNION SELECT game_tag FROM friends UNION SELECT game_tag FROM bookings UNION SELECT game_tag FROM club_roster) WHERE game_tag=? COLLATE NOCASE`,tag))return fail('Игрок не найден');await awardsFor(tag);return ok({});}
      if(path==='/api/admin/award-recipients'){if(!owner)return fail('Нет доступа',403);return ok({recipients:await all(`SELECT p.game_tag,p.granted_at,COALESCE((SELECT game_nickname FROM users WHERE game_tag=p.game_tag COLLATE NOCASE),(SELECT game_nickname FROM friends WHERE game_tag=p.game_tag COLLATE NOCASE LIMIT 1),(SELECT game_nickname FROM bookings WHERE game_tag=p.game_tag COLLATE NOCASE LIMIT 1),(SELECT game_nickname FROM club_roster WHERE game_tag=p.game_tag COLLATE NOCASE),p.game_tag) AS nickname FROM player_awards p WHERE p.award_id=? ORDER BY p.granted_at DESC`,Number(body.award_id))});}
      if(path==='/api/admin/award-create'){
        if(!owner)return fail('Нет доступа',403);const title=clean(body.title,100),description=clean(body.description,500);if(!title||!description)return fail('Заполните название и описание');
        const icon=clean(body.icon,40)||'trophy';let id=Number(body.id)||0;let rule=null;
        if(body.rule){const type=body.rule.type,target=type==='rating'?1:Number(body.rule.target);if(!['manual','party','camp','months','rating'].includes(type)||(type!=='manual'&&(!Number.isInteger(target)||target<1||target>10000)))return fail('Неверное условие награды');rule={type,target:type==='manual'?0:target};}
        if(id){if(!await first('SELECT id FROM awards WHERE id=?',id))return fail('Награда не найдена');await run('UPDATE awards SET title=?,description=?,icon=? WHERE id=?',title,description,icon,id);}else{const r=await run('INSERT INTO awards(title,description,icon) VALUES(?,?,?)',title,description,icon);id=r.meta.last_row_id;}
        if(rule)await run('INSERT INTO settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value','award_rule:'+id,JSON.stringify(rule));return ok({id});
      }

      if(path==='/api/admin/roster') return ok({roster:await all(`SELECT c.*,CASE WHEN EXISTS(SELECT 1 FROM hidden_players h WHERE h.kind='user' AND h.player_id=c.user_id) THEN 'blocked' ELSE u.verification_status END AS verification_status FROM club_roster c LEFT JOIN users u ON u.id=c.user_id ORDER BY c.active DESC,c.game_nickname`)});
      if(path==='/api/admin/roster/save') {
        const entries=Array.isArray(body.entries)?body.entries:[body];
        if(!entries.length||entries.length>50)return fail('От 1 до 50 игроков за раз');
        const cleanEntries=entries.map(e=>({nick:clean(e.nick,80),tag:clean(e.tag,80).toUpperCase()}));
        if(cleanEntries.some(e=>!e.nick||!e.tag))return fail('Укажите ник и тег');
        if(body.id){const old=await first('SELECT * FROM club_roster WHERE id=?',Number(body.id));if(!old)return fail('Игрок не найден');if(old.user_id && old.game_tag.toUpperCase()!==cleanEntries[0].tag)return fail('Для смены тега сначала исключите запись и добавьте новую');if(old.game_tag.toUpperCase()!==cleanEntries[0].tag){if(await first('SELECT 1 FROM club_roster WHERE game_tag=? COLLATE NOCASE',cleanEntries[0].tag))return fail('Тег уже есть');await run('UPDATE club_roster SET game_tag=?,game_nickname=? WHERE id=?',cleanEntries[0].tag,cleanEntries[0].nick,old.id);const u=await first('SELECT id FROM users WHERE game_tag=? COLLATE NOCASE',cleanEntries[0].tag);if(u)await syncRoster(u.id);return ok({});}}
        for(const e of cleanEntries) await run(`INSERT INTO club_roster(game_nickname,game_tag) VALUES(?,?) ON CONFLICT(game_tag) DO UPDATE SET game_nickname=excluded.game_nickname,created_at=CASE WHEN active=0 THEN CURRENT_TIMESTAMP ELSE created_at END,active=1`,e.nick,e.tag);
        for(const e of cleanEntries){await run('DELETE FROM settings WHERE key=?','archived_player_tag:'+e.tag);const u=await first('SELECT id FROM users WHERE game_tag=? COLLATE NOCASE',e.tag);if(u)await syncRoster(u.id);}
        await log('club-member',{count:entries.length});return ok({});
      }
      if(path==='/api/admin/roster/remove') {const c=await first('SELECT * FROM club_roster WHERE id=?',Number(body.id));if(!c||String(c.user_id)===String(ownerSetting?.value))return fail('Нельзя исключить владельца');if(c.user_id)await awardsFor(c.game_tag);await db.batch([stmt('UPDATE club_roster SET active=0 WHERE id=?',c.id),stmt('UPDATE users SET club_member=0 WHERE id=?',c.user_id)]);await log('club-member',{id:c.user_id});return ok({});}
      if(path==='/api/admin/player-unblock'){
        if(!owner)return fail('Нет доступа',403);
        const id=Number(body.id),x=await first('SELECT * FROM users WHERE id=?',id);
        if(!x||String(x.telegram_id).startsWith('deleted:')||String(id)===String(ownerSetting?.value))return fail('Аккаунт не найден',404);
        if(!await first("SELECT 1 FROM hidden_players WHERE kind='user' AND player_id=?",id))return fail('Игрок не заблокирован');
        await db.batch([stmt("DELETE FROM hidden_players WHERE kind='user' AND player_id=?",id),stmt('INSERT INTO admin_logs(admin_id,action,details) VALUES(?,?,?)',me.id,'player-unblock',JSON.stringify({id}))]);
        return ok({});
      }
      if(['/api/admin/player-delete','/api/admin/player-block','/api/admin/account-delete','/api/friends/remove'].includes(path)){
        const reset=path==='/api/admin/account-delete',block=path==='/api/admin/player-block';
        const kind=path==='/api/friends/remove'?'friend':(reset||block?'user':body.type);
        if(!['friend','user'].includes(kind))return fail('Неверный тип');
        const id=Number(body.id),table=kind==='friend'?'friends':'users';const x=await first(`SELECT * FROM ${table} WHERE id=?`,id);
        if(!x||(path==='/api/friends/remove'&&x.user_id!==me.id)||(kind==='user'&&String(x.telegram_id).startsWith('deleted:')))return fail('Игрок не найден',404);
        if(kind==='user'&&(!owner||String(id)===String(ownerSetting?.value)))return fail('Нет доступа',403);
        if(reset&&body.confirm!==true)return fail('Подтвердите удаление регистрации');
        const future=kind==='friend'?await first(`SELECT 1 FROM bookings b JOIN parties p ON p.id=b.party_id WHERE b.friend_id=? AND b.status!='cancelled' AND p.status NOT IN ('completed','cancelled') AND julianday(p.start_at)>julianday('now')`,id):await first(`SELECT 1 FROM bookings b JOIN parties p ON p.id=b.party_id WHERE (b.user_id=? OR b.game_tag=? COLLATE NOCASE) AND b.status!='cancelled' AND p.status NOT IN ('completed','cancelled') AND julianday(p.start_at)>julianday('now')`,id,x.game_tag);
        if(future)return fail('Сначала отмените будущие записи игрока');
        const ops=[stmt('INSERT OR IGNORE INTO hidden_players(kind,player_id) VALUES(?,?)',kind,id)];
        if(kind==='user'){
          ops.push(stmt("UPDATE users SET club_member=0,role='user' WHERE id=?",id),stmt('UPDATE club_roster SET active=0 WHERE user_id=?',id),stmt('DELETE FROM web_sessions WHERE user_id=?',id),stmt('DELETE FROM web_verification_photos WHERE user_id=?',id));
          if(reset){
            if(x.game_tag)ops.push(stmt('INSERT OR IGNORE INTO settings(key,value) VALUES(?,?)','archived_player_tag:'+x.game_tag.toUpperCase(),'1'),stmt('UPDATE club_roster SET active=0,user_id=NULL WHERE game_tag=? COLLATE NOCASE',x.game_tag));
            // Retain foreign-key references for historical activity, but release all login identifiers.
            ops.push(stmt('DELETE FROM web_accounts WHERE user_id=?',id),stmt('UPDATE club_roster SET user_id=NULL WHERE user_id=?',id),stmt("UPDATE users SET telegram_id=?,telegram_username=NULL,game_tag=NULL,verification_status='pending',avatar_url=NULL WHERE id=?",'deleted:'+id+':'+webSecret(),id),stmt("INSERT OR IGNORE INTO hidden_players(kind,player_id) SELECT 'friend',id FROM friends WHERE user_id=?",id));
          }
        }
        if(path.startsWith('/api/admin/'))ops.push(stmt('INSERT INTO admin_logs(admin_id,action,details) VALUES(?,?,?)',me.id,reset?'account-delete':kind==='user'?'player-block':'player-delete',JSON.stringify({id,kind})));
        await db.batch(ops);return ok({});
      }
      if(path==='/api/admin/poll/delete'){const id=Number(body.id);await db.batch([stmt('DELETE FROM poll_votes WHERE poll_id=?',id),stmt('DELETE FROM poll_options WHERE poll_id=?',id),stmt('DELETE FROM poll_settings WHERE poll_id=?',id),stmt('DELETE FROM polls WHERE id=?',id)]);await log('poll/delete',{id});return ok({});}
      if(path==='/api/admin/poll/voters'){const id=Number(body.id);if(!await first('SELECT 1 FROM poll_settings WHERE poll_id=? AND anonymous=0',id))return fail('Анонимное голосование',403);return ok({voters:await all(`SELECT o.title,COALESCE(u.game_nickname,u.first_name) AS nickname FROM poll_votes v JOIN poll_options o ON o.id=v.option_id JOIN users u ON u.id=v.user_id WHERE v.poll_id=?`,id)});}
      if(path==='/api/admin/campfires/attendance'){if(!owner)return fail('Только владелец',403);const id=Number(body.campfire_id),uid=Number(body.user_id);if(!await first(`SELECT 1 FROM campfires WHERE id=? AND status!='cancelled' AND julianday(start_at)<=julianday('now')`,id)||!await first('SELECT 1 FROM users WHERE id=?',uid))return fail('Сбор ещё не прошёл');if(body.present)await run('INSERT OR IGNORE INTO campfire_attendance(campfire_id,user_id) VALUES(?,?)',id,uid);else await run('DELETE FROM campfire_attendance WHERE campfire_id=? AND user_id=?',id,uid);const u=await first('SELECT game_tag FROM users WHERE id=?',uid);if(u?.game_tag)await awardsFor(u.game_tag);return ok({});}
      if(path==='/api/guides'||path==='/api/admin/guides'){
        const edit=path.startsWith('/api/admin/');const guides=await all(`SELECT g.*,c.title AS category,(SELECT COUNT(*) FROM guide_likes WHERE guide_id=g.id) AS likes,(SELECT COUNT(*) FROM guide_views WHERE guide_id=g.id) AS views FROM guides g LEFT JOIN guide_categories c ON c.id=g.category_id WHERE ?=1 OR (g.status='published' AND (g.club_only=0 OR ?=1)) ORDER BY g.is_pinned DESC,g.updated_at DESC`,edit?1:0,clubAccess?1:0);
        return ok({guides,categories:await all('SELECT * FROM guide_categories ORDER BY sort_order,id')});
      }
      if(path==='/api/guides/cover'){const id=Number(body.id);const cover=await first(`SELECT i.image_data,i.mime_type FROM guide_images i JOIN guides g ON g.id=i.guide_id WHERE g.id=? AND g.status='published' AND (g.club_only=0 OR ?=1) ORDER BY i.is_cover DESC,i.sort_order,i.id LIMIT 1`,id,clubAccess?1:0);return ok({cover});}
      if(path==='/api/guides/detail'||path==='/api/guides/like'){
        const id=Number(body.id);const g=await first(`SELECT * FROM guides WHERE id=? AND ( ?=1 OR (status='published' AND (club_only=0 OR ?=1)))`,id,admin?1:0,clubAccess?1:0);if(!g)return fail('Гайд недоступен',404);
        if(path.endsWith('/like')){if(body.liked)await run('INSERT OR IGNORE INTO guide_likes(guide_id,user_id) VALUES(?,?)',id,me.id);else await run('DELETE FROM guide_likes WHERE guide_id=? AND user_id=?',id,me.id);return ok({});}
        if(g.status==='published')await run('INSERT OR IGNORE INTO guide_views(guide_id,user_id) VALUES(?,?)',id,me.id);
        return ok({guide:g,images:await all('SELECT id,mime_type,image_data,is_cover FROM guide_images WHERE guide_id=? ORDER BY is_cover DESC,sort_order,id',id),liked:!!await first('SELECT 1 FROM guide_likes WHERE guide_id=? AND user_id=?',id,me.id)});
      }
      if(path==='/api/admin/guides/save'){
        const title=clean(body.title,150),content=clean(body.content,20000),cat=Number(body.category_id)||null;
        if(!title||!content)return fail('Заполните название и текст');if(cat&&!await first('SELECT 1 FROM guide_categories WHERE id=?',cat))return fail('Категория не найдена');
        const args=[cat,title,clean(body.description,500),content,body.published?'published':'draft',body.club_only?1:0,body.pinned?1:0];let id=Number(body.id)||0;
        if(id)await run('UPDATE guides SET category_id=?,title=?,description=?,content=?,status=?,club_only=?,is_pinned=?,updated_at=CURRENT_TIMESTAMP WHERE id=?',...args,id);else{const r=await run('INSERT INTO guides(category_id,title,description,content,status,club_only,is_pinned,author_id) VALUES(?,?,?,?,?,?,?,?)',...args,me.id);id=r.meta.last_row_id;}return ok({id});
      }
      if(path==='/api/admin/guides/image'){const id=Number(body.id);const data=body.data;if(typeof data!=='string'||data.length>500000||!/^[A-Za-z0-9+/]+={0,2}$/.test(data)||!await first('SELECT 1 FROM guides WHERE id=?',id))return fail('Неверное изображение');if(Number((await first('SELECT COUNT(*) AS n FROM guide_images WHERE guide_id=?',id)).n)>=8)return fail('Максимум 8 фото');if(body.cover)await run('UPDATE guide_images SET is_cover=0 WHERE guide_id=?',id);await run("INSERT INTO guide_images(guide_id,mime_type,image_data,is_cover) VALUES(?,'image/jpeg',?,?)",id,data,body.cover?1:0);return ok({});}
      if(path==='/api/admin/guides/image-cover'){const id=Number(body.id);const im=await first('SELECT guide_id FROM guide_images WHERE id=?',id);if(!im)return fail('Фото не найдено');await db.batch([stmt('UPDATE guide_images SET is_cover=0 WHERE guide_id=?',im.guide_id),stmt('UPDATE guide_images SET is_cover=1 WHERE id=?',id)]);return ok({});}
      if(path==='/api/admin/guides/image-delete'){await run('DELETE FROM guide_images WHERE id=?',Number(body.id));return ok({});}
      if(path==='/api/admin/guides/delete'){const id=Number(body.id);await db.batch([stmt('DELETE FROM guide_images WHERE guide_id=?',id),stmt('DELETE FROM guide_likes WHERE guide_id=?',id),stmt('DELETE FROM guide_views WHERE guide_id=?',id),stmt('DELETE FROM guides WHERE id=?',id)]);return ok({});}
      if(path==='/api/admin/guide-categories/save'){const title=clean(body.title,100);if(!title)return fail('Введите название');if(body.id)await run('UPDATE guide_categories SET title=? WHERE id=?',title,Number(body.id));else await run('INSERT INTO guide_categories(title) VALUES(?)',title);return ok({});}
      if(path==='/api/admin/guide-categories/delete'){const id=Number(body.id);await db.batch([stmt('UPDATE guides SET category_id=NULL WHERE category_id=?',id),stmt('DELETE FROM guide_categories WHERE id=?',id)]);return ok({});}
      if (path === "/api/auth") {
        return ok({ user: me });
      }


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
          WHERE (?=1 OR (c.status='active' AND julianday(c.start_at)>julianday('now'))) ORDER BY c.start_at DESC`, me.id,admin && body.admin===true?1:0) });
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
        } else await run("INSERT INTO campfires(title,start_at,organizer,description,location) VALUES(?,?,?,?,?)",...args,args[2]);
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
        const members=await all(`SELECT u.id,u.game_nickname,u.first_name,r.response, EXISTS(SELECT 1 FROM campfire_attendance a WHERE a.campfire_id=? AND a.user_id=u.id) AS attended
          FROM users u LEFT JOIN campfire_responses r ON r.user_id=u.id AND r.campfire_id=?
          WHERE (r.response IS NOT NULL OR u.id=CAST((SELECT value FROM settings WHERE key='owner_user_id') AS INTEGER) OR (u.verification_status='approved' AND EXISTS (SELECT 1 FROM club_roster cr WHERE cr.active=1 AND cr.user_id=u.id AND cr.game_tag=u.game_tag COLLATE NOCASE))) ORDER BY u.game_nickname,u.id`,id,id);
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
        if(me.game_tag && me.verification_status==='approved')await awardsFor(me.game_tag);
        const friends = await all(`
          SELECT * FROM friends
          WHERE user_id = ? AND NOT EXISTS (SELECT 1 FROM hidden_players h WHERE h.kind='friend' AND h.player_id=friends.id) ORDER BY id
        `, me.id);

        return ok({
          user: me,
          friends,
          verification_contact: "Diawert",
          verification_photo: !!await first("SELECT 1 FROM web_verification_photos WHERE user_id=? AND game_tag=? COLLATE NOCASE AND game_nickname=?",me.id,me.game_tag,me.game_nickname)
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

        if(nick!==me.game_nickname||tag!==String(me.game_tag||'').toUpperCase())await run('DELETE FROM web_verification_photos WHERE user_id=? AND NOT (game_tag=? COLLATE NOCASE AND game_nickname=?)',me.id,tag,nick);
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

        if(existing){if(await first("SELECT 1 FROM hidden_players WHERE kind='friend' AND player_id=?",existing.id)){await db.batch([stmt("DELETE FROM hidden_players WHERE kind='friend' AND player_id=?",existing.id),stmt("UPDATE friends SET game_nickname=?,verification_status='pending' WHERE id=?",nick,existing.id)]);return ok({});}return fail("Друг уже добавлен");}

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
          SELECT * FROM parties WHERE ?=1 OR (status NOT IN ('completed','cancelled') AND julianday(start_at)>julianday('now'))
          ORDER BY start_at ASC
        `,(admin||moderator)&&body.admin===true?1:0);

        const bookings = await all(`
          SELECT b.id, b.party_id, b.game_nickname,
            b.status, b.confirmed_at, (SELECT a.status FROM party_attendance a WHERE a.booking_id=b.id) AS attendance,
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
          bookings:bookings.filter(b=>parties.some(p=>p.id===b.party_id)),
          blockedPlayers:blockedPlayers.filter(b=>parties.some(p=>p.id===b.party_id))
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
            WHERE id = ? AND user_id = ? AND NOT EXISTS (SELECT 1 FROM hidden_players h WHERE h.kind='friend' AND h.player_id=friends.id)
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
          SELECT p.*,COALESCE(s.club_only,0) AS club_only,COALESCE(s.anonymous,1) AS anonymous FROM polls p LEFT JOIN poll_settings s ON s.poll_id=p.id WHERE ?=1 OR (p.status='open' AND (COALESCE(s.club_only,0)=0 OR ?=1)) ORDER BY p.id DESC
        `,admin && body.admin===true?1:0,clubAccess?1:0);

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

        const ids=new Set(polls.map(p=>p.id)); return ok({ polls, options:options.filter(o=>ids.has(o.poll_id)), myVotes:myVotes.filter(v=>ids.has(v.poll_id)) });
      }

      if (path === "/api/polls/vote") {
        const result = await run(`
          INSERT INTO poll_votes
            (poll_id, option_id, user_id)
          SELECT p.id, o.id, ?
          FROM polls p
          JOIN poll_options o ON o.poll_id = p.id
          WHERE p.id = ? AND o.id = ?
            AND p.status = 'open' AND (?=1 OR NOT EXISTS (SELECT 1 FROM poll_settings s WHERE s.poll_id=p.id AND s.club_only=1))
          ON CONFLICT(poll_id, user_id) DO NOTHING
        `, me.id, Number(body.poll_id),
           Number(body.option_id),clubAccess?1:0);

        if (!result.meta.changes) {
          return fail("Опрос закрыт или вы уже голосовали");
        }

        return ok({});
      }

      // УЧАСТНИКИ

      if (path === "/api/members") {
        return ok({
          members: await all(`
            SELECT id, game_nickname, CASE WHEN id=CAST((SELECT value FROM settings WHERE key='owner_user_id') AS INTEGER) OR EXISTS(SELECT 1 FROM club_roster c WHERE c.active=1 AND c.user_id=users.id AND c.game_tag=users.game_tag COLLATE NOCASE) THEN 1 ELSE 0 END AS club_member,
              verification_status
            FROM users
            WHERE game_nickname IS NOT NULL
              AND verification_status = 'approved' AND NOT EXISTS (SELECT 1 FROM hidden_players h WHERE h.kind='user' AND h.player_id=users.id)
            ORDER BY game_nickname
          `)
        });
      }

      // МОЙ КЛУБ

      if (path === "/api/club") {
        if (!clubAccess) {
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
          WHERE (u.id=CAST((SELECT value FROM settings WHERE key='owner_user_id') AS INTEGER) OR (u.verification_status='approved' AND EXISTS (SELECT 1 FROM club_roster cr WHERE cr.active=1 AND cr.user_id=u.id AND cr.game_tag=u.game_tag COLLATE NOCASE)))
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
            SELECT u.*, CASE WHEN CAST(u.telegram_id AS TEXT) LIKE 'web:%' THEN 1 ELSE 0 END AS browser_only, EXISTS(SELECT 1 FROM web_verification_photos vp WHERE vp.user_id=u.id AND vp.game_tag=u.game_tag COLLATE NOCASE AND vp.game_nickname=u.game_nickname) AS has_verification_photo, CASE WHEN u.id = ? THEN 1 ELSE 0 END AS is_owner, CASE WHEN u.id=CAST((SELECT value FROM settings WHERE key='owner_user_id') AS INTEGER) OR (u.verification_status='approved' AND EXISTS (SELECT 1 FROM club_roster cr WHERE cr.active=1 AND cr.user_id=u.id AND cr.game_tag=u.game_tag COLLATE NOCASE)) THEN 1 ELSE 0 END AS roster_member FROM users u WHERE NOT EXISTS (SELECT 1 FROM hidden_players h WHERE h.kind='user' AND h.player_id=u.id) ORDER BY id DESC
          `, Number(ownerSetting?.value || 0)),
          blocked: owner ? await all(`SELECT u.id,u.game_nickname,u.game_tag,u.first_name,u.telegram_username,CASE WHEN CAST(u.telegram_id AS TEXT) LIKE 'web:%' THEN 1 ELSE 0 END AS browser_only FROM users u JOIN hidden_players h ON h.kind='user' AND h.player_id=u.id WHERE CAST(u.telegram_id AS TEXT) NOT LIKE 'deleted:%' AND u.id<>? ORDER BY u.id DESC`,Number(ownerSetting?.value||0)) : [],
          friends: await all(`
            SELECT f.*, u.telegram_username
            FROM friends f
            JOIN users u ON u.id = f.user_id
            WHERE NOT EXISTS (SELECT 1 FROM hidden_players h WHERE h.kind='friend' AND h.player_id=f.id) ORDER BY f.id DESC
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
        if(await first('SELECT 1 FROM hidden_players WHERE kind=? AND player_id=?',table==='users'?'user':'friend',player.id))return fail('Сначала восстановите доступ игрока',403);
        if(table==="users" && String(player.id)===String(ownerSetting?.value) && status!=="approved")return fail("Верификация владельца защищена",403);
        if(table==="users" && (String(player.id)===String(ownerSetting?.value)||["admin","moderator"].includes(player.role)) && !owner)return fail("Нет доступа",403);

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

        if(table==='users' && status==='approved'){await run('DELETE FROM web_verification_photos WHERE user_id=?',player.id);await syncRoster(player.id);}
        else if(table==='users')await run('UPDATE users SET club_member=0 WHERE id=?',player.id);
        await log('verify', {id:body.id||body.party_id||body.user_id||body.poll_id||null});
        return ok({});
      }

      if (path === "/api/admin/club-member") {
        if(String(body.user_id)===String(ownerSetting?.value) && (body.club_member !== true || !owner))return fail("Нельзя исключить владельца клуба",403);
        const u=await first('SELECT * FROM users WHERE id=?',Number(body.user_id));
        if(!u || !u.game_tag || !u.game_nickname)return fail('Игрок должен заполнить профиль');
        if(body.club_member===true){
          const existing=await first('SELECT * FROM club_roster WHERE game_tag=? COLLATE NOCASE',u.game_tag);
          if(existing?.user_id && existing.user_id!==u.id)return fail('Тег уже привязан');
          await run(`INSERT INTO club_roster(game_nickname,game_tag,user_id,active) VALUES(?,?,?,1) ON CONFLICT(game_tag) DO UPDATE SET created_at=CASE WHEN active=0 THEN CURRENT_TIMESTAMP ELSE created_at END,active=1,game_nickname=excluded.game_nickname,user_id=excluded.user_id`,u.game_nickname,u.game_tag,u.id);
        }else {await awardsFor(u.game_tag);await run('UPDATE club_roster SET active=0 WHERE user_id=? OR game_tag=? COLLATE NOCASE',u.id,u.game_tag);}
        await run('UPDATE users SET club_member=? WHERE id=?',body.club_member===true?1:0,u.id);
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
            capacity, description, rules, location, status
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'open')
        `, title, date.toISOString(),
           clean(body.organizer,150)||me.game_nickname||me.first_name||"Организатор", reward, capacity,
           clean(body.description, 4000),
           partyRules,clean(body.organizer,150)||me.game_nickname||me.first_name||"Организатор");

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
          `, JSON.stringify(options)),
          stmt(`INSERT INTO poll_settings(poll_id,club_only,anonymous) VALUES((SELECT MAX(id) FROM polls),?,?)`,body.club_only===true?1:0,body.anonymous===false?0:1)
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
          WHERE id = ? AND (id=CAST((SELECT value FROM settings WHERE key='owner_user_id') AS INTEGER) OR (verification_status='approved' AND EXISTS (SELECT 1 FROM club_roster cr WHERE cr.active=1 AND cr.user_id=users.id AND cr.game_tag=users.game_tag COLLATE NOCASE)))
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
