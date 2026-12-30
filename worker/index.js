// RAM FOR ENGLISH - password reset by email code.
// Bindings: KV namespace CODES (also holds the push signing key); secrets SA_KEY (Firebase service account JSON), BREVO_KEY; var SENDER (verified Brevo sender email).
const PROJECT = "cv-creator-d1fd7";
const ORIGIN = "https://ramforenglish.web.app";
const SENDER_NAME = "RAM FOR ENGLISH";
const TTL = 600, RESEND_WAIT = 60, MAX_TRIES = 5;

const enc = new TextEncoder();
const b64u = (x) => {
  const s = typeof x === "string" ? btoa(unescape(encodeURIComponent(x))) : btoa(String.fromCharCode(...new Uint8Array(x)));
  return s.replace(/=/g, "").replace(/\+/g, "-").replace(/\//g, "_");
};
const hex = (buf) => [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");
const sha = async (s) => hex(await crypto.subtle.digest("SHA-256", enc.encode(s)));
const cors = { "Access-Control-Allow-Origin": ORIGIN, "Access-Control-Allow-Headers": "content-type", "Access-Control-Allow-Methods": "POST, OPTIONS", Vary: "Origin" };
const reply = (obj, status = 200) => new Response(JSON.stringify(obj), { status, headers: { ...cors, "Content-Type": "application/json" } });

async function adminToken(env) {
  const sa = JSON.parse(env.SA_KEY);
  const now = Math.floor(Date.now() / 1000);
  const head = b64u(JSON.stringify({ alg: "RS256", typ: "JWT" }));
  const body = b64u(JSON.stringify({ iss: sa.client_email, scope: "https://www.googleapis.com/auth/cloud-platform", aud: "https://oauth2.googleapis.com/token", iat: now, exp: now + 3600 }));
  const der = Uint8Array.from(atob(sa.private_key.replace(/-----[^-]+-----|\s/g, "")), (c) => c.charCodeAt(0));
  const key = await crypto.subtle.importKey("pkcs8", der, { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["sign"]);
  const sig = await crypto.subtle.sign("RSASSA-PKCS1-v1_5", key, enc.encode(head + "." + body));
  const r = await fetch("https://oauth2.googleapis.com/token", {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: "grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer&assertion=" + head + "." + body + "." + b64u(sig),
  });
  const j = await r.json();
  if (!r.ok) throw new Error("token");
  return j.access_token;
}

async function findUid(tok, email) {
  const r = await fetch(`https://identitytoolkit.googleapis.com/v1/projects/${PROJECT}/accounts:lookup`, {
    method: "POST",
    headers: { Authorization: "Bearer " + tok, "Content-Type": "application/json" },
    body: JSON.stringify({ email: [email] }),
  });
  const j = await r.json();
  return r.ok && j.users && j.users[0] ? j.users[0].localId : null;
}

async function sendMail(env, email, code) {
  const digits = String(code).split("").map((d) => `<td style="width:44px;height:56px;background:#F1F4F9;border:1px solid #D5DCE8;border-radius:8px;text-align:center;font:700 28px Arial,Helvetica,sans-serif;color:#0B1F3A">${d}</td><td style="width:6px"></td>`).join("");
  const html = `<!doctype html><html dir="rtl" lang="ar"><body style="margin:0;padding:0;background:#EEF1F6"><table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="background:#EEF1F6;padding:32px 12px"><tr><td align="center"><table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="max-width:460px;background:#FFFFFF;border:1px solid #DDE3EE;border-radius:12px"><tr><td style="padding:28px 32px 8px;text-align:right;font:700 15px Arial,Helvetica,sans-serif;letter-spacing:2px;color:#0B1F3A;direction:ltr">RAM FOR ENGLISH</td></tr><tr><td style="padding:0 32px"><div style="height:1px;background:#E3E8F1"></div></td></tr><tr><td style="padding:24px 32px 0;text-align:right;direction:rtl;font:700 20px Tahoma,Arial,sans-serif;color:#0B1F3A">إعادة تعيين كلمة المرور</td></tr><tr><td style="padding:10px 32px 0;text-align:right;direction:rtl;font:15px/1.8 Tahoma,Arial,sans-serif;color:#46536B">أدخل الرمز التالي في التطبيق لتعيين كلمة مرور جديدة.</td></tr><tr><td align="center" style="padding:24px 32px 8px"><table role="presentation" cellpadding="0" cellspacing="0" dir="ltr"><tr>${digits}</tr></table></td></tr><tr><td style="padding:16px 32px 28px;text-align:right;direction:rtl;font:13px/1.8 Tahoma,Arial,sans-serif;color:#7A869B">الرمز صالح لمدة 10 دقائق. إذا لم تطلب هذا الرمز فتجاهل الرسالة، ولن يتغير شيء في حسابك.</td></tr></table></td></tr></table></body></html>`;
  const r = await fetch("https://api.brevo.com/v3/smtp/email", {
    method: "POST",
    headers: { "api-key": env.BREVO_KEY, "Content-Type": "application/json", accept: "application/json" },
    body: JSON.stringify({ sender: { name: SENDER_NAME, email: env.SENDER }, to: [{ email }], subject: "رمز إعادة تعيين كلمة المرور", htmlContent: html, textContent: `رمز إعادة تعيين كلمة المرور في RAM FOR ENGLISH: ${code}\nالرمز صالح لمدة 10 دقائق.` }),
  });
  if (!r.ok) throw new Error("mail");
}

const esc = (x) => String(x).replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" })[c]);
async function sendWelcome(env, email, name) {
  const n = /\p{L}/u.test(name) ? esc(name).slice(0, 60) : "", ar = "Tahoma,Arial,sans-serif", en = "Arial,Helvetica,sans-serif";
  const AR = [["اختبار تحديد المستوى", "اعرف مستواك الحقيقي وابدأ من النقطة المناسبة لك."], ["دروس وقواعد بالفيديو", "قواعد اللغة مشروحة خطوة بخطوة مع أمثلة واضحة."], ["كلمات وجمل يومية", "مفردات بمعانيها وتعريفها وأمثلة، وجمل تستخدمها في حياتك اليومية."], ["تقدّم محفوظ", "نقاطك وأيامك المتتالية ودروسك المكتملة تبقى في حسابك."]];
  const EN = [["Placement test", "Find your real level and start from the right place."], ["Lessons and grammar videos", "Grammar explained step by step with clear examples."], ["Daily words and phrases", "Vocabulary with meanings, definitions and examples, plus phrases you can use every day."], ["Saved progress", "Your points, streak and completed lessons stay in your account."]];
  const list = (items, f, d, al) => items.map((x) => `<tr><td dir="${d}" style="padding:14px 0;border-top:1px solid #E7ECF3;text-align:${al}"><div style="font:700 15px ${f};color:#0B1F3A">${x[0]}</div><div style="font:14px/1.8 ${f};color:#5A667C;margin-top:3px">${x[1]}</div></td></tr>`).join("");
  const html = `<!doctype html><html><body style="margin:0;padding:0;background:#EEF1F6"><table role="presentation" width="100%" cellpadding="0" cellspacing="0" bgcolor="#EEF1F6" style="background:#EEF1F6;padding:28px 12px"><tr><td align="center"><table role="presentation" width="100%" cellpadding="0" cellspacing="0" bgcolor="#FFFFFF" style="max-width:520px;background:#FFFFFF;border:1px solid #DDE3EE;border-radius:12px;overflow:hidden"><tr><td align="center" bgcolor="#0B1F3A" style="background:#0B1F3A;padding:34px 24px 30px"><div style="font:700 28px ${en};letter-spacing:7px;color:#FFFFFF">RAM</div><div style="font:700 11px ${en};letter-spacing:6px;color:#E0A21B;margin-top:7px">FOR ENGLISH</div></td></tr><tr><td dir="rtl" style="padding:36px 36px 0;text-align:right"><div style="font:700 24px ${ar};color:#0B1F3A">أهلاً بك${n ? "، " + n : ""}</div><div style="font:15px/2 ${ar};color:#46536B;margin-top:12px">يسعدنا انضمامك إلى RAM FOR ENGLISH. حسابك جاهز الآن، وتقدر تتعلم الإنجليزية بالخطوات اللي تناسبك، وتكمل من أي جهاز بنفس البريد وكلمة المرور.</div><div style="font:700 13px ${ar};color:#A87408;margin-top:26px;margin-bottom:4px">ما الذي ينتظرك</div></td></tr><tr><td dir="rtl" style="padding:0 36px"><table role="presentation" width="100%" cellpadding="0" cellspacing="0">${list(AR, ar, "rtl", "right")}</table></td></tr><tr><td style="padding:22px 36px 0"><div style="height:1px;background:#C9D2E0"></div></td></tr><tr><td dir="ltr" style="padding:32px 36px 0;text-align:left"><div style="font:700 24px ${en};color:#0B1F3A">Welcome${n ? ", " + n : ""}</div><div style="font:15px/1.8 ${en};color:#46536B;margin-top:12px">We are glad to have you at RAM FOR ENGLISH. Your account is ready, so you can learn English at your own pace and continue on any device with the same email and password.</div><div style="font:700 13px ${en};letter-spacing:1px;color:#A87408;margin-top:26px;margin-bottom:4px">WHAT AWAITS YOU</div></td></tr><tr><td dir="ltr" style="padding:0 36px"><table role="presentation" width="100%" cellpadding="0" cellspacing="0">${list(EN, en, "ltr", "left")}</table></td></tr><tr><td align="center" style="padding:30px 36px 8px"><a href="${ORIGIN}" style="display:inline-block;background:#0B1F3A;color:#FFFFFF;text-decoration:none;font:700 16px ${ar};padding:15px 44px;border-radius:8px">ابدأ التعلّم &nbsp;|&nbsp; Start learning</a></td></tr><tr><td align="center" dir="rtl" style="padding:14px 36px 34px;font:13px/1.8 ${ar};color:#7A869B">10 دقائق في اليوم تصنع فرقاً كبيراً.<br><span style="font-family:${en}">Ten minutes a day makes a real difference.</span></td></tr><tr><td align="center" dir="rtl" bgcolor="#F6F8FB" style="background:#F6F8FB;border-top:1px solid #E3E8F1;padding:20px 36px;font:12px/1.8 ${ar};color:#8892A6">إذا لم تنشئ هذا الحساب فتجاهل هذه الرسالة.<br><span style="font-family:${en}">If you did not create this account, you can ignore this email.</span><br><span style="font-family:${en};color:#5A667C">ramforenglish.web.app</span></td></tr></table></td></tr></table></body></html>`;
  const r = await fetch("https://api.brevo.com/v3/smtp/email", { method: "POST", headers: { "api-key": env.BREVO_KEY, "Content-Type": "application/json", accept: "application/json" }, body: JSON.stringify({ sender: { name: SENDER_NAME, email: env.SENDER }, to: [{ email }], subject: "مرحباً بك في RAM FOR ENGLISH | Welcome", htmlContent: html }) });
  if (!r.ok) throw new Error("mail");
}
async function welcome(env, b) {
  try {
    const idt = String(b.idToken || "");
    if (idt.length < 100 || idt.length > 4000) return reply({ error: "BAD_REQUEST" }, 400);
    const tok = await adminToken(env);
    const r = await fetch(`https://identitytoolkit.googleapis.com/v1/projects/${PROJECT}/accounts:lookup`, { method: "POST", headers: { Authorization: "Bearer " + tok, "Content-Type": "application/json" }, body: JSON.stringify({ idToken: idt }) });
    const j = await r.json(), u = r.ok && j.users && j.users[0];
    if (!u || !u.email) return reply({ error: "UNAUTHORIZED" }, 401);
    const email = u.email.toLowerCase();
    if (await env.CODES.get("g:" + email)) return reply({ ok: true });
    await env.CODES.put("g:" + email, "1");
    await sendWelcome(env, email, u.displayName || "");
    return reply({ ok: true });
  } catch (e) { return reply({ error: "FAILED" }, 502); }
}

// Web Push (RFC 8291 aes128gcm + RFC 8292 VAPID) with WebCrypto only.
const te = enc;
const u8 = (b) => new Uint8Array(b);
const b64uEnc = (buf) => {
  let s = "";
  for (const c of u8(buf)) s += String.fromCharCode(c);
  return btoa(s).replace(/=+$/, "").replace(/\+/g, "-").replace(/\//g, "_");
};
const b64uDec = (s) => {
  s = s.replace(/-/g, "+").replace(/_/g, "/");
  while (s.length % 4) s += "=";
  const bin = atob(s);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
};
const cat = (...a) => {
  const out = new Uint8Array(a.reduce((n, x) => n + x.length, 0));
  let o = 0;
  for (const x of a) { out.set(x, o); o += x.length; }
  return out;
};
async function hkdf(salt, ikm, info, len) {
  const k = await crypto.subtle.importKey("raw", ikm, "HKDF", false, ["deriveBits"]);
  return u8(await crypto.subtle.deriveBits({ name: "HKDF", hash: "SHA-256", salt, info }, k, len * 8));
}

async function encrypt(payload, p256dh, auth) {
  const uaPub = b64uDec(p256dh), authS = b64uDec(auth);
  const as = await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]);
  const asPub = u8(await crypto.subtle.exportKey("raw", as.publicKey));
  const uaKey = await crypto.subtle.importKey("raw", uaPub, { name: "ECDH", namedCurve: "P-256" }, false, []);
  const ecdh = u8(await crypto.subtle.deriveBits({ name: "ECDH", public: uaKey }, as.privateKey, 256));
  const ikm = await hkdf(authS, ecdh, cat(te.encode("WebPush: info\0"), uaPub, asPub), 32);
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const cek = await hkdf(salt, ikm, te.encode("Content-Encoding: aes128gcm\0"), 16);
  const nonce = await hkdf(salt, ikm, te.encode("Content-Encoding: nonce\0"), 12);
  const key = await crypto.subtle.importKey("raw", cek, "AES-GCM", false, ["encrypt"]);
  const ct = u8(await crypto.subtle.encrypt({ name: "AES-GCM", iv: nonce }, key, cat(te.encode(payload), new Uint8Array([2]))));
  const head = new Uint8Array(21);
  head.set(salt, 0);
  new DataView(head.buffer).setUint32(16, 4096);
  head[20] = 65;
  return cat(head, asPub, ct);
}

const jwtCache = new Map();
async function vapidAuth(endpoint, jwk, pub, subject) {
  const aud = new URL(endpoint).origin;
  const c = jwtCache.get(aud);
  if (c && c.exp - 600 > Date.now() / 1000) return c.h;
  const exp = Math.floor(Date.now() / 1000) + 12 * 3600;
  const enc = (o) => b64uEnc(te.encode(JSON.stringify(o)));
  const unsigned = enc({ typ: "JWT", alg: "ES256" }) + "." + enc({ aud, exp, sub: subject });
  const k = await crypto.subtle.importKey("jwk", jwk, { name: "ECDSA", namedCurve: "P-256" }, false, ["sign"]);
  const sig = await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, k, te.encode(unsigned));
  const h = `vapid t=${unsigned}.${b64uEnc(sig)}, k=${pub}`;
  jwtCache.set(aud, { h, exp });
  return h;
}

async function sendPush(sub, data, { jwk, pub, subject }) {
  const body = await encrypt(JSON.stringify(data), sub.p, sub.a);
  const r = await fetch(sub.e, {
    method: "POST",
    headers: {
      Authorization: await vapidAuth(sub.e, jwk, pub, subject),
      TTL: "86400",
      Urgency: "high",
      "Content-Encoding": "aes128gcm",
      "Content-Type": "application/octet-stream",
    },
    body,
  });
  return r.status;
}

/* ---------- Admin broadcast notification ---------- */
const FB_KEY = "AIzaSyDQgvcZq6rnN_Abq3lqOmKE9HOdz3_SXOI";
async function vapidKeys(env) {
  const got = await env.CODES.get("push:vapid");
  if (got) return JSON.parse(got);
  const k = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
  const v = { jwk: await crypto.subtle.exportKey("jwk", k.privateKey), pub: b64uEnc(await crypto.subtle.exportKey("raw", k.publicKey)) };
  await env.CODES.put("push:vapid", JSON.stringify(v));
  return v;
}
const FSB = `https://firestore.googleapis.com/v1/projects/${PROJECT}/databases/(default)/documents`;

async function broadcast(env, b) {
  const cut = (x, n) => String(x || "").trim().slice(0, n);
  let mAr = { title: cut(b.title, 80), body: cut(b.body, 240), url: "/" }, mEn = { title: cut(b.title_en, 80), body: cut(b.body_en, 240), url: "/" };
  const okAr = mAr.title && mAr.body, okEn = mEn.title && mEn.body;
  if (!okAr && !okEn) return reply({ error: "EMPTY" }, 400);
  if (!okAr) mAr = mEn;
  if (!okEn) mEn = mAr;
  const lr = await fetch("https://identitytoolkit.googleapis.com/v1/accounts:lookup?key=" + FB_KEY, {
    method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ idToken: String(b.idToken || "") }),
  });
  const lj = await lr.json().catch(() => ({}));
  const uid = lr.ok && lj.users && lj.users[0] && lj.users[0].localId;
  if (!uid) return reply({ error: "AUTH" }, 401);
  const H = { Authorization: "Bearer " + (await adminToken(env)) };
  const ar = await fetch(`${FSB}/admins/${uid}`, { headers: H });
  if (!ar.ok) return reply({ error: "FORBIDDEN" }, 403);
  const subs = new Map();
  let pt = "";
  do {
    const r = await fetch(`${FSB}/users?pageSize=300&mask.fieldPaths=pushsubs${pt ? "&pageToken=" + encodeURIComponent(pt) : ""}`, { headers: H });
    const j = await r.json().catch(() => ({}));
    for (const d of j.documents || []) {
      let arr = [];
      try { arr = JSON.parse((d.fields && d.fields.pushsubs && d.fields.pushsubs.stringValue) || "[]"); } catch {}
      for (const x of arr) if (x && x.e && x.p && x.a && /^https:\/\//.test(x.e)) subs.set(x.e, x);
    }
    pt = j.nextPageToken || "";
  } while (pt);
  const gone = new Set(JSON.parse((await env.CODES.get("push:gone")) || "[]"));
  const list = [...subs.values()].filter((x) => !gone.has(x.e)).slice(0, 40);
  const vk = await vapidKeys(env);
  const vap = { jwk: vk.jwk, pub: vk.pub, subject: "mailto:" + env.SENDER };
  let sent = 0, failed = 0;
  const res = await Promise.all(list.map((x) => sendPush(x, x.l === "en" ? mEn : mAr, vap).catch(() => 0)));
  res.forEach((st, i) => {
    if (st >= 200 && st < 300) sent++;
    else { failed++; if (st === 404 || st === 410) gone.add(list[i].e); }
  });
  await env.CODES.put("push:gone", JSON.stringify([...gone].slice(-2000)));
  return reply({ ok: true, sent, failed, total: list.length });
}

/* ---------- Chat message notifications ---------- */
async function userSubs(H, uid) {
  const r = await fetch(`${FSB}/users/${uid}?mask.fieldPaths=pushsubs&mask.fieldPaths=name`, { headers: H });
  if (!r.ok) return { subs: [], name: "" };
  const j = await r.json().catch(() => ({}));
  const f = j.fields || {};
  let subs = [];
  try { subs = JSON.parse((f.pushsubs && f.pushsubs.stringValue) || "[]"); } catch {}
  return { subs: subs.filter((x) => x && x.e && x.p && x.a && /^https:\/\//.test(x.e)), name: (f.name && f.name.stringValue) || "" };
}
async function notify(env, b) {
  const text = String(b.text || "").trim().slice(0, 140);
  if (!text) return reply({ error: "EMPTY" }, 400);
  const lr = await fetch("https://identitytoolkit.googleapis.com/v1/accounts:lookup?key=" + FB_KEY, {
    method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ idToken: String(b.idToken || "") }),
  });
  const lj = await lr.json().catch(() => ({}));
  const uid = lr.ok && lj.users && lj.users[0] && lj.users[0].localId;
  if (!uid) return reply({ error: "AUTH" }, 401);
  // Users are limited to one alert a minute; admin replies always ring.
  if (b.to !== "user") {
    const rk = "n:" + uid;
    if (await env.CODES.get(rk)) return reply({ ok: true, skipped: true });
    await env.CODES.put(rk, "1", { expirationTtl: 60 });
  }
  const H = { Authorization: "Bearer " + (await adminToken(env)) };
  let targets = [], msg;
  if (b.to === "user") {
    const ar = await fetch(`${FSB}/admins/${uid}`, { headers: H });
    if (!ar.ok) return reply({ error: "FORBIDDEN" }, 403);
    const to = String(b.uid || "");
    if (!/^[A-Za-z0-9]{6,64}$/.test(to)) return reply({ error: "BAD_REQUEST" }, 400);
    targets = (await userSubs(H, to)).subs;
    msg = (l) => (l === "en" ? { title: "New reply from RAM FOR ENGLISH", body: text, url: "/#chat" } : { title: "رد جديد من RAM FOR ENGLISH", body: text, url: "/#chat" });
  } else {
    const me = await userSubs(H, uid);
    const lr2 = await fetch(`${FSB}/admins?pageSize=20&mask.fieldPaths=x`, { headers: H });
    const aj = await lr2.json().catch(() => ({}));
    for (const d of aj.documents || []) targets.push(...(await userSubs(H, d.name.split("/").pop())).subs);
    const who = me.name || "مستخدم";
    msg = () => ({ title: "رسالة من " + who, body: text, url: "/#inbox" });
  }
  const vk = await vapidKeys(env);
  const vap = { jwk: vk.jwk, pub: vk.pub, subject: "mailto:" + env.SENDER };
  const res = await Promise.all(targets.slice(0, 20).map((x) => sendPush(x, msg(x.l), vap).catch(() => 0)));
  return reply({ ok: true, sent: res.filter((s) => s >= 200 && s < 300).length });
}

export default {
  async fetch(req, env) {
    if (req.method === "OPTIONS") return new Response(null, { status: 204, headers: cors });
    if (req.method !== "POST") return reply({ error: "METHOD" }, 405);
    const path = new URL(req.url).pathname;
    let b;
    try { b = await req.json(); } catch { return reply({ error: "BAD_REQUEST" }, 400); }
    if (path === "/welcome") return welcome(env, b);
    if (path === "/pushkey") { try { return reply({ pub: (await vapidKeys(env)).pub }); } catch (e) { return reply({ error: "FAILED" }, 502); } }
    if (path === "/notify") { try { return await notify(env, b); } catch (e) { return reply({ error: "FAILED" }, 502); } }
    if (path === "/push") { try { return await broadcast(env, b); } catch (e) { return reply({ error: "FAILED" }, 502); } }
    const email = String(b.email || "").trim().toLowerCase();
    if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email) || email.length > 200) return reply({ error: "INVALID_EMAIL" }, 400);
    const ck = "c:" + email, wk = "w:" + email;

    try {
      if (path === "/request") {
        if (await env.CODES.get(wk)) return reply({ error: "WAIT" }, 429);
        await env.CODES.put(wk, "1", { expirationTtl: RESEND_WAIT });
        const tok = await adminToken(env);
        if (await findUid(tok, email)) {
          const n = new Uint32Array(1); crypto.getRandomValues(n);
          const code = String(n[0] % 1000000).padStart(6, "0");
          await env.CODES.put(ck, JSON.stringify({ h: await sha(code + ":" + email), t: 0 }), { expirationTtl: TTL });
          await sendMail(env, email, code);
        }
        return reply({ ok: true });
      }
      if (path === "/reset") {
        const code = String(b.code || "").trim(), pass = String(b.password || "");
        if (!/^\d{6}$/.test(code)) return reply({ error: "INVALID_CODE" }, 400);
        if (pass.length < 6 || pass.length > 128) return reply({ error: "WEAK_PASSWORD" }, 400);
        const rec = JSON.parse((await env.CODES.get(ck)) || "null");
        if (!rec || rec.t >= MAX_TRIES) return reply({ error: "INVALID_CODE" }, 400);
        if (rec.h !== (await sha(code + ":" + email))) {
          rec.t++;
          await env.CODES.put(ck, JSON.stringify(rec), { expirationTtl: TTL });
          return reply({ error: "INVALID_CODE" }, 400);
        }
        const tok = await adminToken(env);
        const uid = await findUid(tok, email);
        if (!uid) return reply({ error: "INVALID_CODE" }, 400);
        const r = await fetch(`https://identitytoolkit.googleapis.com/v1/projects/${PROJECT}/accounts:update`, {
          method: "POST",
          headers: { Authorization: "Bearer " + tok, "Content-Type": "application/json" },
          body: JSON.stringify({ localId: uid, password: pass }),
        });
        if (!r.ok) return reply({ error: "FAILED" }, 502);
        await env.CODES.delete(ck);
        return reply({ ok: true });
      }
      return reply({ error: "NOT_FOUND" }, 404);
    } catch (e) {
      return reply({ error: "FAILED" }, 502);
    }
  },
};
