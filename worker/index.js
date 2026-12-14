// RAM FOR ENGLISH - password reset by email code.
// Bindings: KV namespace CODES; secrets SA_KEY (Firebase service account JSON), BREVO_KEY; var SENDER (verified Brevo sender email).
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
  const html = `<!doctype html><html><body style="margin:0;padding:0;background:#EEF1F6"><table role="presentation" width="100%" cellpadding="0" cellspacing="0" bgcolor="#EEF1F6" style="background:#EEF1F6;padding:28px 12px"><tr><td align="center"><table role="presentation" width="100%" cellpadding="0" cellspacing="0" bgcolor="#FFFFFF" style="max-width:480px;background:#FFFFFF;border:1px solid #DDE3EE;border-radius:12px;overflow:hidden"><tr><td align="center" bgcolor="#0B1F3A" style="background:#0B1F3A;padding:26px 24px"><div style="font:700 26px ${en};letter-spacing:6px;color:#FFFFFF">RAM</div><div style="font:700 11px ${en};letter-spacing:5px;color:#E0A21B;margin-top:6px">FOR ENGLISH</div></td></tr><tr><td dir="rtl" style="padding:32px 32px 0;text-align:right"><div style="font:700 22px ${ar};color:#0B1F3A">أهلاً بك${n ? "، " + n : ""}</div><div style="font:15px/1.9 ${ar};color:#46536B;margin-top:10px">تم إنشاء حسابك بنجاح. يُحفظ تقدّمك تلقائياً في حسابك، وتقدر تكمل من أي جهاز بنفس البريد وكلمة المرور.</div></td></tr><tr><td style="padding:28px 32px 0"><div style="height:1px;background:#E3E8F1"></div></td></tr><tr><td dir="ltr" style="padding:28px 32px 0;text-align:left"><div style="font:700 22px ${en};color:#0B1F3A">Welcome${n ? ", " + n : ""}</div><div style="font:15px/1.7 ${en};color:#46536B;margin-top:10px">Your account has been created. Your progress is saved automatically, so you can continue on any device with the same email and password.</div></td></tr><tr><td align="center" style="padding:32px 32px 36px"><a href="${ORIGIN}" style="display:inline-block;background:#0B1F3A;color:#FFFFFF;text-decoration:none;font:700 15px ${ar};padding:14px 36px;border-radius:8px">فتح التطبيق &nbsp;|&nbsp; Open the app</a></td></tr><tr><td align="center" bgcolor="#F6F8FB" style="background:#F6F8FB;border-top:1px solid #E3E8F1;padding:18px 32px;font:12px/1.7 ${en};color:#8892A6">ramforenglish.web.app</td></tr></table></td></tr></table></body></html>`;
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

export default {
  async fetch(req, env) {
    if (req.method === "OPTIONS") return new Response(null, { status: 204, headers: cors });
    if (req.method !== "POST") return reply({ error: "METHOD" }, 405);
    const path = new URL(req.url).pathname;
    let b;
    try { b = await req.json(); } catch { return reply({ error: "BAD_REQUEST" }, 400); }
    if (path === "/welcome") return welcome(env, b);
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
