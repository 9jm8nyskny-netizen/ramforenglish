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
  const html = `<div dir="rtl" style="font-family:Tahoma,Arial,sans-serif;text-align:right;color:#0B1F3A"><p>مرحباً،</p><p>رمز إعادة تعيين كلمة المرور في RAM FOR ENGLISH:</p><p style="font-size:30px;letter-spacing:6px;font-weight:700;direction:ltr;text-align:right">${code}</p><p>الرمز صالح لمدة 10 دقائق. إذا لم تطلبه فتجاهل هذه الرسالة.</p></div>`;
  const r = await fetch("https://api.brevo.com/v3/smtp/email", {
    method: "POST",
    headers: { "api-key": env.BREVO_KEY, "Content-Type": "application/json", accept: "application/json" },
    body: JSON.stringify({ sender: { name: SENDER_NAME, email: env.SENDER }, to: [{ email }], subject: "رمز إعادة تعيين كلمة المرور", htmlContent: html }),
  });
  if (!r.ok) throw new Error("mail");
}

export default {
  async fetch(req, env) {
    if (req.method === "OPTIONS") return new Response(null, { status: 204, headers: cors });
    if (req.method !== "POST") return reply({ error: "METHOD" }, 405);
    const path = new URL(req.url).pathname;
    let b;
    try { b = await req.json(); } catch { return reply({ error: "BAD_REQUEST" }, 400); }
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
