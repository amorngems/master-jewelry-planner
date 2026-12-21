// Supabase Edge Function "push": sends Web Push reminders to staff phones.
// Deploy with "Verify JWT" turned OFF. Routes:
//   GET  ?key=1   -> the public push key the app needs to subscribe (made on first call, kept in Vault)
//   POST ?run=1   -> called by pg_cron every 5 minutes with header x-cron-key; sends due reminders
//   POST ?test=1  -> called by a signed-in user (Authorization: Bearer <their token>); sends a test to their own devices
//   POST ?testall=1 -> admins only; sends a test to every device of every approved user
const SB = Deno.env.get("SUPABASE_URL") || "https://eepkenjapxtmtcriqkpe.supabase.co";
const APP = "https://amorngems.github.io/master-jewelry-planner/";
const PUB = "sb_publishable_D12VmEwknHeexfWOTXFc7A_AYz-Cly_";
const PL: Record<string, string> = { ig: "IG", fb: "FB", tt: "TikTok", ln: "LINE OA" };

function serviceKey(): string {
  const legacy = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY");
  if (legacy) return legacy;
  try { const m = JSON.parse(Deno.env.get("SUPABASE_SECRET_KEYS") || "{}"); return m.default || Object.values(m)[0] as string || ""; } catch { return ""; }
}
function svcHeaders(): Record<string, string> {
  const k = serviceKey();
  const h: Record<string, string> = { apikey: k, "Content-Type": "application/json" };
  if (!k.startsWith("sb_")) h.Authorization = "Bearer " + k;
  return h;
}
async function rpc(name: string, args: unknown = {}) {
  const r = await fetch(`${SB}/rest/v1/rpc/${name}`, { method: "POST", headers: svcHeaders(), body: JSON.stringify(args) });
  if (!r.ok) throw new Error(`${name} ${r.status} ${await r.text()}`);
  const t = await r.text();
  return t ? JSON.parse(t) : null;
}

// ---------- base64url ----------
const b64u = (b: ArrayBuffer | Uint8Array) => btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
const unb64u = (s: string) => Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((s.length + 3) % 4)), (c) => c.charCodeAt(0));
const te = new TextEncoder();
const cat = (...a: Uint8Array[]) => { const o = new Uint8Array(a.reduce((n, x) => n + x.length, 0)); let i = 0; for (const x of a) { o.set(x, i); i += x.length; } return o; };

// ---------- VAPID key (ECDSA P-256), kept in Vault as JWK ----------
let vapidCache: { jwk: JsonWebKey; pub: string } | null = null;
async function vapid() {
  if (vapidCache) return vapidCache;
  let jwkText: string | null = (await rpc("push_config"))?.vapid || null;
  if (!jwkText) {
    const kp = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]) as CryptoKeyPair;
    await rpc("push_save_vapid", { jwk: JSON.stringify(await crypto.subtle.exportKey("jwk", kp.privateKey)) });
    jwkText = (await rpc("push_config")).vapid; // re-read: another call may have saved first
  }
  const jwk = JSON.parse(jwkText!) as JsonWebKey;
  const pub = b64u(cat(new Uint8Array([4]), unb64u(jwk.x!), unb64u(jwk.y!)));
  vapidCache = { jwk, pub };
  return vapidCache;
}
async function vapidAuth(endpoint: string) {
  const { jwk, pub } = await vapid();
  const key = await crypto.subtle.importKey("jwk", { ...jwk, key_ops: ["sign"] }, { name: "ECDSA", namedCurve: "P-256" }, false, ["sign"]);
  const head = b64u(te.encode(JSON.stringify({ typ: "JWT", alg: "ES256" })));
  const body = b64u(te.encode(JSON.stringify({ aud: new URL(endpoint).origin, exp: Math.floor(Date.now() / 1000) + 12 * 3600, sub: "https://amorngems.github.io" })));
  const sig = await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, key, te.encode(`${head}.${body}`));
  return `vapid t=${head}.${body}.${b64u(sig)}, k=${pub}`;
}

// ---------- payload encryption (RFC 8291, aes128gcm) ----------
async function hmac(key: Uint8Array, data: Uint8Array) {
  const k = await crypto.subtle.importKey("raw", key, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return new Uint8Array(await crypto.subtle.sign("HMAC", k, data));
}
export async function encrypt(p256dh: string, authSecret: string, payload: Uint8Array) {
  const uaPub = unb64u(p256dh), auth = unb64u(authSecret);
  const eph = await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]) as CryptoKeyPair;
  const asPub = new Uint8Array(await crypto.subtle.exportKey("raw", eph.publicKey));
  const uaKey = await crypto.subtle.importKey("raw", uaPub, { name: "ECDH", namedCurve: "P-256" }, false, []);
  const shared = new Uint8Array(await crypto.subtle.deriveBits({ name: "ECDH", public: uaKey }, eph.privateKey, 256));
  const prkKey = await hmac(auth, shared);
  const ikm = await hmac(prkKey, cat(te.encode("WebPush: info\0"), uaPub, asPub, new Uint8Array([1])));
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const prk = await hmac(salt, ikm);
  const cek = (await hmac(prk, cat(te.encode("Content-Encoding: aes128gcm\0"), new Uint8Array([1])))).slice(0, 16);
  const nonce = (await hmac(prk, cat(te.encode("Content-Encoding: nonce\0"), new Uint8Array([1])))).slice(0, 12);
  const aes = await crypto.subtle.importKey("raw", cek, "AES-GCM", false, ["encrypt"]);
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv: nonce }, aes, cat(payload, new Uint8Array([2]))));
  const rs = new Uint8Array([0, 0, 16, 0]); // record size 4096
  return cat(salt, rs, new Uint8Array([asPub.length]), asPub, ct);
}

type Sub = { endpoint: string; p256dh: string; auth: string };
async function send(sub: Sub, msg: Record<string, unknown>) {
  try {
    const body = await encrypt(sub.p256dh, sub.auth, te.encode(JSON.stringify(msg)));
    const r = await fetch(sub.endpoint, {
      method: "POST",
      headers: { Authorization: await vapidAuth(sub.endpoint), "Content-Encoding": "aes128gcm", "Content-Type": "application/octet-stream", TTL: "3600", Urgency: "high" },
      body,
    });
    if (r.status === 404 || r.status === 410) await rpc("push_drop", { ep: sub.endpoint });
    return r.status;
  } catch (e) { console.error("send", e); return 0; }
}

function message(kind: string, it: any) {
  const left = (it.plats || []).filter((p: string) => !(it.posted || []).includes(p)).map((p: string) => PL[p] || p);
  const when = it.time || "10:00";
  return {
    title: kind === "pre" ? `อีก 1 ชม. ลงโพสต์ ${when}` : `ถึงเวลาลงโพสต์แล้ว · ${when}`,
    body: `💎 ${it.title || "(ไม่มีชื่อ)"}${left.length ? " · " + left.join(", ") : ""}`,
    tag: `${it.id}-${kind}`,
    url: APP,
  };
}

const cors = { "Access-Control-Allow-Origin": "*", "Access-Control-Allow-Headers": "authorization, apikey, content-type, x-client-info", "Access-Control-Allow-Methods": "GET, POST, OPTIONS" };
const json = (o: unknown, status = 200) => new Response(JSON.stringify(o), { status, headers: { ...cors, "Content-Type": "application/json" } });

Deno.serve(async (req) => {
  if (req.method === "OPTIONS") return new Response(null, { headers: cors });
  const q = new URL(req.url).searchParams;
  try {
    if (q.has("key")) return json({ key: (await vapid()).pub });

    if (q.has("run")) {
      const cfg = await rpc("push_config");
      if (!cfg?.cron_key || req.headers.get("x-cron-key") !== cfg.cron_key) return json({ error: "forbidden" }, 403);
      const { due, subs } = await rpc("push_due") as { due: { id: string; kind: string; data: any }[]; subs: Sub[] };
      let sent = 0;
      for (const d of due) for (const s of subs) if ((await send(s, message(d.kind, { ...d.data, id: d.id }))) < 300) sent++;
      return json({ due: due.length, devices: subs.length, sent });
    }

    if (q.has("test") || q.has("testall")) {
      const tok = (req.headers.get("authorization") || "").replace(/^Bearer\s+/i, "");
      const u = await fetch(`${SB}/auth/v1/user`, { headers: { apikey: PUB, Authorization: "Bearer " + tok } });
      if (!u.ok) return json({ error: "not signed in" }, 401);
      const { id } = await u.json();
      if (q.has("testall")) {
        let subs: Sub[];
        try { subs = await rpc("push_all_subs_for_admin", { uid: id }) as Sub[]; } catch { return json({ error: "admins only" }, 403); }
        let sent = 0;
        const msg = { title: "📣 ทดสอบแจ้งเตือนจากแอดมิน", body: "💎 ถ้าเห็นข้อความนี้ เครื่องนี้พร้อมรับเตือนลงโพสต์แล้ว", tag: "test-all-" + Date.now(), url: APP };
        const results = await Promise.all(subs.map((s) => send(s, msg)));
        for (const st of results) if (st > 0 && st < 300) sent++;
        return json({ devices: subs.length, sent });
      }
      const subs = await rpc("push_subs_of", { uid: id }) as Sub[];
      let sent = 0;
      for (const s of subs) if ((await send(s, { title: "ทดสอบแจ้งเตือน ✅", body: "💎 เครื่องนี้จะได้รับการเตือนก่อนลงโพสต์ 1 ชม. และตอนถึงเวลา", tag: "test", url: APP })) < 300) sent++;
      return json({ devices: subs.length, sent });
    }
    return json({ ok: true });
  } catch (e) {
    console.error(e);
    return json({ error: String(e) }, 500);
  }
});
