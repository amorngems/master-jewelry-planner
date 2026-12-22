// Supabase Edge Function "push": sends Web Push reminders to staff phones.
// Deploy with "Verify JWT" turned OFF. Routes:
//   GET  ?key=1   -> the public push key the app needs to subscribe (made on first call, kept in Vault)
//   POST ?run=1   -> called by pg_cron every 5 minutes with header x-cron-key; sends due reminders
//   POST ?test=1  -> called by a signed-in user (Authorization: Bearer <their token>); sends a test to their own devices
//   POST ?testall=1 -> admins only; sends a test to every device of every approved user
//   POST ?metasetup=1 -> admins only; body {token, page?, ch: "m"|"a"}: connects a channel's Facebook Page (+ its Instagram) for auto-posting
// ?run also auto-posts to Facebook/Instagram the posts marked "auto" whose time has come (see autopost.sql),
// and deletes the files of posts that have been done for 7 days (see cleanup.sql).
const SB = Deno.env.get("SUPABASE_URL") || "https://eepkenjapxtmtcriqkpe.supabase.co";
const APP = "https://amorngems.github.io/master-jewelry-planner/";
const PUB = "sb_publishable_D12VmEwknHeexfWOTXFc7A_AYz-Cly_";
const PL0: Record<string, string> = { ig: "IG", fb: "FB", tt: "TikTok", ln: "LINE OA" };
// Two channels for FB/IG: Master = ig, fb · amorngems = aig, afb. TikTok (tt) / LINE OA (ln) are single, posted by hand.
const chOf = (p: string) => p === "aig" || p === "afb" ? "a" : "m";
const baseP = (p: string) => chOf(p) === "a" ? p.slice(1) : p;
const CHN: Record<string, string> = { m: "Master", a: "amorngems" };
const PL = new Proxy({} as Record<string, string>, { get: (_t, p: string) => (PL0[baseP(p)] || p) + (["ig", "fb"].includes(baseP(p)) ? " " + CHN[chOf(p)] : "") });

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
  const auto = it.auto && it.status === "ready" ? (it.plats || []).filter((p: string) => ["fb", "ig"].includes(baseP(p)) && !(it.posted || []).includes(p)) : [];
  const left = (it.plats || []).filter((p: string) => !(it.posted || []).includes(p) && !auto.includes(p)).map((p: string) => PL[p] || p);
  const when = it.time || "10:00";
  const parts = [`💎 ${it.title || "(ไม่มีชื่อ)"}`];
  if (left.length) parts.push((auto.length ? "ลงเอง: " : "") + left.join(", "));
  if (auto.length) parts.push(`🤖 ระบบลง ${auto.map((p: string) => PL[p]).join(", ")} ให้`);
  return {
    title: kind === "pre" ? `อีก 1 ชม. ลงโพสต์ ${when}` : `ถึงเวลาลงโพสต์แล้ว · ${when}`,
    body: parts.join(" · "),
    tag: `${it.id}-${kind}`,
    url: APP,
  };
}

// ---------- Auto-post to Facebook Page + Instagram (Meta Graph API) ----------
const G = "https://graph.facebook.com/v25.0";
type MetaCfg = { page_id: string; page_name: string; page_token: string; ig_id?: string; ig_name?: string; since?: string };
type MetaAll = Record<string, MetaCfg | undefined>;
async function graph(path: string, params: Record<string, string>, method = "POST") {
  const body = new URLSearchParams(params);
  const r = method === "GET" ? await fetch(`${G}/${path}?${body}`) : await fetch(`${G}/${path}`, { method, body });
  const j = await r.json().catch(() => ({}));
  if (!r.ok || j.error) throw new Error(j.error?.error_user_msg || j.error?.message || `Meta ${r.status}`);
  return j;
}
async function signed(path: string) {
  const r = await fetch(`${SB}/storage/v1/object/sign/media/${path.split("/").map(encodeURIComponent).join("/")}`,
    { method: "POST", headers: svcHeaders(), body: JSON.stringify({ expiresIn: 7200 }) });
  const j = await r.json().catch(() => ({}));
  if (!r.ok || !j.signedURL) throw new Error("หาไฟล์ในคลังไม่เจอ: " + path);
  return `${SB}/storage/v1${j.signedURL}`;
}
type M = { path: string; ig?: string; type?: string; cover?: string };
function mediaList(it: any): M[] {
  const list: M[] = it.media || (it.thumb ? [{ path: it.thumb, type: it.thumbType || "" }] : []);
  return list.filter((m) => m.path && !m.cover);
}
const isVid = (m: M) => String(m.type || "").startsWith("video");

async function postFB(cfg: MetaCfg, it: any) {
  const all = mediaList(it), imgs = all.filter((m) => !isVid(m)), vids = all.filter(isVid), cap = it.cap || "";
  const tok = cfg.page_token;
  if (!all.length) throw new Error("งานนี้ไม่มีรูป/วิดีโอในแอป");
  if (!imgs.length) {
    const v = await graph(`${cfg.page_id}/videos`, { file_url: await signed(vids[0].path), description: cap, access_token: tok });
    return { link: `https://www.facebook.com/${v.id}`, note: vids.length > 1 ? "FB ลงได้ทีละ 1 วิดีโอ" : "" };
  }
  const note = vids.length ? "FB ลงรูปกับวิดีโอในโพสต์เดียวกันไม่ได้ → ลงเฉพาะรูป" : "";
  if (imgs.length === 1) {
    const p = await graph(`${cfg.page_id}/photos`, { url: await signed(imgs[0].path), caption: cap, access_token: tok });
    return { link: `https://www.facebook.com/${p.post_id || p.id}`, note };
  }
  const params: Record<string, string> = { message: cap, access_token: tok };
  const ids: string[] = [];
  for (const m of imgs.slice(0, 30)) ids.push((await graph(`${cfg.page_id}/photos`, { url: await signed(m.path), published: "false", access_token: tok })).id);
  ids.forEach((id, i) => params[`attached_media[${i}]`] = JSON.stringify({ media_fbid: id }));
  const f = await graph(`${cfg.page_id}/feed`, params);
  return { link: `https://www.facebook.com/${f.id}`, note };
}

type IgInfo = { container?: string; children?: string[]; cap: string; note?: string };
async function igStart(cfg: MetaCfg, it: any): Promise<IgInfo> {
  if (!cfg.ig_id) throw new Error("เพจยังไม่ได้ผูกบัญชี IG Business/Creator");
  const all = mediaList(it), cap = it.cap || "", tok = cfg.page_token;
  if (!all.length) throw new Error("งานนี้ไม่มีรูป/วิดีโอในแอป");
  const note = all.length > 10 ? "IG ลงได้สูงสุด 10 ไฟล์ → ลง 10 ไฟล์แรก" : "";
  const url = (m: M) => signed(m.ig || m.path);
  if (all.length === 1) {
    const m = all[0];
    const c = await graph(`${cfg.ig_id}/media`, isVid(m)
      ? { media_type: "REELS", video_url: await url(m), caption: cap, share_to_feed: "true", access_token: tok }
      : { image_url: await url(m), caption: cap, access_token: tok });
    return { container: c.id, cap, note };
  }
  const children: string[] = [];
  for (const m of all.slice(0, 10)) {
    const c = await graph(`${cfg.ig_id}/media`, isVid(m)
      ? { media_type: "VIDEO", video_url: await url(m), is_carousel_item: "true", access_token: tok }
      : { image_url: await url(m), is_carousel_item: "true", access_token: tok });
    children.push(c.id);
  }
  return { children, cap, note };
}
async function igStatus(id: string, tok: string) {
  const s = await graph(id, { fields: "status_code,status", access_token: tok }, "GET");
  if (s.status_code === "ERROR" || s.status_code === "EXPIRED") throw new Error("IG ไม่รับไฟล์: " + (s.status || s.status_code));
  return s.status_code as string;
}
// Moves an Instagram upload forward. Returns the post link when published, or the info to wait with.
async function igStep(cfg: MetaCfg, info: IgInfo): Promise<{ link?: string; info: IgInfo }> {
  const tok = cfg.page_token;
  if (!info.container && info.children) {
    const st = await Promise.all(info.children.map((c) => igStatus(c, tok)));
    if (!st.every((x) => x === "FINISHED")) return { info };
    info = { ...info, container: (await graph(`${cfg.ig_id}/media`, { media_type: "CAROUSEL", children: info.children.join(","), caption: info.cap, access_token: tok })).id };
  }
  if ((await igStatus(info.container!, tok)) !== "FINISHED") return { info };
  const pub = await graph(`${cfg.ig_id}/media_publish`, { creation_id: info.container!, access_token: tok });
  let link = "https://www.instagram.com/" + (cfg.ig_name || "");
  try { link = (await graph(pub.id, { fields: "permalink", access_token: tok }, "GET")).permalink || link; } catch { /* link is optional */ }
  return { link, info };
}
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

async function autopost(subs: Sub[]) {
  const { due, wait } = await rpc("autopost_due") as { due: any[]; wait: any[] };
  if (!due.length && !wait.length) return { posted: 0, failed: 0, waiting: 0 };
  const all = (await rpc("meta_cfg_get") || {}) as MetaAll;
  let posted = 0, failed = 0, waiting = 0;
  const tell = (msg: Record<string, unknown>) => Promise.all(subs.map((s) => send(s, msg)));
  const mark = (d: any, st: string, info: unknown) => rpc("autopost_mark", { pid: d.id, pl: d.plat, t: d.at, st, inf: info });
  const done = async (d: any, link: string, note = "") => {
    posted++;
    await mark(d, "done", { link, note });
    await tell({ title: `✅ ระบบลง ${PL[d.plat]} แล้ว`, body: `💎 ${d.data?.title || ""}${note ? " · " + note : ""}`, tag: `auto-${d.id}-${d.plat}`, url: link || APP });
  };
  const fail = async (d: any, e: unknown) => {
    failed++;
    const err = String((e as Error)?.message || e).slice(0, 300);
    console.error("autopost", d.id, d.plat, err);
    await mark(d, "failed", { err });
    await tell({ title: `❌ ลง ${PL[d.plat]} อัตโนมัติไม่สำเร็จ → ลงเองด้วย`, body: `💎 ${d.data?.title || ""} · ${err}`, tag: `auto-${d.id}-${d.plat}`, url: APP });
  };
  for (const d of due) {
    try {
      const cfg = all[chOf(d.plat)];
      if (!cfg?.page_token) throw new Error(`ยังไม่ได้เชื่อมช่อง ${CHN[chOf(d.plat)]} (แอดมินกด 🤖 เชื่อม FB/IG)`);
      if (baseP(d.plat) === "fb") { const r = await postFB(cfg, d.data); await done(d, r.link, r.note); continue; }
      let info = await igStart(cfg, d.data);
      await sleep(4000);
      const r = await igStep(cfg, info);
      if (r.link) await done(d, r.link, info.note); else { info = r.info; waiting++; await mark(d, "ig_wait", info); }
    } catch (e) { await fail(d, e); }
  }
  for (const w of wait) {
    try {
      const cfg = all[chOf(w.plat)];
      if (!cfg?.page_token) throw new Error(`ยังไม่ได้เชื่อมช่อง ${CHN[chOf(w.plat)]}`);
      if (Date.now() - new Date(w.created_at).getTime() > 60 * 60 * 1000) throw new Error("IG ประมวลผลวิดีโอนานเกิน 1 ชม.");
      const r = await igStep(cfg, w.info);
      if (r.link) await done(w, r.link, w.info?.note); else { waiting++; await mark(w, "ig_wait", r.info); }
    } catch (e) { await fail(w, e); }
  }
  return { posted, failed, waiting };
}

// Admin connects the Page: gives a long-lived user token, we keep only the Page token (it does not expire).
async function metaSetup(token: string, pageId?: string, ch = "m") {
  if (ch !== "m" && ch !== "a") return { error: "bad channel" };
  if (!token) return { error: "ใส่โทเคนก่อน" };
  try {
    const d = (await graph("debug_token", { input_token: token, access_token: token }, "GET")).data;
    if (d?.expires_at && d.expires_at * 1000 < Date.now() + 3 * 86400000) return { error: "short", msg: "โทเคนนี้เป็นแบบสั้น (หมดใน 1–2 ชม.) → กด Extend Access Token ก่อน แล้วคัดลอกตัวใหม่" };
  } catch { /* debug is best effort */ }
  let pages: any[];
  try { pages = (await graph("me/accounts", { fields: "id,name,access_token,instagram_business_account{id,username}", limit: "100", access_token: token }, "GET")).data || []; }
  catch (e) { return { error: "bad", msg: "โทเคนใช้ไม่ได้: " + (e as Error).message }; }
  if (!pages.length) return { error: "nopage", msg: "ไม่เจอเพจ → ตอนกด Generate Access Token ต้องติ๊กเลือกเพจร้านด้วย" };
  if (pages.length > 1 && !pageId) return { pages: pages.map((p) => ({ id: p.id, name: p.name, ig: p.instagram_business_account?.username || null })) };
  const p = pages.find((x) => x.id === (pageId || pages[0].id));
  if (!p?.access_token) return { error: "noperm", msg: "โทเคนไม่มีสิทธิ์จัดการเพจนี้" };
  try {
    const d = (await graph("debug_token", { input_token: p.access_token, access_token: token }, "GET")).data;
    if (d?.expires_at && d.expires_at * 1000 < Date.now() + 30 * 86400000) return { error: "short", msg: "โทเคนนี้เป็นแบบสั้น → กด Extend Access Token ก่อน แล้วคัดลอกตัวใหม่" };
    const need = ["pages_manage_posts", "instagram_content_publish"].filter((x) => !(d?.scopes || []).includes(x));
    if (d?.scopes && need.length) return { error: "noperm", msg: "โทเคนขาดสิทธิ์: " + need.join(", ") };
  } catch { /* best effort */ }
  const cfg: MetaCfg = { page_id: p.id, page_name: p.name, page_token: p.access_token, ig_id: p.instagram_business_account?.id, ig_name: p.instagram_business_account?.username, since: new Date().toISOString() };
  const all = (await rpc("meta_cfg_get") || {}) as MetaAll;
  all[ch] = cfg;
  await rpc("meta_cfg_set", { cfg: JSON.stringify(all) });
  return { ok: true, page: cfg.page_name, ig: cfg.ig_name || null };
}

// 7 days after a post is done, delete its files (the card stays). See cleanup.sql.
async function cleanup() {
  const rows = (await rpc("cleanup_take") || []) as { id: string; media: M[] }[];
  let removed = 0;
  for (const r of rows) {
    const paths = [...new Set(r.media.flatMap((m) => [m.path, m.ig]).filter((x): x is string => !!x))];
    if (paths.length) {
      const res = await fetch(`${SB}/storage/v1/object/media`, { method: "DELETE", headers: svcHeaders(), body: JSON.stringify({ prefixes: paths }) });
      if (!res.ok) { console.error("cleanup", r.id, res.status, await res.text()); continue; }
    }
    await rpc("cleanup_mark", { pid: r.id });
    removed++;
  }
  return removed;
}

async function signedInUser(req: Request) {
  const tok = (req.headers.get("authorization") || "").replace(/^Bearer\s+/i, "");
  const u = await fetch(`${SB}/auth/v1/user`, { headers: { apikey: PUB, Authorization: "Bearer " + tok } });
  return u.ok ? (await u.json()).id as string : null;
}
async function isAdmin(id: string) {
  const r = await fetch(`${SB}/rest/v1/profiles?id=eq.${encodeURIComponent(id)}&select=role,approved`, { headers: svcHeaders() });
  const [p] = r.ok ? await r.json() : [];
  return !!p && p.role === "admin" && p.approved;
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
      let auto: unknown = null;
      try { auto = await autopost(subs); } catch (e) { console.error("autopost", e); auto = { error: String(e) }; }
      let cleaned: unknown = null;
      try { cleaned = await cleanup(); } catch (e) { console.error("cleanup", e); cleaned = { error: String(e) }; }
      return json({ due: due.length, devices: subs.length, sent, auto, cleaned });
    }

    if (q.has("metasetup")) {
      const id = await signedInUser(req);
      if (!id) return json({ error: "not signed in" }, 401);
      if (!(await isAdmin(id))) return json({ error: "admins only" }, 403);
      const b = await req.json().catch(() => ({}));
      return json(await metaSetup(String(b.token || "").trim(), b.page ? String(b.page) : undefined, String(b.ch || "m")));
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
