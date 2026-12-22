// Supabase Edge Function "calendar": serves the posting plan as an .ics calendar feed.
// Deploy with "Verify JWT" turned OFF (calendar apps cannot send a login token);
// access is checked by the secret key in the URL (?k=...), verified in the database.
const URL_ = "https://eepkenjapxtmtcriqkpe.supabase.co";
const KEY = "sb_publishable_D12VmEwknHeexfWOTXFc7A_AYz-Cly_"; // public key, same as config.js
const APP = "https://amorngems.github.io/master-jewelry-planner/";
// FB/IG per channel: Master = ig, fb · amorngems = aig, afb. TikTok (tt) / LINE OA (ln) are single.
const CH = (p: string) => p === "aig" || p === "afb" ? " amorngems" : p === "ig" || p === "fb" ? " Master" : "";
const B = (p: string) => CH(p) === " amorngems" ? p.slice(1) : p;
const PL0: Record<string, string> = { ig: "Instagram", fb: "Facebook", tt: "TikTok", ln: "LINE OA" };
const SH0: Record<string, string> = { ig: "IG", fb: "FB", tt: "TikTok", ln: "LINE OA" };
const PL = new Proxy({} as Record<string, string>, { get: (_t, p: string) => (PL0[B(p)] || p) + CH(p) });
const SH = new Proxy({} as Record<string, string>, { get: (_t, p: string) => (SH0[B(p)] || p) + CH(p) });
const ST: Record<string, string> = { prep: "ต้องทำ", ready: "พร้อมลง", sched: "พร้อมลง" };
const TY: Record<string, string> = { photo: "รูป", video: "วิดีโอ", reel: "Reels", carousel: "อัลบั้ม" };

const esc = (s: string) => String(s ?? "").replace(/\\/g, "\\\\").replace(/;/g, "\\;").replace(/,/g, "\\,").replace(/\r?\n/g, "\\n");
const enc = new TextEncoder();
function fold(line: string): string {
  // fold at 73 bytes without splitting a UTF-8 character
  const out: string[] = []; let cur = "", n = 0;
  for (const ch of line) {
    const b = enc.encode(ch).length;
    if (n + b > 73) { out.push(cur); cur = " " + ch; n = 1 + b; } else { cur += ch; n += b; }
  }
  out.push(cur); return out.join("\r\n");
}
const stamp = (d: Date) => d.toISOString().replace(/[-:]/g, "").replace(/\.\d{3}/, "");

Deno.serve(async (req) => {
  const k = new URL(req.url).searchParams.get("k") || "";
  const r = await fetch(`${URL_}/rest/v1/rpc/calendar_feed`, {
    method: "POST",
    headers: { apikey: KEY, "Content-Type": "application/json" },
    body: JSON.stringify({ k }),
  });
  if (!r.ok) return new Response("forbidden", { status: 403 });
  const rows: { id: string; data: any; updated_at: string }[] = await r.json();

  const L = [
    "BEGIN:VCALENDAR", "VERSION:2.0", "PRODID:-//Master Jewelry//Content Planner//TH", "CALSCALE:GREGORIAN", "METHOD:PUBLISH",
    "X-WR-CALNAME:Master Jewelry · ลงโพสต์", "X-WR-TIMEZONE:Asia/Bangkok",
    "REFRESH-INTERVAL;VALUE=DURATION:PT1H", "X-PUBLISHED-TTL:PT1H",
  ];
  const now = stamp(new Date());
  for (const { id, data: it, updated_at } of rows) {
    const [y, m, d] = String(it.date).split("-").map(Number);
    const [hh, mm] = /^\d{1,2}:\d{2}$/.test(it.time || "") ? it.time.split(":").map(Number) : [10, 0];
    const start = new Date(Date.UTC(y, m - 1, d, hh - 7, mm)); // Bangkok = UTC+7, no DST
    const end = new Date(start.getTime() + 30 * 60000);
    const posted: string[] = it.posted || [];
    const leftK = (it.plats || []).filter((p: string) => !posted.includes(p));
    const left = leftK.map((p: string) => PL[p] || p);
    const leftS = leftK.map((p: string) => SH[p] || p);
    const desc = [
      left.length ? "ลงที่: " + left.join(", ") : "",
      "สถานะ: " + (ST[it.status] || "ต้องทำ"),
      it.brief ? "บรีฟ: " + it.brief : "",
      it.cap ? "แคปชัน: " + it.cap : "",
      "เปิดแอป: " + APP,
    ].filter(Boolean).join("\n");
    L.push(
      "BEGIN:VEVENT",
      `UID:${esc(id)}@master-jewelry-planner`,
      `DTSTAMP:${now}`,
      `LAST-MODIFIED:${stamp(new Date(updated_at || Date.now()))}`,
      `DTSTART:${stamp(start)}`,
      `DTEND:${stamp(end)}`,
      `SUMMARY:${esc("💎 " + (it.title || "(ไม่มีชื่อ)") + (leftS.length ? " · " + leftS.join(", ") : ""))}`,
      `DESCRIPTION:${esc(desc)}`,
      `URL:${APP}`,
      "BEGIN:VALARM", "ACTION:DISPLAY", `DESCRIPTION:${esc("อีก 1 ชม. ลงโพสต์: " + (it.title || ""))}`, "TRIGGER:-PT1H", "END:VALARM",
      "BEGIN:VALARM", "ACTION:DISPLAY", `DESCRIPTION:${esc("ถึงเวลาลงโพสต์: " + (it.title || ""))}`, "TRIGGER:PT0M", "END:VALARM",
      "END:VEVENT",
    );
  }
  L.push("END:VCALENDAR");
  return new Response(L.map(fold).join("\r\n") + "\r\n", {
    headers: {
      "Content-Type": "text/calendar; charset=utf-8",
      "Content-Disposition": 'inline; filename="master-jewelry.ics"',
      "Cache-Control": "no-store",
    },
  });
});
