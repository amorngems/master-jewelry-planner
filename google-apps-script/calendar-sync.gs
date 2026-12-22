/**
 * Master Jewelry · sync the posting plan into a real Google Calendar (with pop-up reminders).
 *
 * Setup (once, in the Google account that owns the calendar):
 * 1. https://script.google.com → New project → paste this whole file.
 * 2. Put the link from the app's "ลงปฏิทินมือถือ" → "คัดลอกลิงก์" button into FEED_LINK below.
 * 3. Choose function "setup" at the top → Run → allow access.
 * It then syncs every 5 minutes by itself. Share the calendar "MJ แจ้งเตือนลงโพสต์" with staff.
 */
const FEED_LINK = 'วางลิงก์จากปุ่ม คัดลอกลิงก์ ตรงนี้';
const CAL_NAME = 'MJ แจ้งเตือนลงโพสต์';
const REMIND_MINUTES = [60, 0];          // pop-ups: 1 hour before, and at the time
const DEFAULT_TIME = '10:00';            // used when an item has no time
const SUPABASE_URL = 'https://eepkenjapxtmtcriqkpe.supabase.co';
const PUBLISHABLE_KEY = 'sb_publishable_D12VmEwknHeexfWOTXFc7A_AYz-Cly_'; // public key, same as the app's config.js
const APP_URL = 'https://amorngems.github.io/master-jewelry-planner/';
const PL = { ig: 'IG Master', fb: 'FB Master', aig: 'IG amorngems', afb: 'FB amorngems', tt: 'TikTok', ln: 'LINE OA' };
const PLN = { ig: 'Instagram Master', fb: 'Facebook Master', aig: 'Instagram amorngems', afb: 'Facebook amorngems', tt: 'TikTok', ln: 'LINE OA' };
const ST = { prep: 'ต้องทำ', ready: 'พร้อมลง', sched: 'พร้อมลง' };

function setup() {
  ScriptApp.getProjectTriggers().filter(t => t.getHandlerFunction() === 'sync').forEach(t => ScriptApp.deleteTrigger(t));
  ScriptApp.newTrigger('sync').timeBased().everyMinutes(5).create();
  sync();
  Logger.log('ตั้งค่าเสร็จ: ซิงค์ทุก 5 นาที → ปฏิทิน "' + CAL_NAME + '"');
}

function feedKey_() {
  const m = String(FEED_LINK).match(/[?&]k=([^&#\s]+)/);
  if (!m) throw new Error('ยังไม่ได้ใส่ FEED_LINK (ลิงก์จากปุ่ม คัดลอกลิงก์ ในแอป)');
  return decodeURIComponent(m[1]);
}

function calendar_() {
  // Only a calendar this account owns can be written to (a calendar added "from URL" is read-only).
  const props = PropertiesService.getScriptProperties();
  const saved = props.getProperty('CAL_ID');
  if (saved) { const c = CalendarApp.getCalendarById(saved); if (c && c.isOwnedByMe()) return c; }
  let cal = CalendarApp.getCalendarsByName(CAL_NAME).filter(c => c.isOwnedByMe())[0];
  if (!cal) cal = CalendarApp.createCalendar(CAL_NAME, { timeZone: 'Asia/Bangkok', color: CalendarApp.Color.BLUE });
  props.setProperty('CAL_ID', cal.getId());
  return cal;
}

function fetchItems_() {
  const r = UrlFetchApp.fetch(SUPABASE_URL + '/rest/v1/rpc/calendar_feed', {
    method: 'post', contentType: 'application/json', muteHttpExceptions: true,
    headers: { apikey: PUBLISHABLE_KEY },
    payload: JSON.stringify({ k: feedKey_() }),
  });
  if (r.getResponseCode() !== 200) throw new Error('ดึงงานไม่ได้ (' + r.getResponseCode() + ') ลิงก์อาจถูกรีเซ็ต → คัดลอกลิงก์ใหม่จากแอป');
  return JSON.parse(r.getContentText());
}

// Admin pressed "ทดสอบส่งทุกเครื่อง" in the app: add a short test event that pops up in a few minutes.
function testEvent_(cal) {
  try {
    const r = UrlFetchApp.fetch(SUPABASE_URL + '/rest/v1/rpc/calendar_test_take', {
      method: 'post', contentType: 'application/json', muteHttpExceptions: true,
      headers: { apikey: PUBLISHABLE_KEY }, payload: JSON.stringify({ k: feedKey_() }),
    });
    if (r.getResponseCode() !== 200 || JSON.parse(r.getContentText() || 'null') === null) return;
    const start = new Date(Date.now() + 6 * 60000), end = new Date(start.getTime() + 15 * 60000);
    const ev = cal.createEvent('📣 ทดสอบแจ้งเตือน (จากแอดมิน)', start, end, { description: 'ถ้าเครื่องนี้เด้งเตือน แปลว่า Google Calendar พร้อมรับเตือนลงโพสต์แล้ว\nนัดนี้จะลบตัวเองภายใน 1 ชม.' });
    ev.setTag('mjtest', '1');
    ev.removeAllReminders();
    [5, 0].forEach(m => { try { ev.addPopupReminder(m); } catch (e) { ev.addPopupReminder(5); } });
    Logger.log('สร้างนัดทดสอบ เวลา ' + start);
  } catch (e) { Logger.log('ทดสอบ: ' + e); }
}

function eventSpec_(row) {
  const it = row.data || {};
  const d = String(it.date || '').split('-').map(Number);
  const tm = /^\d{1,2}:\d{2}$/.test(it.time || '') ? it.time : DEFAULT_TIME;
  const [hh, mm] = tm.split(':').map(Number);
  const start = new Date(Date.UTC(d[0], d[1] - 1, d[2], hh - 7, mm)); // Bangkok = UTC+7
  const end = new Date(start.getTime() + 30 * 60000);
  const posted = it.posted || [];
  const left = (it.plats || []).filter(p => posted.indexOf(p) < 0);
  const title = '💎 ' + (it.title || '(ไม่มีชื่อ)') + (left.length ? ' · ' + left.map(p => PL[p] || p).join(', ') : '');
  const desc = [
    left.length ? 'ลงที่: ' + left.map(p => PLN[p] || p).join(', ') : '',
    'สถานะ: ' + (ST[it.status] || 'ต้องทำ'),
    it.brief ? 'บรีฟ: ' + it.brief : '',
    it.cap ? 'แคปชัน: ' + it.cap : '',
    'เปิดแอป: ' + APP_URL,
  ].filter(String).join('\n');
  const hash = [title, desc, start.getTime(), REMIND_MINUTES.join(',')].join('|');
  return { id: row.id, title, desc, start, end, hash };
}

function sync() {
  const lock = LockService.getScriptLock();
  if (!lock.tryLock(10000)) return;
  try {
    const cal = calendar_();
    const want = {};
    fetchItems_().forEach(row => {
      if (!/^\d{4}-\d{2}-\d{2}$/.test((row.data || {}).date || '')) return;
      const s = eventSpec_(row);
      if (!isNaN(s.start)) want[s.id] = s;
    });
    const from = new Date(Date.now() - 62 * 86400000), to = new Date(Date.now() + 730 * 86400000);
    const have = {};
    cal.getEvents(from, to).forEach(ev => {
      if (ev.getTag('mjtest')) { if (ev.getEndTime().getTime() < Date.now() - 3600000) ev.deleteEvent(); return; }
      const id = ev.getTag('mjid');
      if (!id) return;
      if (!want[id] || have[id]) { ev.deleteEvent(); return; }   // posted, deleted, or a duplicate
      have[id] = ev;
    });
    let made = 0, changed = 0;
    Object.keys(want).forEach(id => {
      const s = want[id];
      let ev = have[id];
      if (ev && ev.getTag('mjh') === s.hash) return;
      if (!ev) { ev = cal.createEvent(s.title, s.start, s.end, { description: s.desc }); ev.setTag('mjid', id); made++; }
      else { ev.setTitle(s.title); ev.setTime(s.start, s.end); ev.setDescription(s.desc); changed++; }
      ev.removeAllReminders();
      REMIND_MINUTES.forEach(m => { try { ev.addPopupReminder(m); } catch (e) { ev.addPopupReminder(Math.max(5, m)); } });
      ev.setTag('mjh', s.hash);
    });
    testEvent_(cal);
    Logger.log('งานทั้งหมด ' + Object.keys(want).length + ' · สร้างใหม่ ' + made + ' · แก้ ' + changed);
  } finally {
    lock.releaseLock();
  }
}
