// ใส่ค่าจาก Supabase: Project Settings → API
// SUPABASE_ANON_KEY เป็นคีย์สาธารณะ ใส่ในหน้าเว็บได้ (ความปลอดภัยมาจากกฎ RLS ใน setup.sql)
// ห้ามใส่ service_role key ในไฟล์นี้เด็ดขาด
window.APP_CONFIG = {
  SUPABASE_URL: "https://YOUR_PROJECT.supabase.co",
  SUPABASE_ANON_KEY: "YOUR_ANON_KEY"
};
