// ค่าจาก Supabase: Project Settings → API Keys
// publishable key เป็นคีย์สาธารณะ ใส่ในหน้าเว็บได้ (ความปลอดภัยมาจากกฎ RLS ใน supabase/setup.sql)
// ห้ามใส่ secret key (sb_secret_...) หรือ service_role key ในไฟล์นี้เด็ดขาด
window.APP_CONFIG = {
  SUPABASE_URL: "https://eepkenjapxtmtcriqkpe.supabase.co",
  SUPABASE_ANON_KEY: "sb_publishable_D12VmEwknHeexfWOTXFc7A_AYz-Cly_"
};
