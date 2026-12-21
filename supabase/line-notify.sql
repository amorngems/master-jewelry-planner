-- LINE daily reminder for Master Jewelry Planner
-- Sends one LINE message each morning (08:30 Bangkok) listing posts due today and overdue
-- to every friend of a staff-only LINE Official Account (broadcast).
--
-- Before running: put the LINE channel access token in Supabase Vault under the name 'line_token'
-- (Dashboard -> Project Settings -> Vault -> Add new secret). Never put the token in this file.
-- Safe to run more than once.

create extension if not exists pg_net;
create extension if not exists pg_cron;

create or replace function public.line_daily_digest(force boolean default false)
returns text
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  today date := (now() at time zone 'Asia/Bangkok')::date;
  token text;
  msg text := '';
  late_txt text;
  today_txt text;
  n int;
  app_url constant text := 'https://amorngems.github.io/master-jewelry-planner/';
  th_month constant text[] := array['ม.ค.','ก.พ.','มี.ค.','เม.ย.','พ.ค.','มิ.ย.','ก.ค.','ส.ค.','ก.ย.','ต.ค.','พ.ย.','ธ.ค.'];
begin
  select decrypted_secret into token from vault.decrypted_secrets where name = 'line_token' limit 1;
  if token is null or token = '' then
    return 'no line_token in Vault';
  end if;

  with due as (
    select
      coalesce(nullif(p.data->>'title',''),'(ไม่มีชื่อ)') as title,
      (p.data->>'date')::date as d,
      coalesce(nullif(p.data->>'time',''),'') as t,
      (select string_agg(case x when 'ig' then 'IG' when 'fb' then 'FB' when 'tt' then 'TikTok' when 'ln' then 'LINE OA' else x end, ', ')
         from jsonb_array_elements_text(coalesce(p.data->'plats','[]'::jsonb)) x
        where not coalesce(p.data->'posted','[]'::jsonb) ? x) as left_plats
    from posts p
    where coalesce(p.data->>'status','') <> 'done'
      and coalesce(p.data->>'date','') ~ '^\d{4}-\d{2}-\d{2}$'
      and (p.data->>'date')::date <= today
  )
  select
    string_agg(case when d = today then '• ' || case when t <> '' then t || ' ' else '' end || title || coalesce(' — ' || left_plats, '') end, E'\n' order by t, title),
    string_agg(case when d < today then '• ' || title || ' (' || extract(day from d)::int || ' ' || th_month[extract(month from d)::int] || ')' || coalesce(' — ' || left_plats, '') end, E'\n' order by d, title),
    count(*)
  into today_txt, late_txt, n
  from due;

  if n = 0 and not force then
    return 'nothing due';
  end if;

  msg := '💎 งานลงโพสต์วันนี้ ' || extract(day from today)::int || ' ' || th_month[extract(month from today)::int];
  if today_txt is not null then msg := msg || E'\n' || today_txt; else msg := msg || E'\n• ไม่มีงานวันนี้'; end if;
  if late_txt is not null then msg := msg || E'\n\n⚠️ เลยกำหนด\n' || late_txt; end if;
  msg := left(msg, 4800) || E'\n\nเปิดแอป: ' || app_url;

  perform net.http_post(
    url := 'https://api.line.me/v2/bot/message/broadcast',
    body := jsonb_build_object('messages', jsonb_build_array(jsonb_build_object('type','text','text',msg))),
    headers := jsonb_build_object('Content-Type','application/json','Authorization','Bearer ' || token)
  );
  return 'sent ' || n;
end;
$$;

revoke all on function public.line_daily_digest(boolean) from public, anon, authenticated;

-- 01:30 UTC = 08:30 Bangkok, every day
select cron.unschedule('line-daily-digest') where exists (select 1 from cron.job where jobname = 'line-daily-digest');
select cron.schedule('line-daily-digest', '30 1 * * *', 'select public.line_daily_digest()');
