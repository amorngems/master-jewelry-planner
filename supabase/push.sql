-- Web Push reminders for Master Jewelry Planner
-- Phones that tapped "เปิดแจ้งเตือน" get a pop-up 1 hour before and at posting time.
-- pg_cron calls the Edge Function "push" every 5 minutes; the function asks push_due() what to send.
-- Secrets (the push signing key and the cron key) live in Supabase Vault and are created here automatically.
-- Safe to run more than once.

create extension if not exists pg_net;
create extension if not exists pg_cron;

-- 1) Devices that allowed notifications
create table if not exists public.push_subs (
  endpoint text primary key,
  user_id uuid not null references auth.users(id) on delete cascade default auth.uid(),
  p256dh text not null,
  auth text not null,
  created_at timestamptz not null default now()
);
alter table public.push_subs enable row level security;
drop policy if exists "own subs read" on public.push_subs;
create policy "own subs read" on public.push_subs for select to authenticated using (user_id = auth.uid());
drop policy if exists "own subs add" on public.push_subs;
create policy "own subs add" on public.push_subs for insert to authenticated with check (user_id = auth.uid() and public.is_approved());
drop policy if exists "own subs change" on public.push_subs;
create policy "own subs change" on public.push_subs for update to authenticated using (user_id = auth.uid()) with check (user_id = auth.uid());
drop policy if exists "own subs remove" on public.push_subs;
create policy "own subs remove" on public.push_subs for delete to authenticated using (user_id = auth.uid());
grant select, insert, update, delete on public.push_subs to authenticated;

-- 2) What was already sent (so nothing is sent twice)
create table if not exists public.push_sent (
  post_id text not null,
  kind text not null,
  at timestamptz not null,
  sent_at timestamptz not null default now(),
  primary key (post_id, kind, at)
);
alter table public.push_sent enable row level security;

-- 3) Secrets
do $$ begin
  if not exists (select 1 from vault.secrets where name = 'push_cron_key') then
    perform vault.create_secret(replace(gen_random_uuid()::text || gen_random_uuid()::text, '-', ''), 'push_cron_key');
  end if;
end $$;

-- Only the Edge Function (service role) may call the functions below.
create or replace function public.push_config()
returns jsonb language sql security definer set search_path = public as $$
  select jsonb_build_object(
    'cron_key', (select decrypted_secret from vault.decrypted_secrets where name = 'push_cron_key' limit 1),
    'vapid', (select decrypted_secret from vault.decrypted_secrets where name = 'push_vapid' limit 1));
$$;

create or replace function public.push_save_vapid(jwk text)
returns void language plpgsql security definer set search_path = public as $$
begin
  if not exists (select 1 from vault.secrets where name = 'push_vapid') then
    perform vault.create_secret(jwk, 'push_vapid');
  end if;
end $$;

-- Bangkok date+time -> timestamptz, or null if the stored text is not a real date/time
create or replace function public.mj_bkk_ts(d text, t text)
returns timestamptz language plpgsql immutable as $$
begin
  return ((d || ' ' || coalesce(nullif(t,''), '10:00'))::timestamp) at time zone 'Asia/Bangkok';
exception when others then return null;
end $$;

-- Reminders due now (1 hour before, and at the time), each returned once. Untimed posts count as 10:00.
create or replace function public.push_due()
returns jsonb language plpgsql security definer set search_path = public as $$
declare res jsonb;
begin
  with due as (
    select p.id, p.data, k.kind, public.mj_bkk_ts(p.data->>'date', p.data->>'time') as at
    from posts p
    cross join (values ('pre'), ('now')) k(kind)
    where coalesce(p.data->>'status','') <> 'done'
      and coalesce(p.data->>'date','') ~ '^\d{4}-\d{2}-\d{2}$'
  ), ready as (
    select * from due
    where at is not null and now() >= at - case kind when 'pre' then interval '1 hour' else interval '0' end
      and now() <  at - case kind when 'pre' then interval '1 hour' else interval '0' end + interval '20 minutes'
  ), fresh as (
    insert into push_sent (post_id, kind, at)
    select id, kind, at from ready
    on conflict do nothing
    returning post_id, kind, at
  )
  select coalesce(jsonb_agg(jsonb_build_object('id', r.id, 'kind', r.kind, 'data', r.data)), '[]'::jsonb)
    into res
  from ready r join fresh f on f.post_id = r.id and f.kind = r.kind and f.at = r.at;

  delete from push_sent where sent_at < now() - interval '30 days';

  return jsonb_build_object(
    'due', res,
    'subs', (select coalesce(jsonb_agg(jsonb_build_object('endpoint', s.endpoint, 'p256dh', s.p256dh, 'auth', s.auth)), '[]'::jsonb)
             from push_subs s join profiles pr on pr.id = s.user_id where pr.approved));
end $$;

create or replace function public.push_subs_of(uid uuid)
returns jsonb language sql security definer set search_path = public as $$
  select coalesce(jsonb_agg(jsonb_build_object('endpoint', endpoint, 'p256dh', p256dh, 'auth', auth)), '[]'::jsonb)
  from push_subs where user_id = uid;
$$;

create or replace function public.push_drop(ep text)
returns void language sql security definer set search_path = public as $$
  delete from push_subs where endpoint = ep;
$$;

revoke all on function public.push_config() from public, anon, authenticated;
revoke all on function public.push_save_vapid(text) from public, anon, authenticated;
revoke all on function public.push_due() from public, anon, authenticated;
revoke all on function public.push_subs_of(uuid) from public, anon, authenticated;
revoke all on function public.push_drop(text) from public, anon, authenticated;
grant execute on function public.push_config(), public.push_save_vapid(text), public.push_due(), public.push_subs_of(uuid), public.push_drop(text) to service_role;

-- 4) Every 5 minutes, wake the Edge Function
select cron.unschedule('push-reminders') where exists (select 1 from cron.job where jobname = 'push-reminders');
select cron.schedule('push-reminders', '*/5 * * * *', $cron$
  select net.http_post(
    url := 'https://eepkenjapxtmtcriqkpe.supabase.co/functions/v1/push?run=1',
    body := '{}'::jsonb,
    headers := jsonb_build_object('Content-Type', 'application/json',
      'x-cron-key', (select decrypted_secret from vault.decrypted_secrets where name = 'push_cron_key' limit 1)),
    timeout_milliseconds := 20000)
$cron$);

-- 5) Admin test: every device of every approved user (only when uid is an admin)
create or replace function public.push_all_subs_for_admin(uid uuid)
returns jsonb language plpgsql security definer set search_path = public as $$
begin
  if not exists (select 1 from profiles where id = uid and role = 'admin' and approved) then
    raise exception 'admins only' using errcode = '42501';
  end if;
  return (select coalesce(jsonb_agg(jsonb_build_object('endpoint', s.endpoint, 'p256dh', s.p256dh, 'auth', s.auth)), '[]'::jsonb)
          from push_subs s join profiles pr on pr.id = s.user_id where pr.approved);
end $$;
revoke all on function public.push_all_subs_for_admin(uuid) from public, anon, authenticated;
grant execute on function public.push_all_subs_for_admin(uuid) to service_role;
