-- Auto-post to Facebook Page + Instagram at the planned time, for 2 channels: Master (fb, ig) and amorngems (afb, aig).
-- The Edge Function "push" (already called by pg_cron every 5 minutes) does the posting.
-- A post is sent automatically only when: "🤖 ลงอัตโนมัติ" is ticked, status = พร้อมลง (ready),
-- and the planned time has arrived (up to 2 hours late; after that it is left for staff to post by hand).
-- The Meta page token lives in Supabase Vault (secret 'meta_cfg'); nobody can read it from the app.
-- Safe to run more than once. Run AFTER setup.sql, push.sql and fixes-2026-12-21.sql.

-- 1) One row per (post, platform, planned time): stops double posting
create table if not exists public.autopost_log (
  post_id text not null,
  plat text not null check (plat in ('fb', 'ig', 'afb', 'aig')),   -- a* = amorngems channel
  at timestamptz not null,
  state text not null default 'working',   -- working | ig_wait | done | failed
  info jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  primary key (post_id, plat, at)
);
alter table public.autopost_log enable row level security;

-- 2) Meta connection (service only). One JSON object: {"m": {...Master page}, "a": {...amorngems page}}
create or replace function public.meta_cfg_get()
returns jsonb language plpgsql security definer set search_path = public as $$
declare t text;
begin
  select decrypted_secret into t from vault.decrypted_secrets where name = 'meta_cfg' limit 1;
  return case when t is null or t = '' then null else t::jsonb end;
end $$;

create or replace function public.meta_cfg_set(cfg text)
returns void language plpgsql security definer set search_path = public as $$
declare sid uuid;
begin
  select id into sid from vault.secrets where name = 'meta_cfg' limit 1;
  if sid is null then perform vault.create_secret(cfg, 'meta_cfg');
  else perform vault.update_secret(sid, cfg); end if;
end $$;

-- What the app may see (approved users): page / IG names per channel, never the token
create or replace function public.meta_status()
returns jsonb language plpgsql security definer set search_path = public as $$
declare c jsonb; k text; res jsonb := '{}'::jsonb;
begin
  if not public.is_approved() then raise exception 'not approved' using errcode = '42501'; end if;
  c := coalesce(public.meta_cfg_get(), '{}'::jsonb);
  foreach k in array array['m', 'a'] loop
    res := res || jsonb_build_object(k, case when c->k->>'page_token' is null then jsonb_build_object('connected', false)
      else jsonb_build_object('connected', true, 'page', c->k->>'page_name', 'ig', c->k->>'ig_name', 'since', c->k->>'since') end);
  end loop;
  return res;
end $$;

drop function if exists public.meta_disconnect();
create or replace function public.meta_disconnect(ch text)
returns void language plpgsql security definer set search_path = public as $$
begin
  if not public.is_admin() then raise exception 'admins only' using errcode = '42501'; end if;
  perform public.meta_cfg_set((coalesce(public.meta_cfg_get(), '{}'::jsonb) - ch)::text);
end $$;

-- 3) Posts whose time has come. Each (post, platform, time) is claimed once.
create or replace function public.autopost_due()
returns jsonb language plpgsql security definer set search_path = public as $$
declare res jsonb;
begin
  with cand as (
    select p.id, p.data, pl.plat, public.mj_bkk_ts(p.data->>'date', p.data->>'time') as at
    from posts p
    cross join (values ('fb'), ('ig'), ('afb'), ('aig')) pl(plat)
    where p.data->>'auto' = 'true'
      and p.data->>'status' = 'ready'
      and coalesce(p.data->>'date','') ~ '^\d{4}-\d{2}-\d{2}$'
      and coalesce(p.data->'plats', '[]'::jsonb) ? pl.plat
      and not coalesce(p.data->'posted', '[]'::jsonb) ? pl.plat
  ), ready as (
    select * from cand where at is not null and now() >= at and now() < at + interval '2 hours'
  ), fresh as (
    insert into autopost_log (post_id, plat, at)
    select id, plat, at from ready
    on conflict do nothing
    returning post_id, plat, at
  )
  select coalesce(jsonb_agg(jsonb_build_object('id', r.id, 'plat', r.plat, 'at', r.at, 'data', r.data)), '[]'::jsonb)
    into res
  from ready r join fresh f on f.post_id = r.id and f.plat = r.plat and f.at = r.at;

  -- Instagram uploads still processing from earlier runs
  return jsonb_build_object(
    'due', res,
    'wait', (select coalesce(jsonb_agg(jsonb_build_object('id', l.post_id, 'plat', l.plat, 'at', l.at, 'info', l.info, 'created_at', l.created_at,
                                                         'data', (select data from posts where id = l.post_id))), '[]'::jsonb)
             from autopost_log l where l.state = 'ig_wait'));
end $$;

-- Record progress; on success mark the platform as posted (and the post as done when every platform is posted)
create or replace function public.autopost_mark(pid text, pl text, t timestamptz, st text, inf jsonb)
returns void language plpgsql security definer set search_path = public as $$
declare d jsonb; posted jsonb; logj jsonb;
begin
  update autopost_log set state = st, info = inf, updated_at = now() where post_id = pid and plat = pl and at = t;
  if st not in ('done', 'failed') then return; end if;

  select data into d from posts where id = pid for update;
  if d is null then return; end if;
  logj := coalesce(d->'autoLog', '{}'::jsonb) || jsonb_build_object(pl,
            jsonb_build_object('ok', st = 'done', 'at', now(), 'err', inf->>'err', 'link', inf->>'link'));
  d := jsonb_set(d, '{autoLog}', logj);
  if st = 'done' then
    posted := coalesce(d->'posted', '[]'::jsonb);
    if not posted ? pl then posted := posted || to_jsonb(pl); end if;
    d := jsonb_set(d, '{posted}', posted);
    if not exists (select 1 from jsonb_array_elements_text(coalesce(d->'plats', '[]'::jsonb)) x where not posted ? x) then
      d := jsonb_set(d, '{status}', '"done"');
      d := jsonb_set(d, '{doneAt}', to_jsonb(now()));
    end if;
  end if;
  d := jsonb_set(d, '{rev}', to_jsonb((extract(epoch from now()) * 1000)::bigint));
  update posts set data = d, updated_at = now() where id = pid;

  delete from autopost_log where updated_at < now() - interval '60 days' and state in ('done', 'failed');
end $$;

revoke all on function public.meta_cfg_get() from public, anon, authenticated;
revoke all on function public.meta_cfg_set(text) from public, anon, authenticated;
revoke all on function public.autopost_due() from public, anon, authenticated;
revoke all on function public.autopost_mark(text, text, timestamptz, text, jsonb) from public, anon, authenticated;
grant execute on function public.meta_cfg_get(), public.meta_cfg_set(text), public.autopost_due(),
  public.autopost_mark(text, text, timestamptz, text, jsonb) to service_role;
revoke all on function public.meta_status() from public, anon;
revoke all on function public.meta_disconnect(text) from public, anon;
grant execute on function public.meta_status(), public.meta_disconnect(text) to authenticated;

-- 4) Give the function more time per run (uploading to Meta can take a while)
select cron.unschedule('push-reminders') where exists (select 1 from cron.job where jobname = 'push-reminders');
select cron.schedule('push-reminders', '*/5 * * * *', $cron$
  select net.http_post(
    url := 'https://eepkenjapxtmtcriqkpe.supabase.co/functions/v1/push?run=1',
    body := '{}'::jsonb,
    headers := jsonb_build_object('Content-Type', 'application/json',
      'x-cron-key', (select decrypted_secret from vault.decrypted_secrets where name = 'push_cron_key' limit 1)),
    timeout_milliseconds := 120000)
$cron$);
