-- Fixes 2026-12-21. Safe to run more than once.

-- 1) Never leave the app without an admin: block demoting/revoking the last approved admin.
create or replace function public.keep_one_admin() returns trigger
language plpgsql security definer set search_path = public as $$
begin
  if old.role = 'admin' and old.approved and not (new.role = 'admin' and new.approved)
     and not exists (select 1 from profiles where id <> old.id and role = 'admin' and approved) then
    raise exception 'last admin: at least one admin must remain' using errcode = '42501';
  end if;
  return new;
end $$;
drop trigger if exists keep_one_admin on public.profiles;
create trigger keep_one_admin before update on public.profiles
  for each row execute function public.keep_one_admin();

-- 2) Calendar feed: skip items with an impossible date instead of failing the whole feed.
create or replace function public.mj_bkk_ts(d text, t text)
returns timestamptz language plpgsql immutable as $$
begin
  return ((d || ' ' || coalesce(nullif(t,''), '10:00'))::timestamp) at time zone 'Asia/Bangkok';
exception when others then return null;
end $$;

create or replace function public.calendar_feed(k text)
returns jsonb
language plpgsql
security definer
set search_path = public
as $$
declare real_key text;
begin
  select decrypted_secret into real_key from vault.decrypted_secrets where name = 'calendar_key' limit 1;
  if real_key is null or k is null or k <> real_key then
    raise exception 'bad key' using errcode = '28000';
  end if;
  return coalesce((
    select jsonb_agg(jsonb_build_object('id', id, 'data', data, 'updated_at', updated_at))
    from posts
    where coalesce(data->>'status','') <> 'done'
      and coalesce(data->>'date','') ~ '^\d{4}-\d{2}-\d{2}$'
      and public.mj_bkk_ts(data->>'date', '00:00') >= now() - interval '61 days'
  ), '[]'::jsonb);
end;
$$;
revoke all on function public.calendar_feed(text) from public;
grant execute on function public.calendar_feed(text) to anon, authenticated;
