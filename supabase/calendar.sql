-- Calendar subscription feed for Master Jewelry Planner
-- Staff subscribe once (iPhone Calendar / Google Calendar / ICSx5 on Android) and get alerts from their calendar app.
-- The feed URL carries a secret key kept in Supabase Vault ('calendar_key'). Safe to run more than once.
-- To cut off everyone (e.g. a staff member left): run  select public.calendar_rotate_key();  then staff re-subscribe from the app.

do $$ begin
  if not exists (select 1 from vault.secrets where name = 'calendar_key') then
    perform vault.create_secret(replace(gen_random_uuid()::text || gen_random_uuid()::text, '-', ''), 'calendar_key');
  end if;
end $$;

create or replace function public.mj_bkk_ts(d text, t text)
returns timestamptz language plpgsql immutable as $$
begin
  return ((d || ' ' || coalesce(nullif(t,''), '10:00'))::timestamp) at time zone 'Asia/Bangkok';
exception when others then return null;
end $$;

-- Called by the Edge Function with the key from the URL. Returns unposted items with a date (last 60 days onward).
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

-- The app asks for the subscription link; only approved users get it.
create or replace function public.calendar_link()
returns text
language plpgsql
security definer
set search_path = public
as $$
declare real_key text;
begin
  if not public.is_approved() then raise exception 'not approved' using errcode = '42501'; end if;
  select decrypted_secret into real_key from vault.decrypted_secrets where name = 'calendar_key' limit 1;
  return real_key;
end;
$$;
revoke all on function public.calendar_link() from public, anon;
grant execute on function public.calendar_link() to authenticated;

-- Admin-only: issue a new key (old subscriptions stop updating).
create or replace function public.calendar_rotate_key()
returns text
language plpgsql
security definer
set search_path = public
as $$
declare sid uuid;
begin
  if current_user not in ('postgres','supabase_admin') and not public.is_admin() then
    raise exception 'admins only' using errcode = '42501';
  end if;
  select id into sid from vault.secrets where name = 'calendar_key';
  perform vault.update_secret(sid, replace(gen_random_uuid()::text || gen_random_uuid()::text, '-', ''));
  return 'rotated';
end;
$$;
revoke all on function public.calendar_rotate_key() from public, anon;
grant execute on function public.calendar_rotate_key() to authenticated;
