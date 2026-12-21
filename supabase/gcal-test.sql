-- Admin "test every device" also asks the Google Calendar sync (Apps Script) to add a test event.
-- Safe to run more than once.
create table if not exists public.app_flags (name text primary key, at timestamptz not null default now());
alter table public.app_flags enable row level security;

-- Called by the app when an admin presses the test button.
create or replace function public.request_gcal_test()
returns void language plpgsql security definer set search_path = public as $$
begin
  if not public.is_admin() then raise exception 'admins only' using errcode = '42501'; end if;
  insert into app_flags (name, at) values ('gcal_test', now())
  on conflict (name) do update set at = excluded.at;
end $$;
revoke all on function public.request_gcal_test() from public, anon;
grant execute on function public.request_gcal_test() to authenticated;

-- Called by the Apps Script with the calendar key; returns the request time once, then clears it.
create or replace function public.calendar_test_take(k text)
returns timestamptz language plpgsql security definer set search_path = public as $$
declare real_key text; t timestamptz;
begin
  select decrypted_secret into real_key from vault.decrypted_secrets where name = 'calendar_key' limit 1;
  if real_key is null or k is null or k <> real_key then raise exception 'bad key' using errcode = '28000'; end if;
  delete from app_flags where name = 'gcal_test' and at > now() - interval '1 hour' returning at into t;
  delete from app_flags where name = 'gcal_test';
  return t;
end $$;
revoke all on function public.calendar_test_take(text) from public;
grant execute on function public.calendar_test_take(text) to anon, authenticated;
