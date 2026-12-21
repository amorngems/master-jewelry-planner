-- Master Jewelry · แผนลงคอนเทนต์
-- วางทั้งไฟล์ใน Supabase → SQL Editor แล้วกด Run ครั้งเดียว

-- 1) อีเมลที่เป็นแอดมินอัตโนมัติเมื่อสมัคร
create table if not exists public.admin_emails (email text primary key);
insert into public.admin_emails (email) values
  ('amorngems@gmail.com'),
  ('dphaerkheiyw@gmail.com')
on conflict do nothing;
alter table public.admin_emails enable row level security; -- ไม่มี policy = ไม่มีใครอ่าน/แก้จากหน้าเว็บได้

-- 2) โปรไฟล์ผู้ใช้ + สถานะอนุมัติ
create table if not exists public.profiles (
  id uuid primary key references auth.users on delete cascade,
  email text not null,
  name text,
  role text not null default 'staff' check (role in ('admin','staff')),
  approved boolean not null default false,
  created_at timestamptz not null default now()
);

create or replace function public.handle_new_user() returns trigger
language plpgsql security definer set search_path = public as $$
declare is_adm boolean;
begin
  is_adm := exists (select 1 from public.admin_emails where email = lower(new.email));
  insert into public.profiles (id, email, name, role, approved)
  values (new.id, lower(new.email), coalesce(new.raw_user_meta_data->>'name', ''),
          case when is_adm then 'admin' else 'staff' end, is_adm);
  return new;
end $$;

drop trigger if exists on_auth_user_created on auth.users;
create trigger on_auth_user_created after insert on auth.users
  for each row execute function public.handle_new_user();

create or replace function public.is_approved() returns boolean
language sql stable security definer set search_path = public as $$
  select exists (select 1 from public.profiles where id = auth.uid() and approved);
$$;
create or replace function public.is_admin() returns boolean
language sql stable security definer set search_path = public as $$
  select exists (select 1 from public.profiles where id = auth.uid() and approved and role = 'admin');
$$;

alter table public.profiles enable row level security;
drop policy if exists "profiles read" on public.profiles;
create policy "profiles read" on public.profiles for select
  using (id = auth.uid() or public.is_admin());
drop policy if exists "profiles admin update" on public.profiles;
create policy "profiles admin update" on public.profiles for update
  using (public.is_admin()) with check (public.is_admin());
-- ไม่มี policy insert/delete: สร้างได้ผ่าน trigger เท่านั้น ผู้ใช้อนุมัติตัวเองไม่ได้

-- 3) ชิ้นงาน
create table if not exists public.posts (
  id text primary key,
  data jsonb not null,
  updated_at timestamptz not null default now(),
  updated_by uuid default auth.uid()
);
alter table public.posts enable row level security;
drop policy if exists "posts read" on public.posts;
create policy "posts read" on public.posts for select using (public.is_approved());
drop policy if exists "posts insert" on public.posts;
create policy "posts insert" on public.posts for insert with check (public.is_approved());
drop policy if exists "posts update" on public.posts;
create policy "posts update" on public.posts for update using (public.is_approved()) with check (public.is_approved());
drop policy if exists "posts delete" on public.posts;
create policy "posts delete" on public.posts for delete using (public.is_approved());

-- อัปเดตสดเมื่อมีคนแก้
do $$ begin
  alter publication supabase_realtime add table public.posts;
exception when duplicate_object then null; end $$;

-- 4) ที่เก็บรูป (ส่วนตัว ดูได้เฉพาะคนที่ได้รับอนุญาต)
insert into storage.buckets (id, name, public) values ('media', 'media', false)
on conflict (id) do nothing;
drop policy if exists "media read" on storage.objects;
create policy "media read" on storage.objects for select
  using (bucket_id = 'media' and public.is_approved());
drop policy if exists "media insert" on storage.objects;
create policy "media insert" on storage.objects for insert
  with check (bucket_id = 'media' and public.is_approved());
drop policy if exists "media delete" on storage.objects;
create policy "media delete" on storage.objects for delete
  using (bucket_id = 'media' and public.is_approved());

-- 5) ฟังก์ชันสำหรับปลุกฐานข้อมูลทุกวัน (เรียกจาก GitHub Actions) ไม่อ่านข้อมูลใดๆ
create or replace function public.ping() returns text
language sql stable as $$ select 'ok'::text $$;
grant execute on function public.ping() to anon, authenticated;

-- 6) Data API access for signed-in users (new projects no longer grant this by default; RLS still decides which rows)
grant usage on schema public to authenticated;
grant select, insert, update, delete on public.posts to authenticated;
grant select, update on public.profiles to authenticated;
grant execute on function public.is_approved() to authenticated;
grant execute on function public.is_admin() to authenticated;

-- 7) Never leave the app without an admin: block demoting/revoking the last approved admin.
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

