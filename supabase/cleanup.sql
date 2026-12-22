-- Free storage: 7 days after a post is marked "ลงแล้ว" (done), its photo/video files are deleted.
-- The card itself stays (title, date, caption, post links) as history.
-- The Edge Function "push" (run every 5 minutes by pg_cron) does the deleting through the Storage API.
-- Safe to run more than once. Run AFTER setup.sql.

-- Posts whose files are due for removal (at most 20 per run)
create or replace function public.cleanup_take()
returns jsonb language sql security definer set search_path = public as $$
  select coalesce(jsonb_agg(jsonb_build_object('id', id, 'media', media)), '[]'::jsonb) from (
    select p.id,
      coalesce(p.data->'media', case when coalesce(p.data->>'thumb','') <> ''
        then jsonb_build_array(jsonb_build_object('path', p.data->>'thumb')) else '[]'::jsonb end) as media
    from posts p
    where p.data->>'status' = 'done'
      and coalesce((p.data->>'doneAt')::timestamptz, p.updated_at) < now() - interval '7 days'
      and (jsonb_array_length(coalesce(p.data->'media', '[]'::jsonb)) > 0 or coalesce(p.data->>'thumb','') <> '')
    order by p.updated_at
    limit 20
  ) x;
$$;

-- After the files are gone: empty the post's media list (only if it is still done)
create or replace function public.cleanup_mark(pid text)
returns void language sql security definer set search_path = public as $$
  update posts set
    data = (data - 'media') || jsonb_build_object('media', '[]'::jsonb, 'thumb', '', 'thumbType', '',
             'filesRemovedAt', now(), 'rev', (extract(epoch from now()) * 1000)::bigint),
    updated_at = now()
  where id = pid and data->>'status' = 'done';
$$;

revoke all on function public.cleanup_take() from public, anon, authenticated;
revoke all on function public.cleanup_mark(text) from public, anon, authenticated;
grant execute on function public.cleanup_take(), public.cleanup_mark(text) to service_role;
