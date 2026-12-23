-- Capture one immutable record per Supabase auth session and expire it after 24 hours.
create extension if not exists pg_cron;

create table if not exists public.login_activity (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users (id) on delete cascade,
  auth_session_id uuid not null,
  email text not null,
  full_name text not null default '',
  logged_in_at timestamptz not null,
  expires_at timestamptz not null,
  constraint login_activity_one_row_per_session unique (user_id, auth_session_id)
);

create index if not exists login_activity_logged_in_at_idx
  on public.login_activity (logged_in_at desc);
create index if not exists login_activity_expires_at_idx
  on public.login_activity (expires_at);

alter table public.login_activity enable row level security;
revoke all privileges on table public.login_activity from public, anon, authenticated;
grant select on table public.login_activity to authenticated;

drop policy if exists login_activity_admin_read_recent on public.login_activity;
create policy login_activity_admin_read_recent
  on public.login_activity
  for select
  to authenticated
  using (public.is_admin() and expires_at > now());

create or replace function public.record_login_activity()
returns boolean
language plpgsql
security definer
set search_path = ''
as $function$
declare
  v_user_id uuid := auth.uid();
  v_session_id uuid := nullif(auth.jwt() ->> 'session_id', '')::uuid;
  v_email text;
  v_full_name text;
  v_logged_in_at timestamptz := clock_timestamp();
  v_inserted integer;
begin
  if v_user_id is null then
    raise exception 'Authentication is required to record a login';
  end if;
  if v_session_id is null then
    raise exception 'The current authentication session has no session ID';
  end if;

  select
    coalesce(nullif(btrim(u.email), ''), nullif(btrim(p.email), ''), nullif(btrim(auth.jwt() ->> 'email'), ''), 'Unknown email'),
    coalesce(nullif(btrim(p.full_name), ''), '')
  into v_email, v_full_name
  from auth.users as u
  left join public.profiles as p on p.id = u.id
  where u.id = v_user_id;

  if not found then
    raise exception 'The authenticated user was not found';
  end if;

  insert into public.login_activity (user_id, auth_session_id, email, full_name, logged_in_at, expires_at)
  values (v_user_id, v_session_id, v_email, v_full_name, v_logged_in_at, v_logged_in_at + interval '24 hours')
  on conflict (user_id, auth_session_id) do nothing;

  get diagnostics v_inserted = row_count;
  return v_inserted = 1;
end;
$function$;

revoke all privileges on function public.record_login_activity() from public, anon;
grant execute on function public.record_login_activity() to authenticated;

-- Erase expired rows promptly; the RLS policy and admin view also hide them at the exact expiry time.
do $block$
declare
  v_job record;
begin
  for v_job in
    select jobid from cron.job where jobname = 'login_activity_expiry_cleanup'
  loop
    perform cron.unschedule(v_job.jobid);
  end loop;

  perform cron.schedule(
    'login_activity_expiry_cleanup',
    '* * * * *',
    'delete from public.login_activity where expires_at <= clock_timestamp()'
  );
end;
$block$;

notify pgrst, 'reload schema';
