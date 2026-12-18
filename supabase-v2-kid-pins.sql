-- =====================================================================
-- The Young Scribe v2 — kid PIN login
-- Run once in the Supabase SQL editor (safe to run again).
--
-- Kids log in by tapping their name and typing a PIN. The PIN is stored
-- (hashed) in the same place as the old kid password, so the username
-- login still works with the PIN. Five wrong tries lock that kid's login
-- for five minutes, so a 4-digit PIN can't be guessed by trying them all.
-- =====================================================================

alter table v2_kids add column if not exists pin_fails int not null default 0;
alter table v2_kids add column if not exists pin_locked_until bigint not null default 0;

-- Names and avatars of one family's kids, for the "Who's typing?" tiles.
-- The family id is a long random id that only devices a parent or kid of
-- that family has signed in on will know.
create or replace function v2_family_kids(p_family_id uuid)
returns table(id uuid, name text, avatar text)
language sql
security definer
set search_path = public, extensions
as $$
  select k.id, k.name, k.avatar from v2_kids k
  where k.family_id = p_family_id
  order by k.created_at;
$$;

-- Shared check-and-count used by every kid login path. Returns true when
-- p_ok (the secret matched); counts misses and locks after five of them.
create or replace function v2_kid_check_pin(p_kid_id uuid, p_ok boolean)
returns boolean
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  v_now bigint := (extract(epoch from now()) * 1000)::bigint;
begin
  if p_ok then
    update v2_kids set pin_fails = 0, pin_locked_until = 0 where id = p_kid_id;
    return true;
  end if;
  update v2_kids set
    pin_fails = case when pin_fails + 1 >= 5 then 0 else pin_fails + 1 end,
    pin_locked_until = case when pin_fails + 1 >= 5 then v_now + 5 * 60 * 1000 else pin_locked_until end
  where id = p_kid_id;
  return false;
end;
$$;
-- Internal only: not callable from the app.
revoke execute on function v2_kid_check_pin(uuid, boolean) from public, anon, authenticated;

-- Internal only: start a 30-day session and return what the app needs.
create or replace function v2_kid_start_session(p_kid_id uuid)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  v_kid v2_kids;
  v_token text := encode(gen_random_bytes(24), 'hex');
  v_now bigint := (extract(epoch from now()) * 1000)::bigint;
begin
  select * into v_kid from v2_kids where id = p_kid_id;
  insert into v2_kid_sessions (token, kid_id, created_at, expires_at)
    values (v_token, v_kid.id, v_now, v_now + 30::bigint * 24 * 60 * 60 * 1000);
  return jsonb_build_object(
    'token', v_token, 'kidId', v_kid.id, 'familyId', v_kid.family_id,
    'username', v_kid.username, 'name', v_kid.name, 'avatar', v_kid.avatar,
    'progress', v_kid.progress, 'log', v_kid.log
  );
end;
$$;
revoke execute on function v2_kid_start_session(uuid) from public, anon, authenticated;

-- Tap-your-name login: kid id + PIN.
create or replace function v2_kid_login_pin(p_kid_id uuid, p_pin text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  v_kid v2_kids;
  v_now bigint := (extract(epoch from now()) * 1000)::bigint;
begin
  select * into v_kid from v2_kids where id = p_kid_id;
  if not found then return null; end if;
  if v_kid.pin_locked_until > v_now then
    raise exception 'Too many wrong tries. Wait a few minutes, or ask a parent.';
  end if;
  if not v2_kid_check_pin(v_kid.id, crypt(coalesce(p_pin, ''), v_kid.password_hash) = v_kid.password_hash) then
    return null;
  end if;
  return v2_kid_start_session(v_kid.id);
end;
$$;

-- Username login (other computers): same lock as the PIN login.
create or replace function v2_kid_login(p_username text, p_password text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  v_kid v2_kids;
  v_now bigint := (extract(epoch from now()) * 1000)::bigint;
begin
  select * into v_kid from v2_kids where username = lower(trim(p_username));
  if not found then return null; end if;
  if v_kid.pin_locked_until > v_now then
    raise exception 'Too many wrong tries. Wait a few minutes, or ask a parent.';
  end if;
  if not v2_kid_check_pin(v_kid.id, crypt(coalesce(p_password, ''), v_kid.password_hash) = v_kid.password_hash) then
    return null;
  end if;
  return v2_kid_start_session(v_kid.id);
end;
$$;

-- "Forgot your PIN?": a parent types the family's Parent PIN and a new
-- kid PIN. Wrong Parent PINs count toward the same five-try lock.
create or replace function v2_kid_reset_pin(p_kid_id uuid, p_parent_pin text, p_new_pin text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  v_kid v2_kids;
  v_parent_pin text;
  v_now bigint := (extract(epoch from now()) * 1000)::bigint;
begin
  select * into v_kid from v2_kids where id = p_kid_id;
  if not found then return null; end if;
  if v_kid.pin_locked_until > v_now then
    raise exception 'Too many wrong tries. Wait a few minutes and try again.';
  end if;
  if p_new_pin is null or p_new_pin !~ '^\d{4}$' then
    raise exception 'The new PIN must be 4 digits.';
  end if;
  select admin_pin into v_parent_pin from v2_families where id = v_kid.family_id;
  if not v2_kid_check_pin(v_kid.id, v_parent_pin is not null and v_parent_pin = coalesce(p_parent_pin, '')) then
    return null;
  end if;
  update v2_kids set password_hash = crypt(p_new_pin, gen_salt('bf')), updated_at = v_now where id = v_kid.id;
  return v2_kid_start_session(v_kid.id);
end;
$$;

grant execute on function v2_family_kids(uuid) to anon, authenticated;
grant execute on function v2_kid_login_pin(uuid, text) to anon, authenticated;
grant execute on function v2_kid_login(text, text) to anon, authenticated;
grant execute on function v2_kid_reset_pin(uuid, text, text) to anon, authenticated;

-- Parent area "Reset PIN" also clears any lockout.
create or replace function v2_set_kid_password(p_kid_id uuid, p_new_password text)
returns void
language plpgsql
security invoker
set search_path = public, extensions
as $$
begin
  update v2_kids set password_hash = crypt(p_new_password, gen_salt('bf')),
    pin_fails = 0, pin_locked_until = 0,
    updated_at = (extract(epoch from now()) * 1000)::bigint
    where id = p_kid_id;
  if not found then
    raise exception 'Kid not found or not yours';
  end if;
end;
$$;
grant execute on function v2_set_kid_password(uuid, text) to authenticated;
