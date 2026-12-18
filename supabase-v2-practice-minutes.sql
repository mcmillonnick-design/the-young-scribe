-- =====================================================================
-- The Young Scribe v2 — daily practice minutes
-- Run once in the Supabase SQL editor (safe to run again).
-- Adds a per-kid record of practice time by day, and the function the
-- app calls to add time and read back today's total.
-- =====================================================================

-- { "2026-12-17": 1260, "2026-12-18": 845, ... }  (seconds per local day)
alter table v2_kids add column if not exists practice jsonb not null default '{}'::jsonb;

-- Adds active practice seconds to one day for the session holder and
-- returns that day's total in seconds. Call with p_add_seconds = 0 to just
-- read the total. p_day is the kid's own calendar date (YYYY-MM-DD) so
-- "today" follows the family's clock, not the server's time zone.
create or replace function v2_kid_add_practice(p_token text, p_day text, p_add_seconds int)
returns int
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  v_kid_id uuid;
  v_practice jsonb;
  v_add int;
  v_total int;
  v_now bigint := (extract(epoch from now()) * 1000)::bigint;
begin
  select kid_id into v_kid_id from v2_kid_sessions where token = p_token and expires_at > v_now;
  if not found then raise exception 'Session expired — please log in again'; end if;
  if p_day is null or p_day !~ '^\d{4}-\d{2}-\d{2}$' then raise exception 'Bad practice day'; end if;
  -- The app syncs every half minute or so; cap one call at 10 minutes so a
  -- bad request can't add hours at once.
  v_add := least(greatest(coalesce(p_add_seconds, 0), 0), 600);

  select coalesce(practice, '{}'::jsonb) into v_practice from v2_kids where id = v_kid_id for update;
  v_total := coalesce((v_practice ->> p_day)::int, 0) + v_add;

  if v_add > 0 then
    v_practice := v_practice || jsonb_build_object(p_day, v_total);
    -- Keep the most recent 90 days.
    if (select count(*) from jsonb_object_keys(v_practice)) > 90 then
      v_practice := (
        select jsonb_object_agg(d, v_practice -> d)
        from (select d from jsonb_object_keys(v_practice) as d order by d desc limit 90) recent
      );
    end if;
    update v2_kids set practice = v_practice, updated_at = v_now where id = v_kid_id;
  end if;
  return v_total;
end;
$$;

grant execute on function v2_kid_add_practice(text, text, int) to anon, authenticated;
