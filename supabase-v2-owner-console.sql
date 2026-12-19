-- =====================================================================
-- The Young Scribe v2 — Owner Console: families list and cancelling codes
-- Run once in the Supabase SQL editor (safe to run again).
-- Both functions only work for a family flagged is_owner.
-- =====================================================================

-- One row per family: name, the invite code they used, when they joined,
-- how many kids, lessons finished, practice minutes in the last 7 days,
-- and when a kid last practiced. No kids' names, PINs or emails.
create or replace function v2_owner_families()
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  v_week_start text := to_char(current_date - 6, 'YYYY-MM-DD');
begin
  if not exists (select 1 from v2_families where id = auth.uid() and is_owner) then
    raise exception 'Not authorized';
  end if;
  return (
    select coalesce(jsonb_agg(row_to_json(f) order by f.created_at desc), '[]'::jsonb)
    from (
      select
        fam.family_name,
        fam.is_owner,
        fam.created_at,
        (select c.code from v2_invite_codes c where c.used_by = fam.id limit 1) as invite_code,
        (select c.note from v2_invite_codes c where c.used_by = fam.id limit 1) as invite_note,
        (select count(*) from v2_kids k where k.family_id = fam.id) as kids,
        (select count(*) from v2_kids k, jsonb_each(coalesce(k.progress, '{}'::jsonb)) p
           where k.family_id = fam.id and coalesce((p.value ->> 'stars')::int, 0) > 0) as lessons_finished,
        (select coalesce(sum(d.value::int), 0) from v2_kids k, jsonb_each_text(coalesce(k.practice, '{}'::jsonb)) d
           where k.family_id = fam.id and d.key >= v_week_start) / 60 as week_minutes,
        (select max(d.key) from v2_kids k, jsonb_each_text(coalesce(k.practice, '{}'::jsonb)) d
           where k.family_id = fam.id and d.value::int > 0) as last_practiced_day
      from v2_families fam
    ) f
  );
end;
$$;

-- Cancel an invite code nobody has used yet. Returns false if it was
-- already used (a used code stays, as the record of who joined with it).
create or replace function v2_cancel_invite_code(p_code text)
returns boolean
language plpgsql
security definer
set search_path = public, extensions
as $$
begin
  if not exists (select 1 from v2_families where id = auth.uid() and is_owner) then
    raise exception 'Not authorized';
  end if;
  delete from v2_invite_codes where code = p_code and used_by is null;
  return found;
end;
$$;

grant execute on function v2_owner_families() to authenticated;
grant execute on function v2_cancel_invite_code(text) to authenticated;
