-- =====================================================================
-- The Young Scribe v2 — only the owner flag set in the SQL editor counts
-- Run once in the Supabase SQL editor (safe to run again).
--
-- Families may update their own v2_families row (to change their Parent
-- PIN), but the old rule let them change ANY column of it, including
-- is_owner. This limits what a signed-in parent can change to the Parent
-- PIN and family name. Owner status can then only be set here, in the
-- SQL editor, which runs as the database owner and is not affected.
-- =====================================================================

revoke update on v2_families from anon, authenticated;
grant update (admin_pin, family_name) on v2_families to authenticated;

-- Check: only the families you made owner should be listed.
select family_name, is_owner from v2_families where is_owner;
