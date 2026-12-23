-- Restrict direct license edits to authenticated admins and only the saved license-detail fields.
revoke update on table public.licenses from anon, authenticated;
grant update (license_no, tin, owner, biz, type, issue, expiry, hc)
  on table public.licenses to authenticated;

drop policy if exists licenses_admin_update on public.licenses;
create policy licenses_admin_update
  on public.licenses
  for update
  to authenticated
  using (public.is_admin())
  with check (public.is_admin());

notify pgrst, 'reload schema';
