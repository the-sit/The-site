-- Fail closed for future public-schema objects created by postgres.
ALTER DEFAULT PRIVILEGES FOR ROLE postgres IN SCHEMA public
  REVOKE ALL ON TABLES FROM anon, authenticated;
ALTER DEFAULT PRIVILEGES FOR ROLE postgres IN SCHEMA public
  REVOKE ALL ON SEQUENCES FROM anon, authenticated;
ALTER DEFAULT PRIVILEGES FOR ROLE postgres IN SCHEMA public
  REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC, anon, authenticated;

-- Remove ambient client privileges. RLS remains the row-level authorization layer.
REVOKE ALL PRIVILEGES ON TABLE
  public.bills,
  public.licenses,
  public.login_activity,
  public.payments,
  public.profiles,
  public.settings
FROM anon, authenticated;

-- App clients can read only through authenticated RLS policies.
GRANT SELECT ON TABLE
  public.bills,
  public.licenses,
  public.login_activity,
  public.payments,
  public.profiles,
  public.settings
TO authenticated;

-- Ordinary client writes are limited to the exact fields the app uses.
GRANT INSERT (user_id, license_no, tin, owner, biz, type, issue, expiry, hc)
  ON TABLE public.licenses TO authenticated;
GRANT UPDATE (license_no, tin, owner, biz, type, issue, expiry, hc)
  ON TABLE public.licenses TO authenticated;
GRANT UPDATE (status, pay_later, license_price)
  ON TABLE public.profiles TO authenticated;
GRANT UPDATE (value)
  ON TABLE public.settings TO authenticated;
