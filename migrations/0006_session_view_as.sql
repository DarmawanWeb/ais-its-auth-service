-- 0006_session_view_as — super admins view the platform as an organization role (0.2.2).
--
-- POST /auth/view-as { orgId, role } turns the caller's session into a view:
-- org_id becomes the viewed organization, view_as_role the viewed role
-- (org_admin, fleet_manager, authority or viewer; never super_admin), and
-- every access token of the session — the one returned, and every refresh
-- until POST /auth/view-as/exit — carries exactly that role in that
-- organization, so every service enforces that role's permissions. The
-- subject stays the super admin's own user id (audit records name the real
-- person). view_as_return_org_id is the organization that was active before
-- the view (NULL: none); the exit makes it active again when it still exists
-- and clears the three columns.
--
-- view_as_return_org_id has no foreign key on purpose: deleting an
-- organization locks it and then updates the sessions referencing it, while an
-- exit locks its session first; with a foreign key action on this column the
-- two could deadlock. The exit checks that the organization still exists.
--
-- Nullable columns without a default (no table rewrite): 0.2.1 replicas keep
-- working on this schema and simply ignore the view (see the README).

ALTER TABLE sessions ADD COLUMN view_as_role text;
ALTER TABLE sessions ADD COLUMN view_as_started_at timestamptz;
ALTER TABLE sessions ADD COLUMN view_as_return_org_id uuid;

ALTER TABLE sessions ADD CONSTRAINT sessions_view_as_role_check
  CHECK (view_as_role IN ('org_admin', 'fleet_manager', 'authority', 'viewer'));
ALTER TABLE sessions ADD CONSTRAINT sessions_view_as_started_check
  CHECK ((view_as_role IS NULL) = (view_as_started_at IS NULL));
ALTER TABLE sessions ADD CONSTRAINT sessions_view_as_return_org_check
  CHECK (view_as_return_org_id IS NULL OR view_as_role IS NOT NULL);
