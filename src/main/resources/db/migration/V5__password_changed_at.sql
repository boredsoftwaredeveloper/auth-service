-- When the password last changed through a reset. A sign-in session that began before this moment is no longer trusted
-- (see PasswordChangedFilter), so a reset also ends a login cookie someone else may hold. Null until the first reset.
ALTER TABLE user_account ADD COLUMN password_changed_at timestamptz;
