-- goBastion - PostgreSQL Schema
-- Use this if the app user does not have CREATE TABLE / ALTER permissions.
-- Run as a superuser or a user with schema privileges.
--
-- Usage:
--   psql -h <host> -U <admin> -d <dbname> -f postgres.sql

-- ── Extensions ───────────────────────────────────────────────────────────────
CREATE EXTENSION IF NOT EXISTS "uuid-ossp";

-- ── bastion_instances ───────────────────────────────────────────────────────
-- Stores per-instance configuration (DB is the source of truth for config).
-- The Config column holds a JSON-encoded copy of the full configuration
-- (everything except bootstrap DB connection params).
CREATE TABLE IF NOT EXISTS bastion_instances (
    instance_id text PRIMARY KEY,
    role        text NOT NULL DEFAULT 'master',  -- 'master' or 'slave'
    config      text,                            -- JSON-encoded config
    created_at  timestamptz,
    updated_at  timestamptz
);

-- ── active_sessions ──────────────────────────────────────────────────────────
-- Tracks authenticated sessions currently running on this bastion instance.
-- Used for instance-wide max_concurrent_sessions enforcement.
CREATE TABLE IF NOT EXISTS active_sessions (
    session_id  text PRIMARY KEY,
    instance_id text NOT NULL,
    username    text NOT NULL,
    pid         bigint NOT NULL,
    process_identity varchar(80) NOT NULL DEFAULT '',
    kind        text NOT NULL,
    kill_requested_by varchar(64) NOT NULL DEFAULT '',
    target      varchar(255) NOT NULL DEFAULT '',
    source_ip   varchar(64) NOT NULL DEFAULT '',
    last_activity_at timestamptz,
    created_at  timestamptz,
    updated_at  timestamptz
);
CREATE INDEX IF NOT EXISTS idx_active_sessions_instance_id ON active_sessions (instance_id);
CREATE INDEX IF NOT EXISTS idx_active_sessions_username ON active_sessions (username);

-- ── users ────────────────────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS users (
    id              uuid PRIMARY KEY,
    username        text NOT NULL,
    role            text NOT NULL,
    enabled         boolean NOT NULL DEFAULT true,
    revocation_epoch bigint NOT NULL DEFAULT 0,
    system_user     boolean NOT NULL DEFAULT false,
    osh_only        boolean NOT NULL DEFAULT false,
    super_owner     boolean NOT NULL DEFAULT false,
    last_login_from text,
    last_login_at   timestamptz,
    totp_secret     text,
    totp_enabled    boolean NOT NULL DEFAULT false,
    totp_last_step  bigint NOT NULL DEFAULT 0,
    mfa_window_start bigint NOT NULL DEFAULT 0,
    mfa_window_attempts integer NOT NULL DEFAULT 0,
    password_hash   text,
    backup_codes    text,
    created_at      timestamptz,
    updated_at      timestamptz,
    deleted_at      timestamptz
);
CREATE INDEX IF NOT EXISTS idx_username_deletedat ON users (username, deleted_at);
CREATE INDEX IF NOT EXISTS idx_users_deleted_at ON users (deleted_at);
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM users WHERE deleted_at IS NULL GROUP BY lower(username) HAVING count(*) > 1) THEN
        RAISE EXCEPTION 'cannot create active username unique index: duplicate active usernames exist; resolve them manually (no data was deleted)';
    END IF;
END $$;
CREATE UNIQUE INDEX IF NOT EXISTS uq_active_users_username ON users (lower(username)) WHERE deleted_at IS NULL;

-- ── groups ───────────────────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS groups (
    id           uuid PRIMARY KEY,
    name         text NOT NULL,
    mfa_required boolean NOT NULL DEFAULT false,
    created_at   timestamptz,
    updated_at   timestamptz,
    deleted_at   timestamptz
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_groupname_deletedat ON groups (name, deleted_at);
CREATE INDEX IF NOT EXISTS idx_groups_deleted_at ON groups (deleted_at);
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM groups WHERE deleted_at IS NULL GROUP BY name HAVING count(*) > 1) THEN
        RAISE EXCEPTION 'cannot create active group-name unique index: duplicate active group names exist; resolve them manually (no data was deleted)';
    END IF;
END $$;
CREATE UNIQUE INDEX IF NOT EXISTS uq_active_groups_name ON groups (name) WHERE deleted_at IS NULL;

-- ── user_groups ──────────────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS user_groups (
    id         uuid PRIMARY KEY,
    user_id    uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    group_id   uuid NOT NULL REFERENCES groups(id),
    role       text NOT NULL,
    created_at timestamptz,
    updated_at timestamptz,
    deleted_at timestamptz
);
CREATE INDEX IF NOT EXISTS idx_user_groups_user_id ON user_groups (user_id);
CREATE INDEX IF NOT EXISTS idx_user_groups_group_id ON user_groups (group_id);
CREATE INDEX IF NOT EXISTS idx_user_groups_deleted_at ON user_groups (deleted_at);
CREATE INDEX IF NOT EXISTS idx_user_group_lookup ON user_groups (user_id, group_id) WHERE deleted_at IS NULL;
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM user_groups WHERE deleted_at IS NULL GROUP BY user_id, group_id HAVING count(*) > 1) THEN
        RAISE EXCEPTION 'cannot create active membership unique index: duplicate active memberships exist; resolve them manually (no data was deleted)';
    END IF;
END $$;
CREATE UNIQUE INDEX IF NOT EXISTS uq_active_user_groups_membership ON user_groups (user_id, group_id) WHERE deleted_at IS NULL;

-- ── ingress_keys ─────────────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS ingress_keys (
    id           uuid PRIMARY KEY,
    user_id      uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    key          text NOT NULL,
    type         text NOT NULL,
    size         integer NOT NULL,
    fingerprint  text NOT NULL,
    comment      text,
    expires_at   timestamptz,
    piv_attested boolean NOT NULL DEFAULT false,
    created_at   timestamptz,
    updated_at   timestamptz,
    deleted_at   timestamptz
);
CREATE INDEX IF NOT EXISTS idx_ingress_keys_user_id ON ingress_keys (user_id);
CREATE INDEX IF NOT EXISTS idx_ingress_keys_deleted_at ON ingress_keys (deleted_at);
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM ingress_keys WHERE deleted_at IS NULL GROUP BY user_id, fingerprint HAVING count(*) > 1) THEN
        RAISE EXCEPTION 'cannot create active ingress-key unique index: duplicate active user fingerprints exist; resolve them manually (no data was deleted)';
    END IF;
END $$;
CREATE UNIQUE INDEX IF NOT EXISTS uq_active_ingress_keys_fingerprint ON ingress_keys (user_id, fingerprint) WHERE deleted_at IS NULL;

-- ── self_egress_keys ─────────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS self_egress_keys (
    id          uuid PRIMARY KEY,
    user_id     uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    pub_key     text NOT NULL,
    priv_key    text NOT NULL,
    type        text NOT NULL,
    size        integer NOT NULL,
    fingerprint text NOT NULL,
    created_at  timestamptz,
    updated_at  timestamptz,
    deleted_at  timestamptz
);
CREATE INDEX IF NOT EXISTS idx_self_egress_keys_user_id ON self_egress_keys (user_id);
CREATE INDEX IF NOT EXISTS idx_self_egress_keys_deleted_at ON self_egress_keys (deleted_at);

-- ── group_egress_keys ────────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS group_egress_keys (
    id          uuid PRIMARY KEY,
    group_id    uuid NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
    pub_key     text NOT NULL,
    priv_key    text NOT NULL,
    type        text NOT NULL,
    size        integer NOT NULL,
    fingerprint text NOT NULL,
    created_at  timestamptz,
    updated_at  timestamptz,
    deleted_at  timestamptz
);
CREATE INDEX IF NOT EXISTS idx_group_egress_keys_group_id ON group_egress_keys (group_id);
CREATE INDEX IF NOT EXISTS idx_group_egress_keys_deleted_at ON group_egress_keys (deleted_at);

-- ── self_accesses ────────────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS self_accesses (
    id             uuid PRIMARY KEY,
    user_id        uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    username       text NOT NULL,
    server         text NOT NULL,
    port           bigint NOT NULL,
    protocol       text NOT NULL DEFAULT 'ssh',
    comment        text,
    allowed_from   text,
    expires_at     timestamptz,
    last_connection timestamptz,
    created_at     timestamptz,
    updated_at     timestamptz,
    deleted_at     timestamptz
);
CREATE INDEX IF NOT EXISTS idx_self_accesses_user_id ON self_accesses (user_id);
CREATE INDEX IF NOT EXISTS idx_self_accesses_deleted_at ON self_accesses (deleted_at);
CREATE INDEX IF NOT EXISTS idx_self_access_lookup ON self_accesses (user_id, server, port, username, protocol) WHERE deleted_at IS NULL;

-- ── group_accesses ───────────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS group_accesses (
    id              uuid PRIMARY KEY,
    group_id        uuid NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
    username        text NOT NULL,
    server          text NOT NULL,
    port            bigint NOT NULL,
    protocol        text NOT NULL DEFAULT 'ssh',
    comment         text,
    allowed_from    text,
    expires_at      timestamptz,
    last_connection timestamptz,
    created_at      timestamptz,
    updated_at      timestamptz,
    deleted_at      timestamptz
);
CREATE INDEX IF NOT EXISTS idx_group_accesses_group_id ON group_accesses (group_id);
CREATE INDEX IF NOT EXISTS idx_group_accesses_deleted_at ON group_accesses (deleted_at);
CREATE INDEX IF NOT EXISTS idx_group_access_lookup ON group_accesses (group_id, server, port, username, protocol) WHERE deleted_at IS NULL;

-- ── group_guest_accesses ─────────────────────────────────────────────────────
-- Granular per-user, per-server guest access grants.
-- A guest-role user can only connect to servers listed in their grants.
CREATE TABLE IF NOT EXISTS group_guest_accesses (
    id            uuid PRIMARY KEY,
    group_id      uuid NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
    user_id       uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    username      text NOT NULL,
    server        text NOT NULL,
    port          bigint NOT NULL,
    protocol      text NOT NULL DEFAULT 'ssh',
    comment       text,
    allowed_from  text,
    expires_at    timestamptz,
    created_at    timestamptz,
    updated_at    timestamptz,
    deleted_at    timestamptz
);
CREATE INDEX IF NOT EXISTS idx_group_guest_accesses_group_id ON group_guest_accesses (group_id);
CREATE INDEX IF NOT EXISTS idx_group_guest_accesses_user_id ON group_guest_accesses (user_id);
CREATE INDEX IF NOT EXISTS idx_group_guest_accesses_deleted_at ON group_guest_accesses (deleted_at);

-- ── aliases ──────────────────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS aliases (
    id          uuid PRIMARY KEY,
    resolve_from text NOT NULL,
    host        text NOT NULL,
    user_id     uuid REFERENCES users(id) ON DELETE CASCADE,
    group_id    uuid REFERENCES groups(id) ON DELETE CASCADE,
    created_at  timestamptz,
    updated_at  timestamptz,
    deleted_at  timestamptz
);
CREATE INDEX IF NOT EXISTS idx_aliases_user_id ON aliases (user_id);
CREATE INDEX IF NOT EXISTS idx_aliases_group_id ON aliases (group_id);
CREATE INDEX IF NOT EXISTS idx_aliases_deleted_at ON aliases (deleted_at);
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM aliases WHERE deleted_at IS NULL AND user_id IS NOT NULL GROUP BY user_id, lower(resolve_from) HAVING count(*) > 1) THEN
        RAISE EXCEPTION 'cannot create personal alias unique index: duplicate active personal aliases exist; resolve them manually (no data was deleted)';
    END IF;
    IF EXISTS (SELECT 1 FROM aliases WHERE deleted_at IS NULL AND group_id IS NOT NULL GROUP BY group_id, lower(resolve_from) HAVING count(*) > 1) THEN
        RAISE EXCEPTION 'cannot create group alias unique index: duplicate active group aliases exist; resolve them manually (no data was deleted)';
    END IF;
END $$;
CREATE UNIQUE INDEX IF NOT EXISTS uq_active_aliases_user ON aliases (user_id, lower(resolve_from)) WHERE deleted_at IS NULL AND user_id IS NOT NULL;
CREATE UNIQUE INDEX IF NOT EXISTS uq_active_aliases_group ON aliases (group_id, lower(resolve_from)) WHERE deleted_at IS NULL AND group_id IS NOT NULL;

-- ── self_db_accesses ─────────────────────────────────────────────────────────
-- Supported protocols in the bundled container image: mysql, postgres, redis.
-- Passwords are encrypted when EGRESS_ENC_KEY is configured; otherwise they are stored as plaintext.
CREATE TABLE IF NOT EXISTS self_db_accesses (
    id              uuid PRIMARY KEY,
    user_id         uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    host            text NOT NULL,
    port            bigint NOT NULL,
    protocol        text NOT NULL,
    username        text NOT NULL,
    password        text,
    "database"      text,
    comment         text,
    allowed_from    text,
    expires_at      timestamptz,
    last_connection timestamptz,
    created_at      timestamptz,
    updated_at      timestamptz,
    deleted_at      timestamptz
);
CREATE INDEX IF NOT EXISTS idx_self_db_accesses_user_id ON self_db_accesses (user_id);
CREATE INDEX IF NOT EXISTS idx_self_db_accesses_deleted_at ON self_db_accesses (deleted_at);
CREATE INDEX IF NOT EXISTS idx_self_db_access_lookup ON self_db_accesses (user_id, host, port, username, protocol) WHERE deleted_at IS NULL;

-- ── group_db_accesses ────────────────────────────────────────────────────────
-- Supported protocols in the bundled container image: mysql, postgres, redis.
-- Passwords are encrypted when EGRESS_ENC_KEY is configured; otherwise they are stored as plaintext.
CREATE TABLE IF NOT EXISTS group_db_accesses (
    id              uuid PRIMARY KEY,
    group_id        uuid NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
    host            text NOT NULL,
    port            bigint NOT NULL,
    protocol        text NOT NULL,
    username        text NOT NULL,
    password        text,
    "database"      text,
    comment         text,
    allowed_from    text,
    expires_at      timestamptz,
    last_connection timestamptz,
    created_at      timestamptz,
    updated_at      timestamptz,
    deleted_at      timestamptz
);
CREATE INDEX IF NOT EXISTS idx_group_db_accesses_group_id ON group_db_accesses (group_id);
CREATE INDEX IF NOT EXISTS idx_group_db_accesses_deleted_at ON group_db_accesses (deleted_at);
CREATE INDEX IF NOT EXISTS idx_group_db_access_lookup ON group_db_accesses (group_id, host, port, username, protocol) WHERE deleted_at IS NULL;

-- ── group_guest_db_accesses ──────────────────────────────────────────────────
-- Granular per-user, per-database guest access grants.
-- A guest-role user can only connect to database targets listed in their grants.
-- Supported protocols in the bundled container image: mysql, postgres, redis.
-- Passwords are encrypted when EGRESS_ENC_KEY is configured; otherwise they are stored as plaintext.
CREATE TABLE IF NOT EXISTS group_guest_db_accesses (
    id           uuid PRIMARY KEY,
    group_id     uuid NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
    user_id      uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    host         text NOT NULL,
    port         bigint NOT NULL,
    protocol     text NOT NULL,
    username     text NOT NULL,
    password     text,
    "database"   text,
    comment      text,
    allowed_from text,
    expires_at   timestamptz,
    created_at   timestamptz,
    updated_at   timestamptz,
    deleted_at   timestamptz
);
CREATE INDEX IF NOT EXISTS idx_group_guest_db_accesses_group_id ON group_guest_db_accesses (group_id);
CREATE INDEX IF NOT EXISTS idx_group_guest_db_accesses_user_id ON group_guest_db_accesses (user_id);
CREATE INDEX IF NOT EXISTS idx_group_guest_db_accesses_deleted_at ON group_guest_db_accesses (deleted_at);

-- ── database_aliases ─────────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS database_aliases (
    id           uuid PRIMARY KEY,
    resolve_from text NOT NULL,
    host         text NOT NULL,
    port         bigint NOT NULL,
    protocol     text NOT NULL,
    user_id      uuid REFERENCES users(id) ON DELETE CASCADE,
    group_id     uuid REFERENCES groups(id) ON DELETE CASCADE,
    created_at   timestamptz,
    updated_at   timestamptz,
    deleted_at   timestamptz
);
CREATE INDEX IF NOT EXISTS idx_database_aliases_user_id ON database_aliases (user_id);
CREATE INDEX IF NOT EXISTS idx_database_aliases_group_id ON database_aliases (group_id);
CREATE INDEX IF NOT EXISTS idx_database_aliases_deleted_at ON database_aliases (deleted_at);
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM database_aliases WHERE deleted_at IS NULL AND user_id IS NOT NULL GROUP BY user_id, lower(resolve_from) HAVING count(*) > 1) THEN
        RAISE EXCEPTION 'cannot create personal database-alias unique index: duplicate active personal database aliases exist; resolve them manually (no data was deleted)';
    END IF;
    IF EXISTS (SELECT 1 FROM database_aliases WHERE deleted_at IS NULL AND group_id IS NOT NULL GROUP BY group_id, lower(resolve_from) HAVING count(*) > 1) THEN
        RAISE EXCEPTION 'cannot create group database-alias unique index: duplicate active group database aliases exist; resolve them manually (no data was deleted)';
    END IF;
END $$;
CREATE UNIQUE INDEX IF NOT EXISTS uq_active_database_aliases_user ON database_aliases (user_id, lower(resolve_from)) WHERE deleted_at IS NULL AND user_id IS NOT NULL;
CREATE UNIQUE INDEX IF NOT EXISTS uq_active_database_aliases_group ON database_aliases (group_id, lower(resolve_from)) WHERE deleted_at IS NULL AND group_id IS NOT NULL;

-- ── ssh_host_keys ────────────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS ssh_host_keys (
    type       text PRIMARY KEY,
    private_key bytea,
    public_key  bytea
);

-- ── known_hosts_entries ──────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS known_hosts_entries (
    id         uuid PRIMARY KEY,
    user_id    uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    entry      text NOT NULL,
    created_at timestamptz,
    updated_at timestamptz,
    deleted_at timestamptz
);
CREATE INDEX IF NOT EXISTS idx_known_hosts_entries_user_id ON known_hosts_entries (user_id);
CREATE INDEX IF NOT EXISTS idx_known_hosts_entries_deleted_at ON known_hosts_entries (deleted_at);
CREATE UNIQUE INDEX IF NOT EXISTS unique_user_entry ON known_hosts_entries (user_id, entry) WHERE deleted_at IS NULL;

-- ── piv_trust_anchors ────────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS piv_trust_anchors (
    id          uuid PRIMARY KEY,
    name        text NOT NULL,
    cert_pem    text NOT NULL,
    added_by_id uuid NOT NULL REFERENCES users(id),
    created_at  timestamptz,
    updated_at  timestamptz,
    deleted_at  timestamptz
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_piv_trust_anchors_name ON piv_trust_anchors (name);
CREATE INDEX IF NOT EXISTS idx_piv_trust_anchors_deleted_at ON piv_trust_anchors (deleted_at);

-- ── realms ───────────────────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS realms (
    id            uuid PRIMARY KEY,
    name          text NOT NULL,
    bastion_host  text NOT NULL,
    bastion_port  bigint NOT NULL DEFAULT 22,
    allowed_from  text NOT NULL,
    public_key    text NOT NULL,
    enabled       boolean NOT NULL DEFAULT true,
    created_by_id uuid NOT NULL REFERENCES users(id),
    created_at    timestamptz,
    updated_at    timestamptz,
    deleted_at    timestamptz
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_realms_name ON realms (name);
CREATE INDEX IF NOT EXISTS idx_realms_deleted_at ON realms (deleted_at);

-- ── restricted_command_grants ────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS restricted_command_grants (
    id            uuid PRIMARY KEY,
    user_id       uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    command       text NOT NULL,
    granted_by_id uuid NOT NULL REFERENCES users(id),
    created_at    timestamptz,
    updated_at    timestamptz,
    deleted_at    timestamptz
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_user_command_grant ON restricted_command_grants (user_id, command, deleted_at);
CREATE INDEX IF NOT EXISTS idx_restricted_command_grants_deleted_at ON restricted_command_grants (deleted_at);

-- ── PRAGMA equivalents (PostgreSQL) ──────────────────────────────────────────
-- WAL is the default for PostgreSQL, no equivalent needed.
-- Connection pooling should be configured in the application or via PgBouncer.

-- ── Done ─────────────────────────────────────────────────────────────────────
-- Grant the goBastion app user SELECT/INSERT/UPDATE/DELETE on all tables:
--   GRANT USAGE ON SCHEMA public TO gobastion;
--   GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO gobastion;
--   ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO gobastion;
