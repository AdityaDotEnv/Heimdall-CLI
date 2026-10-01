-- ==============================================================================
-- scripts/postgres-init.sql
--
-- Run automatically by the postgres container on first start
-- (mounted at /docker-entrypoint-initdb.d/01-grants.sql).
--
-- Postgres 15+ revokes CREATE on the public schema from non-owner roles by
-- default. AlertStore and ConflictStore both auto-create their tables via
-- SQLAlchemy, which fails with "permission denied for schema public" unless
-- these grants exist. Running this once at container init prevents that.
-- ==============================================================================

-- The POSTGRES_USER role was already created by the official image entrypoint
-- using POSTGRES_USER / POSTGRES_PASSWORD. We just need to grant schema access.
GRANT ALL ON SCHEMA public TO current_user;
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT ALL ON TABLES TO current_user;
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT ALL ON SEQUENCES TO current_user;
