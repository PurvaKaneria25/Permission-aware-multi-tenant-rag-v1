-- Enable pgvector extension
CREATE EXTENSION IF NOT EXISTS vector;
CREATE EXTENSION IF NOT EXISTS "uuid-ossp";

-- Security Design: Non-owner application role
-- Table owners and superusers bypass RLS by default.
-- The API service MUST connect using this restricted app_role.
DO
$do$
BEGIN
   IF NOT EXISTS (
      SELECT FROM pg_catalog.pg_roles WHERE rolname = 'app_role'
   ) THEN
      CREATE ROLE app_role WITH LOGIN PASSWORD 'app_secure_password' NOINHERIT;
   END IF;
END
$do$;

GRANT CONNECT ON DATABASE rag_db TO app_role;
GRANT USAGE ON SCHEMA public TO app_role;

-- Grant standard permissions to app_role on current and future tables/sequences
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO app_role;
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT USAGE, SELECT ON SEQUENCES TO app_role;
