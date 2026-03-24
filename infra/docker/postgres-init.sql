-- ZeroTrustGate — PostgreSQL Initialization
-- Enables required extensions before schema is applied.

CREATE EXTENSION IF NOT EXISTS "uuid-ossp";
CREATE EXTENSION IF NOT EXISTS "pgcrypto";
CREATE EXTENSION IF NOT EXISTS "vector";    -- pgvector for behavioral embeddings
CREATE EXTENSION IF NOT EXISTS "pg_trgm";  -- trigram search for IP/UA pattern matching
