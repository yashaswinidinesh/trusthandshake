PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS principals (
    id TEXT PRIMARY KEY,
    kind TEXT NOT NULL CHECK (kind IN ('human', 'agent')),
    display_name TEXT NOT NULL,
    contact_email TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS owner_profile (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    fields_json TEXT NOT NULL,
    updated_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS connections (
    id TEXT PRIMARY KEY,
    invitation_hash TEXT NOT NULL UNIQUE,
    invite_expires_at INTEGER NOT NULL,
    recipient_id TEXT REFERENCES principals(id),
    session_hash TEXT UNIQUE,
    status TEXT NOT NULL CHECK (status IN ('invited','pending','active','declined','revoked')),
    current_version INTEGER NOT NULL CHECK (current_version >= 1),
    created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS grant_versions (
    connection_id TEXT NOT NULL REFERENCES connections(id),
    version INTEGER NOT NULL CHECK (version >= 1),
    fields_json TEXT NOT NULL,
    expires_at INTEGER NOT NULL,
    created_at INTEGER NOT NULL,
    PRIMARY KEY (connection_id, version)
);
CREATE TABLE IF NOT EXISTS access_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    connection_id TEXT NOT NULL REFERENCES connections(id),
    recipient_id TEXT NOT NULL REFERENCES principals(id),
    grant_version INTEGER NOT NULL,
    field TEXT NOT NULL,
    action TEXT NOT NULL CHECK (action = 'read'),
    decision TEXT NOT NULL CHECK (decision IN ('allow','deny')),
    reason TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    FOREIGN KEY (connection_id, grant_version) REFERENCES grant_versions(connection_id, version)
);
CREATE INDEX IF NOT EXISTS access_events_connection ON access_events(connection_id, id DESC);
CREATE INDEX IF NOT EXISTS connection_status ON connections(status);

-- Optional verification for a new invitation. Absence means legacy/self-reported.
-- Proof code never appears in the invitation URL, profile, or access history.
CREATE TABLE IF NOT EXISTS invitation_proofs (
    connection_id TEXT PRIMARY KEY REFERENCES connections(id),
    method TEXT NOT NULL CHECK (method IN ('pairing','email')),
    code_hash TEXT NOT NULL,
    expected_email TEXT NOT NULL DEFAULT '',
    failed_attempts INTEGER NOT NULL DEFAULT 0 CHECK (failed_attempts BETWEEN 0 AND 5),
    verified_at INTEGER NOT NULL DEFAULT 0
);

-- Independent member accounts. Existing administrator data remains unassigned.
CREATE TABLE IF NOT EXISTS member_accounts (
    id TEXT PRIMARY KEY,
    handle TEXT NOT NULL UNIQUE,
    password_salt TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS member_profiles (
    account_id TEXT PRIMARY KEY REFERENCES member_accounts(id),
    fields_json TEXT NOT NULL,
    updated_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS member_sessions (
    session_hash TEXT PRIMARY KEY,
    account_id TEXT NOT NULL REFERENCES member_accounts(id),
    expires_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS member_session_expiry ON member_sessions(expires_at);
CREATE TABLE IF NOT EXISTS member_connections (
    connection_id TEXT PRIMARY KEY REFERENCES connections(id),
    owner_id TEXT NOT NULL REFERENCES member_accounts(id),
    recipient_account_id TEXT REFERENCES member_accounts(id),
    CHECK (recipient_account_id IS NULL OR owner_id <> recipient_account_id)
);
CREATE INDEX IF NOT EXISTS member_connections_owner ON member_connections(owner_id);
CREATE INDEX IF NOT EXISTS member_connections_recipient ON member_connections(recipient_account_id);

-- Reusable URL-bearing tags. A handout is a normal member connection with a
-- single-use claim and its own versioned grant. No profile or proof in a tag URL.
CREATE TABLE IF NOT EXISTS member_tags (
    id TEXT PRIMARY KEY,
    owner_id TEXT NOT NULL REFERENCES member_accounts(id),
    label TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 0 CHECK (enabled IN (0,1)),
    active_connection_id TEXT REFERENCES connections(id),
    created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS member_tags_owner ON member_tags(owner_id);
CREATE TABLE IF NOT EXISTS member_tag_handouts (
    tag_id TEXT NOT NULL REFERENCES member_tags(id),
    connection_id TEXT NOT NULL UNIQUE REFERENCES member_connections(connection_id),
    created_at INTEGER NOT NULL,
    PRIMARY KEY (tag_id,connection_id)
);
CREATE INDEX IF NOT EXISTS member_tag_handouts_tag ON member_tag_handouts(tag_id,created_at);
