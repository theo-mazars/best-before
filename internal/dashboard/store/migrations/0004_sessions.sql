-- Sessions get an ID, a kind, and the address and browser that logged in.
-- Existing ones are dropped: everyone logs in once after this migration.
-- When a session expires is not stored: it follows the configuration.
DROP TABLE sessions;

CREATE TABLE sessions (
	id           TEXT    NOT NULL PRIMARY KEY CHECK (length(id) = 26),
	user_id      TEXT    NOT NULL REFERENCES users (id) ON DELETE CASCADE,
	created_at   INTEGER NOT NULL,
	last_seen_at INTEGER NOT NULL,
	remembered   INTEGER NOT NULL CHECK (remembered IN (0, 1)),
	ip           TEXT    NOT NULL CHECK (length(ip) <= 64),
	user_agent   TEXT    NOT NULL CHECK (length(user_agent) <= 512)
) STRICT;

CREATE INDEX sessions_user_id ON sessions (user_id);

-- Every token a session has had, oldest first, as hashes only. The replaced
-- ones are kept to recognise a stolen token when it is used again.
CREATE TABLE session_tokens (
	seq        INTEGER NOT NULL PRIMARY KEY,
	token_hash BLOB    NOT NULL UNIQUE CHECK (length(token_hash) = 32),
	session_id TEXT    NOT NULL REFERENCES sessions (id) ON DELETE CASCADE,
	created_at INTEGER NOT NULL,
	used_at    INTEGER
) STRICT;

CREATE INDEX session_tokens_session_id ON session_tokens (session_id);
