-- A report over the dashboard's limits is refused: when, and why, until one
-- is accepted again. refusal_notified_at is when an alert last said so, and
-- is kept after that, so that a server cannot cause one alert after another.
ALTER TABLE agents ADD COLUMN refused_at INTEGER;
ALTER TABLE agents ADD COLUMN refused_reason TEXT CHECK (refused_reason IN ('too_large', 'too_many', 'invalid'));
ALTER TABLE agents ADD COLUMN refusal_notified_at INTEGER;

-- match_attempts counts the matchings of this report that started and never
-- ended, so that a report that kills the dashboard is not matched again at
-- every start.
ALTER TABLE latest_reports ADD COLUMN match_attempts INTEGER NOT NULL DEFAULT 0 CHECK (match_attempts >= 0);

-- A third kind of alert, for refused reports. A CHECK cannot be changed in
-- place, so the table is copied; alerts already sent stay sent.
CREATE TABLE alerts_new (
	agent_id      TEXT    NOT NULL REFERENCES agents (id) ON DELETE CASCADE,
	kind          TEXT    NOT NULL CHECK (kind IN ('emergency', 'stale', 'refused')),
	vulnerability TEXT    NOT NULL,
	raised_at     INTEGER NOT NULL,
	notified_at   INTEGER,
	CHECK ((kind = 'emergency') = (vulnerability != '')),
	PRIMARY KEY (agent_id, kind, vulnerability)
) STRICT;

INSERT INTO alerts_new (agent_id, kind, vulnerability, raised_at, notified_at)
	SELECT agent_id, kind, vulnerability, raised_at, notified_at FROM alerts;
DROP TABLE alerts;
ALTER TABLE alerts_new RENAME TO alerts;
