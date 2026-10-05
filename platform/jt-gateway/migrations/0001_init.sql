-- 0001_init.sql — the platform's initial schema.
--
-- Applied migrations are immutable. If this file is edited after it has run
-- anywhere, the migration runner refuses to start because the recorded
-- checksum no longer matches. Change the schema by adding 0002, 0003, ...
--
-- Requires PostGIS (the deployment uses postgis/postgis:16-3.4). The location
-- table's geometry column is a geography, not a pair of doubles, because every
-- query the console will actually run is spatial: "which vehicles are inside
-- this depot", "how far did this trip travel", "snap this track to a road".
-- Retrofitting that onto latitude/longitude columns in a live table with a
-- billion rows is a migration nobody wants to schedule.
--
-- Every table carrying data has tenant_id. The platform is single-tenant in
-- practice today. Adding tenant isolation to a live telematics database later
-- means rewriting every row, every index and every query under load.

CREATE EXTENSION IF NOT EXISTS postgis;

-- --------------------------------------------------------------------------
-- tenant
-- --------------------------------------------------------------------------

CREATE TABLE IF NOT EXISTS tenant (
    id         text PRIMARY KEY,
    name       text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);

-- The gateway stamps "default" on every event when no tenant is configured, so
-- the row has to exist before the first frame arrives.
INSERT INTO tenant (id, name)
VALUES ('default', 'Default tenant')
ON CONFLICT (id) DO NOTHING;

-- --------------------------------------------------------------------------
-- device
--
-- Keyed by IMEI. The requirement documents call the 15-digit IMEI "the sole
-- identifier in the ecosystem": not the SIM, not the ICCID, not a vendor
-- terminal id. ICCID and MSISDN are reported attributes and are stored as
-- such, never as keys — a SIM swap must not create a second device.
-- --------------------------------------------------------------------------

CREATE TABLE IF NOT EXISTS device (
    imei            char(15) PRIMARY KEY CHECK (imei ~ '^[0-9]{15}$'),
    tenant_id       text NOT NULL REFERENCES tenant (id),
    variant         text NOT NULL DEFAULT 'unspecified',
    profile_id      text NOT NULL DEFAULT '',
    profile_version text NOT NULL DEFAULT '',
    iccid           text,
    msisdn          text,
    firmware        text,
    first_seen      timestamptz NOT NULL,
    last_seen       timestamptz NOT NULL,
    state           text NOT NULL DEFAULT 'unknown'
);

CREATE INDEX IF NOT EXISTS device_tenant_last_seen_idx
    ON device (tenant_id, last_seen DESC);

-- Fleet health: "which devices have gone quiet" is the single most-run console
-- query, and it is a scan of exactly this partial index.
CREATE INDEX IF NOT EXISTS device_tenant_state_idx
    ON device (tenant_id, state, last_seen DESC);

-- --------------------------------------------------------------------------
-- device_credential — the most operationally critical table in the platform.
--
-- A device registers ONCE in its life. The platform issues an authentication
-- code, the device writes it to flash, and it replays that code on every
-- reconnect for years. There is no remote re-registration path: a device that
-- believes it is registered will never send 0x0100 again. Lose this table and
-- every device in the field becomes permanently unauthenticatable, recoverable
-- only by physically visiting each vehicle.
--
-- Consequences encoded here:
--
--   * No foreign key to device. The credential must survive a device row being
--     deleted, re-imported, or reassigned between tenants. It outlives every
--     other fact the platform holds about the device.
--   * The code is stored as issued rather than hashed. This is a deliberate
--     trade-off, not an oversight: the code is a bearer token that JT/T 808
--     transmits in cleartext on every reconnect, so hashing defends against
--     nothing the actual threat model contains (network observation), while
--     destroying the one recovery path that exists — reading the code back out
--     to re-flash a device whose storage failed. The mitigation is encryption
--     at rest plus column-level grants, not a one-way hash.
--   * Every issue is also appended to device_credential_history, so a rotation
--     can be traced and an accidental overwrite can be undone.
-- --------------------------------------------------------------------------

CREATE TABLE IF NOT EXISTS device_credential (
    imei      char(15) PRIMARY KEY CHECK (imei ~ '^[0-9]{15}$'),
    tenant_id text NOT NULL REFERENCES tenant (id),
    auth_code text NOT NULL CHECK (auth_code <> ''),
    issued_at timestamptz NOT NULL,
    issued_by text NOT NULL DEFAULT 'gateway',
    rotations integer NOT NULL DEFAULT 0
);

-- Authentication is on the reconnect hot path: a fleet-wide reconnect storm
-- after a carrier outage is tens of thousands of these lookups in a few
-- seconds. The primary key serves the by-IMEI lookup; this one serves the
-- console's "credentials issued recently" audit view.
CREATE INDEX IF NOT EXISTS device_credential_tenant_issued_idx
    ON device_credential (tenant_id, issued_at DESC);

CREATE TABLE IF NOT EXISTS device_credential_history (
    seq           bigserial PRIMARY KEY,
    imei          char(15) NOT NULL,
    tenant_id     text NOT NULL,
    auth_code     text NOT NULL,
    issued_at     timestamptz NOT NULL,
    issued_by     text NOT NULL,
    superseded_at timestamptz
);

CREATE INDEX IF NOT EXISTS device_credential_history_imei_idx
    ON device_credential_history (imei, issued_at DESC);

-- --------------------------------------------------------------------------
-- session
--
-- One row per TCP connection, not per device. A device that reconnects gets a
-- new row, which is what makes "this device flaps every 90 seconds" a query
-- rather than a log-grep exercise.
-- --------------------------------------------------------------------------

CREATE TABLE IF NOT EXISTS session (
    id              text PRIMARY KEY,
    tenant_id       text NOT NULL,
    imei            text NOT NULL DEFAULT '',
    node_id         text NOT NULL DEFAULT '',
    remote_addr     text NOT NULL DEFAULT '',
    profile_version text NOT NULL DEFAULT '',
    started_at      timestamptz NOT NULL,
    ended_at        timestamptz,
    close_reason    text
);

CREATE INDEX IF NOT EXISTS session_imei_started_idx
    ON session (imei, started_at DESC);

-- Live sessions on this node. Partial, because the open set is a rounding
-- error next to the historical set after a week of operation.
CREATE INDEX IF NOT EXISTS session_open_idx
    ON session (node_id, started_at DESC)
    WHERE ended_at IS NULL;

-- --------------------------------------------------------------------------
-- location — the high-volume table.
--
-- Partitioned monthly by ts. At 100k devices reporting every 10 seconds this
-- table gains roughly 26 billion rows a year; retention, vacuum and index
-- maintenance are only tractable per-partition. Dropping a month must be a
-- DROP TABLE, never a DELETE.
--
-- The partition key is ts (device time), not received_at, because every query
-- the console and the API run is "what did this vehicle do between these two
-- times" in the device's frame of reference. Partitioning on received_at would
-- make the common query cross every partition.
-- --------------------------------------------------------------------------

CREATE TABLE IF NOT EXISTS location (
    event_id      uuid NOT NULL,
    tenant_id     text NOT NULL,
    imei          char(15) NOT NULL,
    ts            timestamptz NOT NULL,
    received_at   timestamptz NOT NULL,
    -- Device clock drift is expected, not exceptional: the protocol carries no
    -- timezone, the vendor default is UTC+8, and devices record for long
    -- periods with no fix. Storing the skew makes "this device's clock is
    -- wrong" a query instead of a forensic exercise.
    clock_skew_ms bigint NOT NULL DEFAULT 0,
    geom          geography(Point, 4326),
    speed_kph     double precision NOT NULL DEFAULT 0,
    heading       smallint NOT NULL DEFAULT 0,
    altitude_m    integer NOT NULL DEFAULT 0,
    fixed         boolean NOT NULL DEFAULT false,
    alarm_bits    bigint NOT NULL DEFAULT 0,
    status_bits   bigint NOT NULL DEFAULT 0,
    extras        jsonb,
    profile_id    text NOT NULL DEFAULT '',
    -- The partition key must be part of every unique constraint, hence the
    -- composite. event_id alone is unique in practice; it is derived from
    -- (tenant, imei, ts, sequence) so that a device retransmitting a report
    -- lands on the same row instead of duplicating the track.
    PRIMARY KEY (event_id, ts)
) PARTITION BY RANGE (ts);

-- The query that actually runs: one vehicle's track over a time window,
-- newest first. Everything else is a reporting query that can afford a scan.
CREATE INDEX IF NOT EXISTS location_imei_ts_idx ON location (imei, ts DESC);

-- Spatial predicates: geofence containment, depot proximity, corridor search.
CREATE INDEX IF NOT EXISTS location_geom_idx ON location USING gist (geom);

-- BRIN on ts is nearly free (a few pages per partition) and turns a full
-- partition scan into a range scan for the reporting queries that do not carry
-- an IMEI. It is cheap enough to be worth having alongside partition pruning.
CREATE INDEX IF NOT EXISTS location_ts_brin_idx ON location USING brin (ts)
    WITH (pages_per_range = 32);

CREATE INDEX IF NOT EXISTS location_tenant_ts_idx ON location (tenant_id, ts DESC);

-- Creates the monthly partition covering the given date, if absent.
--
-- Partitions are created ahead of need by a maintenance job. The DEFAULT
-- partition below is the safety net, not the plan: attaching a new partition
-- while the default holds matching rows takes an ACCESS EXCLUSIVE lock and
-- scans it, so the default must be kept empty.
CREATE OR REPLACE FUNCTION create_location_partition(month date)
RETURNS text
LANGUAGE plpgsql
AS $fn$
DECLARE
    start_ts date := date_trunc('month', month)::date;
    end_ts   date := (date_trunc('month', month) + interval '1 month')::date;
    part     text := format('location_%s', to_char(start_ts, 'YYYYMM'));
BEGIN
    EXECUTE format(
        'CREATE TABLE IF NOT EXISTS %I PARTITION OF location FOR VALUES FROM (%L) TO (%L)',
        part, start_ts, end_ts);
    RETURN part;
END;
$fn$;

-- A device with a broken clock will report the year 2035. Without a default
-- partition that INSERT fails and the whole batch is lost; with one, the row
-- lands somewhere recoverable and shows up as a clock-skew finding.
CREATE TABLE IF NOT EXISTS location_default PARTITION OF location DEFAULT;

-- --------------------------------------------------------------------------
-- alarm
--
-- Separate from location even though JT/T 808 carries the alarm bitfield
-- inside message 0x0200: alarms are queried by kind and acknowledgement state
-- across the fleet, which is a completely different access pattern from a
-- single vehicle's track.
-- --------------------------------------------------------------------------

CREATE TABLE IF NOT EXISTS alarm (
    event_id        uuid NOT NULL,
    tenant_id       text NOT NULL,
    imei            char(15) NOT NULL,
    ts              timestamptz NOT NULL,
    kind            text NOT NULL,
    severity        text NOT NULL DEFAULT 'unspecified',
    source          text NOT NULL DEFAULT 'unspecified',
    -- The raw origin is kept so that any alarm can be traced back to the bytes
    -- that produced it, including the ones the profile could not map. A
    -- profile correction is validated by re-reading these.
    raw_word        bigint NOT NULL DEFAULT 0,
    raw_bit         smallint NOT NULL DEFAULT -1,
    active          boolean NOT NULL DEFAULT true,
    acknowledged_at timestamptz,
    acknowledged_by text,
    -- One location event can assert several alarm bits at once.
    PRIMARY KEY (event_id, kind, raw_bit)
);

CREATE INDEX IF NOT EXISTS alarm_imei_ts_idx ON alarm (imei, ts DESC);

-- The operator's work queue. Partial so it stays small forever.
CREATE INDEX IF NOT EXISTS alarm_open_idx
    ON alarm (tenant_id, severity, ts DESC)
    WHERE acknowledged_at IS NULL;

CREATE INDEX IF NOT EXISTS alarm_kind_ts_idx ON alarm (tenant_id, kind, ts DESC);

-- --------------------------------------------------------------------------
-- protocol_finding
--
-- Unexplained traffic, aggregated. A finding seen ten thousand times is one
-- row with count = 10000, never ten thousand rows: the whole point is to
-- surface "this vendor sends an undocumented TLV 0xE7" as one item of work,
-- and a table that grows with traffic volume would bury it.
--
-- imei is text rather than char(15) on purpose. Findings are recorded before
-- authentication — a checksum failure or an ambiguous header has no trusted
-- identity behind it — so the empty string is a legitimate value here.
-- --------------------------------------------------------------------------

CREATE TABLE IF NOT EXISTS protocol_finding (
    id         bigserial PRIMARY KEY,
    tenant_id  text NOT NULL,
    imei       text NOT NULL DEFAULT '',
    session_id text NOT NULL DEFAULT '',
    kind       text NOT NULL,
    key        text NOT NULL,
    detail     text NOT NULL DEFAULT '',
    first_seen timestamptz NOT NULL,
    last_seen  timestamptz NOT NULL,
    count      bigint NOT NULL DEFAULT 1,
    UNIQUE (tenant_id, imei, key)
);

CREATE INDEX IF NOT EXISTS protocol_finding_recent_idx
    ON protocol_finding (tenant_id, last_seen DESC);

CREATE INDEX IF NOT EXISTS protocol_finding_kind_idx
    ON protocol_finding (tenant_id, kind, count DESC);

-- --------------------------------------------------------------------------
-- audit_log — hash-chained, append-only.
--
-- Each row's hash covers the previous row's hash, so removing or editing any
-- row breaks every hash after it. That is what makes the log tamper-evident
-- rather than merely tamper-discouraged, which is what CERT-In compliant
-- logging requires. Verification is a single sequential pass; see
-- store.VerifyAuditChain.
--
-- The triggers below refuse UPDATE and DELETE outright. A superuser can still
-- disable them — the hash chain is the real defence, and the trigger only
-- stops the accident.
-- --------------------------------------------------------------------------

CREATE TABLE IF NOT EXISTS audit_log (
    seq       bigserial PRIMARY KEY,
    tenant_id text NOT NULL,
    ts        timestamptz NOT NULL,
    actor     text NOT NULL,
    action    text NOT NULL,
    subject   text NOT NULL DEFAULT '',
    detail    jsonb NOT NULL DEFAULT '{}'::jsonb,
    prev_hash text NOT NULL,
    hash      text NOT NULL UNIQUE
);

CREATE INDEX IF NOT EXISTS audit_log_tenant_ts_idx ON audit_log (tenant_id, ts DESC);
CREATE INDEX IF NOT EXISTS audit_log_subject_idx ON audit_log (tenant_id, subject, ts DESC);

CREATE OR REPLACE FUNCTION refuse_mutation()
RETURNS trigger
LANGUAGE plpgsql
AS $fn$
BEGIN
    RAISE EXCEPTION '% is append-only: % is not permitted', TG_TABLE_NAME, TG_OP
        USING ERRCODE = 'restrict_violation';
END;
$fn$;

DROP TRIGGER IF EXISTS audit_log_append_only ON audit_log;
CREATE TRIGGER audit_log_append_only
    BEFORE UPDATE OR DELETE ON audit_log
    FOR EACH ROW EXECUTE FUNCTION refuse_mutation();

-- --------------------------------------------------------------------------
-- consent_record — append-only, for DPDP.
--
-- Consent cannot be retrofitted: a driver-facing camera that has been
-- recording for six months without a recorded lawful basis cannot have one
-- backdated. The table exists from the first migration for that reason, before
-- there is a UI for it.
--
-- Withdrawal is a new row with granted = false, never an UPDATE. The history
-- of who consented to what and when is the artefact a regulator asks for; an
-- UPDATE destroys exactly that.
-- --------------------------------------------------------------------------

CREATE TABLE IF NOT EXISTS consent_record (
    id           bigserial PRIMARY KEY,
    tenant_id    text NOT NULL,
    -- 'driver', 'vehicle' or 'device'. Deliberately not an enum: the data
    -- fiduciary's categories are a policy question, and an ALTER TYPE under
    -- load is worse than a CHECK-free text column.
    subject_type text NOT NULL,
    subject_id   text NOT NULL,
    -- What the consent is for: 'cabin_recording', 'location_tracking',
    -- 'media_retention', ...
    purpose      text NOT NULL,
    granted      boolean NOT NULL,
    -- The lawful basis claimed, for the cases where processing is not consent-
    -- based (contract, legal obligation).
    basis        text NOT NULL DEFAULT '',
    recorded_at  timestamptz NOT NULL,
    recorded_by  text NOT NULL,
    -- Evidence of collection: the notice version shown, the signature blob
    -- reference, the operator who witnessed it.
    evidence     jsonb NOT NULL DEFAULT '{}'::jsonb,
    expires_at   timestamptz
);

-- "What is the current consent state for this subject and purpose" is
-- ORDER BY recorded_at DESC LIMIT 1 over this index.
CREATE INDEX IF NOT EXISTS consent_record_lookup_idx
    ON consent_record (tenant_id, subject_type, subject_id, purpose, recorded_at DESC);

DROP TRIGGER IF EXISTS consent_record_append_only ON consent_record;
CREATE TRIGGER consent_record_append_only
    BEFORE UPDATE OR DELETE ON consent_record
    FOR EACH ROW EXECUTE FUNCTION refuse_mutation();
