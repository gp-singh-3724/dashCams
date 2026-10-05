-- 0003_location_retention.sql — daily location partitions, retention, and the
-- removal of two indexes nothing queries.
--
-- Applied migrations are immutable; this file exists because 0001 and 0002 are
-- already applied everywhere and cannot be edited. See migrations.go.
--
-- # Why this migration exists
--
-- 0001 partitioned `location` monthly and its comment says a month is dropped
-- with "DROP TABLE, never a DELETE". Nothing ever dropped one. Measured on
-- PostgreSQL 17 + PostGIS with 500,000 rows in one partition:
--
--     heap                        199.8 B/row
--     location_geom_idx  (GiST)    88.9 B/row
--     location_imei_ts_idx         63.6 B/row
--     location_tenant_id_ts_idx    56.5 B/row
--     PRIMARY KEY (event_id, ts)   53.1 B/row
--     location_ts_idx    (BRIN)     0.1 B/row
--     -------------------------------------
--     total                       462.2 B/row
--
-- At the 100,000-device target reporting every ten seconds that is 864M rows a
-- day, 399 GB a day, against a hard ceiling of 400 GiB (allocated_storage 100
-- GiB x max_allocated_storage_factor 4). Roughly one day to a write stop, with
-- no mechanism anywhere that would ever free a byte.
--
-- Three changes follow, and they are independent:
--
--   1. Daily partitions instead of monthly. Retention is DROP TABLE, and DROP
--      TABLE can only free a whole partition: at fleet scale a monthly
--      partition is ~12 TB, so a monthly grain cannot express any retention
--      policy that fits on the disk. A day is 399 GB at full fleet — still
--      large, but it is the unit the policy is actually written in.
--
--   2. Retention and maintenance as callable functions, so a scheduled runner
--      in the gateway can create partitions ahead of need and drop them behind
--      it. 0001 shipped create_location_partition and a single inline call at
--      process start with a three-month horizon; past that horizon rows land
--      in location_default, and the next CREATE TABLE ... PARTITION OF then
--      takes ACCESS EXCLUSIVE on the default and scans it to re-route those
--      rows, which under lock_timeout = 60000 simply fails once the default is
--      large. See ensure_location_partition below for how that case is now
--      recovered rather than merely reported.
--
--   3. Two indexes are dropped: 145.4 B/row, 31% of the table's total size,
--      serving no query this platform issues. See the DROP INDEX statements.
--
-- Nothing here rewrites an existing partition. Monthly partitions that already
-- hold rows are left exactly as they are; retention drops them whole when
-- their upper bound falls behind the cutoff, which is correct, just coarser
-- than a day for as long as they survive.

-- --------------------------------------------------------------------------
-- location_partition_bounds — read the partition list with its real bounds.
--
-- Partition bounds are not exposed as data anywhere in the catalog; the only
-- rendering is pg_get_expr over relpartbound, so this parses it. The bound
-- literals are timestamptz with an explicit offset, so casting them back is
-- exact regardless of the session's TimeZone — which matters, because the
-- monthly partitions from 0002 were created from `date` literals and therefore
-- carry whatever timezone the migrating session happened to have.
--
-- location_default renders as "DEFAULT" and does not match, which is the
-- intent: it must never be dropped or counted as covering a range.
-- --------------------------------------------------------------------------

CREATE OR REPLACE FUNCTION location_partition_bounds()
RETURNS TABLE (schema_name text, partition_name text, lower_bound timestamptz, upper_bound timestamptz)
LANGUAGE sql
STABLE
AS $fn$
    SELECT n.nspname::text,
           c.relname::text,
           (m.b[1])::timestamptz,
           (m.b[2])::timestamptz
    FROM pg_inherits i
    JOIN pg_class c ON c.oid = i.inhrelid
    JOIN pg_namespace n ON n.oid = c.relnamespace
    CROSS JOIN LATERAL (
        SELECT regexp_match(pg_get_expr(c.relpartbound, c.oid),
                            '^FOR VALUES FROM \(''([^'']+)''\) TO \(''([^'']+)''\)$') AS b
    ) m
    WHERE i.inhparent = to_regclass('location')
      AND m.b IS NOT NULL
$fn$;

-- --------------------------------------------------------------------------
-- ensure_location_partition — create the daily partition covering `day`.
--
-- Idempotent, and idempotent against the monthly partitions 0001 and 0002
-- created: when any existing partition already covers the day, its name is
-- returned and nothing is created. That is what lets a deployment cross over
-- from monthly to daily without a rewrite — the month that is currently being
-- written keeps taking rows until it ends.
--
-- The drain path is the interesting half. When location_default already holds
-- rows for the day (a device with a broken clock reporting next year, or any
-- day past the runway of a deployment whose maintenance never ran), a plain
-- CREATE TABLE ... PARTITION OF fails: Postgres will not create a partition
-- whose range the default partition already has rows in. The recovery is to
-- build the partition as a standalone table, move exactly those rows into it,
-- and ATTACH — with a CHECK constraint matching the partition bound so the
-- attach does not re-scan the new table. That takes ACCESS EXCLUSIVE on
-- location_default for the duration of one scan of it, which is precisely why
-- the default must be kept near-empty by staying ahead of need. It is a
-- bounded, self-healing outage measured in the size of the default partition,
-- rather than a permanent inability to add partitions at all.
-- --------------------------------------------------------------------------

CREATE OR REPLACE FUNCTION ensure_location_partition(day date)
RETURNS text
LANGUAGE plpgsql
AS $fn$
DECLARE
    parent   regclass := to_regclass('location');
    ns       text;
    -- Bounds are pinned to UTC rather than derived from the session's
    -- TimeZone, so two gateway nodes with different settings cannot create
    -- partitions that disagree about where a day starts.
    start_ts timestamptz := timezone('UTC', day::timestamp);
    end_ts   timestamptz := timezone('UTC', (day + 1)::timestamp);
    part     text := format('location_%s', to_char(day, 'YYYYMMDD'));
    existing text;
    stranded bigint := 0;
BEGIN
    IF parent IS NULL THEN
        RAISE EXCEPTION 'ensure_location_partition: no location table on search_path';
    END IF;
    SELECT n.nspname INTO ns
    FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
    WHERE c.oid = parent;

    SELECT b.partition_name INTO existing
    FROM location_partition_bounds() b
    WHERE b.lower_bound < end_ts AND b.upper_bound > start_ts
    LIMIT 1;
    IF existing IS NOT NULL THEN
        RETURN existing;
    END IF;

    IF to_regclass(format('%I.location_default', ns)) IS NOT NULL THEN
        EXECUTE format('SELECT count(*) FROM %I.location_default WHERE ts >= %L AND ts < %L',
                       ns, start_ts, end_ts)
        INTO stranded;
    END IF;

    IF stranded = 0 THEN
        EXECUTE format('CREATE TABLE %I.%I PARTITION OF %I.location FOR VALUES FROM (%L) TO (%L)',
                       ns, part, ns, start_ts, end_ts);
        RETURN part;
    END IF;

    EXECUTE format('CREATE TABLE %I.%I (LIKE %I.location INCLUDING DEFAULTS)', ns, part, ns);
    EXECUTE format('ALTER TABLE %I.%I ADD CONSTRAINT %I CHECK (ts >= %L AND ts < %L)',
                   ns, part, part || '_bound', start_ts, end_ts);
    EXECUTE format(
        'WITH moved AS (DELETE FROM %I.location_default WHERE ts >= %L AND ts < %L RETURNING *)
         INSERT INTO %I.%I SELECT * FROM moved',
        ns, start_ts, end_ts, ns, part);
    EXECUTE format('ALTER TABLE %I.location ATTACH PARTITION %I.%I FOR VALUES FROM (%L) TO (%L)',
                   ns, ns, part, start_ts, end_ts);
    -- The bound constraint has done its job (it let ATTACH skip the scan) and
    -- is now redundant with the partition constraint, which would otherwise be
    -- checked twice on every insert.
    EXECUTE format('ALTER TABLE %I.%I DROP CONSTRAINT %I', ns, part, part || '_bound');

    RAISE WARNING 'ensure_location_partition: created % by draining % rows out of location_default; '
                  'partition maintenance is running late', part, stranded;
    RETURN part;
END;
$fn$;

-- --------------------------------------------------------------------------
-- drop_location_partitions_before — retention.
--
-- Drops every partition whose entire range is older than cutoff, returning
-- what it dropped. A partition straddling the cutoff is kept: retention is
-- "nothing older than N days survives indefinitely", not "no row older than
-- this instant exists", and the alternative — a DELETE inside the straddling
-- partition — is the unbounded, vacuum-generating operation this whole design
-- exists to avoid.
--
-- DROP TABLE on a partition takes ACCESS EXCLUSIVE on the parent for the
-- duration of the catalog update. It is fast (an unlink, not a scan) but it
-- does queue behind a long-running console query, and behind lock_timeout it
-- will fail rather than wait. That is why the caller runs on a schedule: a
-- cycle that loses the race simply drops the partition on the next one.
-- --------------------------------------------------------------------------

CREATE OR REPLACE FUNCTION drop_location_partitions_before(cutoff timestamptz)
RETURNS SETOF text
LANGUAGE plpgsql
AS $fn$
DECLARE
    r record;
BEGIN
    FOR r IN
        SELECT * FROM location_partition_bounds()
        WHERE upper_bound <= cutoff
        ORDER BY upper_bound
    LOOP
        EXECUTE format('DROP TABLE IF EXISTS %I.%I', r.schema_name, r.partition_name);
        RETURN NEXT r.partition_name;
    END LOOP;
END;
$fn$;

-- --------------------------------------------------------------------------
-- create_location_partition is redefined to create a DAY, not a month.
--
-- 0001 defined it as monthly and a gateway binary older than this migration
-- still calls it. If it kept creating months it would collide with the daily
-- partitions on either side and fail the caller's startup during a rolling
-- deploy. Redefined, an old binary creates a few harmless daily partitions
-- instead. The argument keeps its old name for the same compatibility reason.
-- New callers should use ensure_location_partition.
-- --------------------------------------------------------------------------

CREATE OR REPLACE FUNCTION create_location_partition(month date)
RETURNS text
LANGUAGE sql
AS $fn$
    SELECT ensure_location_partition(month)
$fn$;

-- --------------------------------------------------------------------------
-- Drop the two indexes no query in this platform uses.
--
-- location_geom_idx (GiST on geography, 88.9 B/row — 45% of the heap it
-- indexes) exists for geofence containment and corridor search. Neither is
-- implemented: every read of `location` in internal/store/query.go is Track or
-- LastPosition, both of them (tenant, imei, ts-range), and ST_X/ST_Y appear
-- only in select lists where an index cannot help. Paying 89 bytes on every
-- one of 864 million daily rows for a query nobody issues is the single
-- largest avoidable cost in the schema. When geofencing does land, the index
-- comes back per-partition with CREATE INDEX CONCURRENTLY on the days that
-- need it, which is both cheaper and available without this migration.
--
-- location_tenant_id_ts_idx (56.5 B/row) leads on tenant_id, which is the
-- constant 'default' on every row in every deployment that exists. A leading
-- column with one distinct value cannot prune anything; the queries that carry
-- a tenant also carry an IMEI and use location_imei_ts_idx, and a tenant-wide
-- time-range report prunes to partitions and then uses the BRIN index, which
-- costs 0.1 B/row for the same job.
--
-- Kept: PRIMARY KEY (event_id, ts) enforces the ON CONFLICT that absorbs
-- device retransmissions, location_imei_ts_idx serves Track and LastPosition,
-- and the BRIN index is free. 462.2 B/row becomes 316.8 B/row.
--
-- DROP INDEX on a partitioned index drops it on every partition. It unlinks
-- files rather than scanning, so it is fast even at a billion rows, but it
-- does take ACCESS EXCLUSIVE briefly on each partition.
-- --------------------------------------------------------------------------

DROP INDEX IF EXISTS location_geom_idx;
DROP INDEX IF EXISTS location_tenant_ts_idx;

-- --------------------------------------------------------------------------
-- alarm and session are pruned by DELETE, not partitioned.
--
-- alarm: its primary key is (event_id, kind, raw_bit) and does not contain ts,
-- so range-partitioning it means widening the key and rewriting the table
-- under ACCESS EXCLUSIVE — on the table the operator work queue reads. Its
-- volume does not justify that: alarm gains a row per asserted bit per report
-- only while a condition holds, which is a small fraction of location's rate,
-- and the partial index alarm_open_idx already keeps the working set small.
-- A batched DELETE behind a BRIN scan is the proportionate tool. If a
-- deployment ever measures alarm approaching location's row rate, partitioning
-- it is a later migration with the same shape as this one.
--
-- session: one row per TCP connection, measured at 361 B/row and roughly 500k
-- rows a day at fleet scale — 180 MB/day, 5.4 GB at a 30-day window. Deleting
-- half a million rows a day is unremarkable for Postgres; rewriting the table
-- to partition it is not worth it at that volume.
--
-- Both prunes filter on a timestamp neither table has a usable index on:
-- alarm_imei_ts_idx leads on imei and session_imei_started_idx leads on imei,
-- so a cutoff scan reads the whole table. These BRIN indexes cost a few pages
-- each and turn that into a range scan.
--
-- protocol_finding needs no new index: it is aggregated (one row per distinct
-- key, not per occurrence) and protocol_finding_recent_idx already leads on
-- (tenant_id, last_seen).
--
-- audit_log is deliberately not pruned. It is hash-chained and its triggers
-- refuse UPDATE and DELETE; removing a row would break every hash after it,
-- which is the property CERT-In logging requires. It is also small: it gains a
-- row per credential issue and per operator action, so a 100,000-device fleet
-- writes ~100,000 rows over the fleet's whole life, plus rotations — on the
-- order of 40 MB, against a 400 GiB ceiling. It stays.
-- --------------------------------------------------------------------------

CREATE INDEX IF NOT EXISTS alarm_ts_brin_idx ON alarm USING brin (ts)
    WITH (pages_per_range = 32);

CREATE INDEX IF NOT EXISTS session_started_brin_idx ON session USING brin (started_at)
    WITH (pages_per_range = 32);

-- --------------------------------------------------------------------------
-- Cross over from monthly to daily.
--
-- Every monthly partition that is empty is dropped: on a fresh database that
-- is all thirteen that 0002 seeded, and on a live one it is every future month
-- nothing has written to yet. Monthly partitions holding rows are kept and
-- will be dropped whole by retention when they age out.
--
-- The daily seed then covers a window either side of today. Backwards, because
-- a device that was offline for a week uploads its buffered track with the
-- timestamps it recorded, and those rows need a partition that already exists
-- or they land in the default. Forwards, because that is the runway.
--
-- Failures here are warnings rather than errors. This step is convenience —
-- the gateway's maintenance runner creates what it needs — and a day that
-- cannot be created (because location_default already holds rows for it and
-- the drain cannot get its lock) must not stop a deployment from starting.
-- --------------------------------------------------------------------------

DO $crossover$
DECLARE
    r    record;
    used boolean;
    d    date;
BEGIN
    FOR r IN
        SELECT * FROM location_partition_bounds()
        WHERE upper_bound - lower_bound > interval '1 day'
    LOOP
        EXECUTE format('SELECT EXISTS (SELECT 1 FROM %I.%I)', r.schema_name, r.partition_name)
        INTO used;
        IF used THEN
            RAISE NOTICE 'keeping monthly partition % : it holds rows and will be dropped whole by retention',
                r.partition_name;
        ELSE
            EXECUTE format('DROP TABLE %I.%I', r.schema_name, r.partition_name);
        END IF;
    END LOOP;

    FOR d IN
        SELECT generate_series(
            (now() AT TIME ZONE 'UTC')::date - 7,
            (now() AT TIME ZONE 'UTC')::date + 30,
            interval '1 day')::date
    LOOP
        BEGIN
            PERFORM ensure_location_partition(d);
        EXCEPTION WHEN OTHERS THEN
            RAISE WARNING 'seeding location partition for % failed: %; the maintenance runner will retry',
                d, SQLERRM;
        END;
    END LOOP;
END;
$crossover$;
