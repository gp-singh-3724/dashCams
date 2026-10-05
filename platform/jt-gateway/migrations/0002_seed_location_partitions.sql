-- 0002_seed_location_partitions.sql — bootstrap the location partitions.
--
-- Creates the previous month, the current one and the next eleven, so a fresh
-- deployment can ingest for a year before anything is required of an operator.
-- Ongoing maintenance is store.EnsureLocationPartitions, run from the gateway
-- on a schedule; this migration only guarantees the floor.
--
-- Partitions are created ahead of need rather than on demand because attaching
-- a partition while the DEFAULT partition already holds rows for that range
-- takes an ACCESS EXCLUSIVE lock on the default and scans it — which, in the
-- middle of ingest, is exactly the outage the default partition was meant to
-- prevent.

DO $seed$
DECLARE
    m date;
BEGIN
    FOR m IN
        SELECT generate_series(
            date_trunc('month', now()) - interval '1 month',
            date_trunc('month', now()) + interval '11 months',
            interval '1 month'
        )::date
    LOOP
        PERFORM create_location_partition(m);
    END LOOP;
END;
$seed$;
