# Packet capture corpus

Captures dropped here are replayed by CI on every pull request, which is what
the program plan means by making the 72-hour packet-capture audit "a permanent
CI step" rather than a one-off exercise.

## Why this directory matters

The three device requirement documents specify JT/T 808-2019 and JT/T 1078-2016
by name and then define none of the bindings — no message identifiers for the
eleven SMS commands, no logical channel numbering, no alarm bit assignments, no
timestamp timezone, no media terminal-identifier width. Everything the platform
knows about a vendor's actual behaviour will come from bytes captured off a real
device, not from a specification.

So a capture is evidence. It is engineering data and, per the program plan,
negotiating leverage at the same time.

## Adding a capture

Save the raw TCP payload (not a pcap wrapper) as `<vendor>/<date>-<what>.bin`,
then check what the platform makes of it:

    jtdump summary -file testdata/pcap/acme/2026-03-11-registration.bin
    jtdump stream  -file testdata/pcap/acme/2026-03-11-registration.bin -format tree

Anything the summary reports as an unknown message identifier, an unmapped TLV,
a dialect deviation or a checksum failure is a finding. Findings become device
profile entries; they are never fixed by changing decoder code.

## What a capture must never contain

Location data and cabin video are personal data under the DPDP Act. Captures
from a real vehicle carrying a real driver need the same consent basis as
production data. Bench captures from a device on a desk do not — prefer those.
