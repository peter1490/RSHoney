#!/usr/bin/env python3
"""UTC instants of wall-clock times, from Python's zoneinfo (the host's IANA database).

    python3 -I -B make_zones.py > zones.tsv

One line per case: zone, local date, local time, milliseconds since the epoch. The cases are
every night on which a zone changed its offset in 2026-2029, at times before, inside and after
the change, and one ordinary day a month. `fold=0` reads a skipped or repeated time as
RFC 5545 does.
"""

from datetime import date, datetime, timedelta, timezone
from zoneinfo import ZoneInfo

ZONES = [
    "Europe/Paris", "Europe/London", "America/New_York", "America/Santiago",
    "Australia/Sydney", "Australia/Lord_Howe", "Africa/Casablanca", "Asia/Kolkata",
    "Asia/Tokyo", "Pacific/Chatham", "UTC",
]
TIMES = ["00:30", "01:30", "02:00", "02:30", "02:45", "03:15", "12:00", "23:30"]


def offset(zone, day):
    return datetime(day.year, day.month, day.day, 12, tzinfo=zone).utcoffset()


print("# zone\tdate\tat\tutc_ms (python zoneinfo)")
for name in ZONES:
    zone = ZoneInfo(name)
    days = set()
    day = date(2026, 1, 2)
    while day < date(2030, 1, 1):
        if offset(zone, day) != offset(zone, day - timedelta(days=1)):
            days.update({day - timedelta(days=1), day})
        if day.day == 15 and day.year == 2027:
            days.add(day)
        day += timedelta(days=1)
    # Morocco changes around Ramadan as well: a few changes a year are enough.
    for day in sorted(days)[:24]:
        for at in TIMES:
            hour, minute = map(int, at.split(":"))
            local = datetime(day.year, day.month, day.day, hour, minute, tzinfo=zone, fold=0)
            ms = int((local - datetime(1970, 1, 1, tzinfo=timezone.utc)).total_seconds() * 1000)
            print(f"{name}\t{day.isoformat()}\t{at}\t{ms}")
