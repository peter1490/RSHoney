#!/usr/bin/env python3
"""S19: the geospatial commands: scores, positions, geohashes, distances, search shapes and
their ordering, stores and refusals. Usage: surveys_s19.py PORT OUTDIR."""
import os
import random
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
PORT = int(sys.argv[1])
OUT = sys.argv[2]
with open(os.path.join(HERE, "scenes.py")) as f:
    exec(f.read())

s = Scenes()
t = s.step

PALERMO = ("13.361389", "38.115556", "Palermo")
CATANIA = ("15.087269", "37.502669", "Catania")

s.scene("basics")
t("GEOADD", "g", *PALERMO, *CATANIA)
t("ZRANGE", "g", "0", "-1", "WITHSCORES")
t("TYPE", "g")
t("OBJECT", "ENCODING", "g")
t("GEOPOS", "g", "Palermo", "Catania", "nope")
t("GEOPOS", "g")
t("GEOPOS", "nokey", "a", "b")
t("GEOPOS", "nokey")
for unit in ([], ["m"], ["km"], ["mi"], ["ft"], ["KM"], ["Mi"]):
    t("GEODIST", "g", "Palermo", "Catania", *unit)
t("GEODIST", "g", "Palermo", "Palermo")
t("GEODIST", "g", "Palermo", "nope")
t("GEODIST", "nokey", "a", "b")
t("GEODIST", "g", "Palermo", "Catania", "parsec")
t("GEODIST", "nokey", "a", "b", "parsec")
t("GEODIST", "g", "Palermo", "Catania", "m", "x")
t("GEOHASH", "g", "Palermo", "Catania", "nope")
t("GEOHASH", "g")
t("GEOHASH", "nokey", "a")

s.scene("geoadd")
t("GEOADD", "g", "181", "1", "x")
t("GEOADD", "g", "1", "86", "x")
t("GEOADD", "g", "-180", "-85.05112878", "low")
t("GEOADD", "g", "180", "85.05112878", "high")
t("GEOADD", "g", "0", "85.05112879", "x")
t("GEOADD", "g", "x", "1", "x")
t("GEOADD", "g", "1", "nan", "x")
t("GEOADD", "g", "inf", "1", "x")
t("GEOADD", "g", "1", "1")
t("GEOADD", "g", "NX", "XX", "1", "1", "x")
t("GEOADD", "g", "NX", "13", "38", "low")
t("GEOADD", "g", "NX", "13", "38", "new")
t("GEOADD", "g", "XX", "1", "1", "absent")
t("GEOADD", "g", "XX", "CH", "13.5", "38", "new")
t("GEOADD", "g", "CH", "13.5", "38", "new")
t("GEOADD", "g", "ch", "14", "38", "new", "15", "38", "other")
t("GEOADD", "g", "CH", "14", "38", "new", "181", "1", "y")
t("GEOADD", "g", "BOGUS", "1", "1", "x")
t("GEOADD", "g", "GT", "1", "1", "x")
t("GEOADD", "g", "1", "1", "x", "x")
t("GEOADD", "h", "1", "1", "x", "x")
t("GEOADD", "h")
t("ZRANGE", "g", "0", "-1", "WITHSCORES")
t("SET", "str", "v")
t("GEOADD", "str", "1", "1", "x")
t("GEOADD", "str", "181", "1", "x")
t("GEOADD", "str", "1", "1", "x", "x")
t("GEOPOS", "str", "a")
t("GEOHASH", "str", "a")
t("GEODIST", "str", "a", "b")
t("GEOSEARCH", "str", "FROMLONLAT", "1", "1", "BYRADIUS", "1", "km")
t("GEOSEARCH", "str", "FROMLONLAT", "x", "1", "BYRADIUS", "1", "km")
t("GEORADIUS", "str", "1", "1", "1", "km")
t("GEORADIUSBYMEMBER", "str", "a", "1", "km")

s.scene("search_arguments")
t("GEOADD", "g", *PALERMO, *CATANIA, "13.583333", "37.316667", "Agrigento")
base = ["GEOSEARCH", "g", "FROMLONLAT", "15", "37", "BYRADIUS", "200", "km"]
t(*base)
t(*base, "ASC")
t(*base, "DESC")
t(*base, "COUNT", "1")
t(*base, "COUNT", "1", "ANY")
t(*base, "COUNT", "2", "DESC")
t(*base, "COUNT", "100")
t(*base, "COUNT", "0")
t(*base, "COUNT", "-1")
t(*base, "COUNT", "x")
t(*base, "COUNT")
t(*base, "ANY")
t(*base, "STORE", "d")
t(*base, "STOREDIST")
t(*base, "BOGUS")
t(*base, "WITHCOORD", "WITHDIST", "WITHHASH", "ASC")
t("geosearch", "g", "fromlonlat", "15", "37", "byradius", "200", "KM", "asc", "withdist")
t("GEOSEARCH", "g", "FROMMEMBER", "Palermo", "BYRADIUS", "100000000", "m", "WITHCOORD", "WITHDIST", "WITHHASH")
t("GEOSEARCH", "g", "FROMLONLAT", "15", "37", "BYBOX", "400", "400", "km", "DESC", "WITHDIST")
t("GEOSEARCH", "g", "FROMLONLAT", "15", "37", "BYBOX", "0", "0", "km")
t("GEOSEARCH", "g", "FROMLONLAT", "15", "37", "BYRADIUS", "0", "km")
t("GEOSEARCH", "g", "FROMMEMBER", "Palermo", "BYRADIUS", "0", "km", "WITHDIST")
t("GEOSEARCH", "g", "FROMLONLAT", "15", "37", "BYRADIUS", "-1", "km")
t("GEOSEARCH", "g", "FROMLONLAT", "15", "37", "BYRADIUS", "x", "km")
t("GEOSEARCH", "g", "FROMLONLAT", "15", "37", "BYRADIUS", "1", "xx")
t("GEOSEARCH", "g", "FROMLONLAT", "15", "37", "BYRADIUS", "-1", "xx")
t("GEOSEARCH", "g", "FROMLONLAT", "15", "37", "BYBOX", "-1", "1", "km")
t("GEOSEARCH", "g", "FROMLONLAT", "15", "37", "BYBOX", "x", "1", "km")
t("GEOSEARCH", "g", "FROMLONLAT", "15", "37", "BYBOX", "1", "x", "km")
t("GEOSEARCH", "g", "FROMLONLAT", "15", "37", "BYBOX", "1", "1", "xx")
t("GEOSEARCH", "g", "FROMLONLAT", "181", "37", "BYRADIUS", "1", "km")
t("GEOSEARCH", "g", "FROMLONLAT", "15", "37")
t("GEOSEARCH", "g", "BYRADIUS", "1", "km")
t("GeoSearch", "g", "ASC", "BYRADIUS", "1", "km", "WITHDIST")
t("GeoSearch", "g", "ASC", "FROMLONLAT", "1", "1", "WITHDIST")
t("GEOSEARCH", "g", "ASC", "ASC", "ASC", "ASC", "ASC")
t("GEOSEARCH", "g", "FROMMEMBER", "nope", "BYRADIUS", "1", "km")
t("GEOSEARCH", "g", "FROMMEMBER", "nope", "BYRADIUS", "x", "km")
t("GEOSEARCH", "nokey", "FROMMEMBER", "nope", "BYRADIUS", "1", "km")
t("GEOSEARCH", "nokey", "FROMLONLAT", "15", "37", "BYRADIUS", "1", "km")
t("GEOSEARCH", "nokey", "FROMLONLAT", "15", "37", "BYRADIUS", "1", "km", "BOGUS")
t("GEOSEARCH", "g", "FROMMEMBER", "Palermo", "FROMLONLAT", "1", "1", "BYRADIUS", "1", "km")
t("GEOSEARCH", "g", "FROMMEMBER", "Palermo", "BYRADIUS", "1", "km", "BYBOX", "1", "1", "km")
t("GEOSEARCH", "g", "FROMMEMBER", "Palermo", "BYRADIUS", "1", "km", "BYRADIUS", "200", "km")

s.scene("stores")
t("GEOADD", "g", *PALERMO, *CATANIA, "13.583333", "37.316667", "Agrigento")
where = ["FROMLONLAT", "15", "37", "BYRADIUS", "200", "km"]
t("GEOSEARCHSTORE", "d", "g", *where)
t("ZRANGE", "d", "0", "-1", "WITHSCORES")
t("GEOSEARCHSTORE", "d2", "g", *where, "STOREDIST")
t("ZRANGE", "d2", "0", "-1", "WITHSCORES")
t("GEOSEARCHSTORE", "d2", "g", *where, "COUNT", "1", "storedist")
t("ZRANGE", "d2", "0", "-1", "WITHSCORES")
t("GEOSEARCHSTORE", "d3", "g", "FROMLONLAT", "15", "37", "BYRADIUS", "1", "m")
t("EXISTS", "d3")
t("SET", "d3", "v")
t("GEOSEARCHSTORE", "d3", "g", "FROMLONLAT", "15", "37", "BYRADIUS", "1", "m")
t("EXISTS", "d3")
t("SET", "d3", "v")
t("GEOSEARCHSTORE", "d3", "nokey", *where)
t("EXISTS", "d3")
t("SET", "d3", "v")
t("GEOSEARCHSTORE", "d3", "g", *where)
t("TYPE", "d3")
t("GEOSEARCHSTORE", "d4", "g", *where, "WITHDIST")
t("GEOSEARCHSTORE", "d4", "g", *where, "WITHCOORD")
t("GEOSEARCHSTORE", "d4", "g", *where, "STORE", "x")
t("GEOSEARCHSTORE", "d4", "g", "FROMMEMBER", "nope", "BYRADIUS", "1", "km")
t("GEOSEARCHSTORE", "d4", "g", "BYRADIUS", "1", "km", "ASC", "ASC")
t("GeoSearchStore", "d4", "g", "FROMLONLAT", "1", "1", "ASC", "ASC", "ASC")
t("GEORADIUS", "g", "15", "37", "200", "km", "WITHDIST")
t("GEORADIUS", "g", "15", "37", "200", "km", "ASC", "COUNT", "1")
t("GEORADIUS", "g", "15", "37", "200", "km", "COUNT", "2", "ANY", "WITHCOORD", "WITHHASH")
t("GEORADIUSBYMEMBER", "g", "Palermo", "200", "km")
t("GEORADIUSBYMEMBER", "g", "Palermo", "200", "km", "DESC", "WITHDIST")
t("GEORADIUS_RO", "g", "15", "37", "200", "km")
t("GEORADIUSBYMEMBER_RO", "g", "Palermo", "100", "km")
t("GEORADIUS", "g", "15", "37", "200", "km", "STORE", "d5")
t("ZRANGE", "d5", "0", "-1", "WITHSCORES")
t("GEORADIUSBYMEMBER", "g", "Palermo", "200", "km", "STOREDIST", "d6")
t("ZRANGE", "d6", "0", "-1", "WITHSCORES")
t("GEORADIUS", "g", "15", "37", "200", "km", "STOREDIST", "d7", "STORE", "d8")
t("EXISTS", "d7", "d8")
t("GEORADIUS_RO", "g", "15", "37", "200", "km", "STORE", "d4")
t("GEORADIUS_RO", "g", "15", "37", "200", "km", "STOREDIST", "d4")
t("GEORADIUS", "g", "15", "37", "200", "km", "STORE", "d4", "WITHCOORD")
t("GEORADIUS", "g", "15", "37", "200", "km", "STORE")
t("GEORADIUS", "g", "15", "37", "200", "km", "FROMMEMBER", "Palermo")
t("GEORADIUS", "g", "15", "37", "200", "km", "BYBOX", "1", "1", "km")
t("GEORADIUS", "g", "181", "37", "200", "km")
t("GEORADIUS", "g", "15", "37", "x", "km")
t("GEORADIUS", "g", "15", "37", "1", "xx")
t("GEORADIUSBYMEMBER", "g", "nope", "200", "km")
t("GEORADIUSBYMEMBER", "g", "nope", "x", "km")
t("GEORADIUSBYMEMBER", "nokey", "nope", "200", "km")
t("GEORADIUS", "nokey", "15", "37", "200", "km")
t("GEORADIUS", "nokey", "15", "37", "200", "km", "STORE", "d5")
t("EXISTS", "d5")
t("GEORADIUS", "g", "15", "37", "200")
t("GEORADIUSBYMEMBER", "g", "Palermo", "200")
t("GEOSEARCHSTORE", "d", "g", "FROMLONLAT", "1", "1")

# Many points: order without ASC or DESC, precision of distances, edges of the world.
rng = random.Random(20261223)


def point(name, lon, lat):
    return ["%.6f" % lon, "%.6f" % lat, name]


def clamp(lat):
    return max(-85.05, min(85.05, lat))


points = []
for i in range(60):
    points += point("w%d" % i, rng.uniform(-180, 180), rng.uniform(-85, 85))
for i in range(40):
    points += point("c%d" % i, 2.35 + rng.uniform(-0.5, 0.5), 48.85 + rng.uniform(-0.3, 0.3))
for i in range(12):
    points += point("e%d" % i, rng.choice([-1, 1]) * rng.uniform(179, 180), rng.uniform(-2, 2))
for i in range(12):
    points += point("n%d" % i, rng.uniform(-180, 180), rng.uniform(80, 85))
for i in range(12):
    points += point("q%d" % i, rng.uniform(-3, 3), rng.uniform(-3, 3))

s.scene("many")
t("GEOADD", "p", *points)
names = points[2::3]
t("GEOPOS", "p", *names[:40])
t("GEOHASH", "p", *names[:40])
for a, b in [("w0", "w1"), ("w2", "w3"), ("w4", "w5"), ("c0", "c1"), ("c2", "w6"), ("n0", "n1"), ("e0", "e1"), ("q0", "q1")]:
    t("GEODIST", "p", a, b)
    t("GEODIST", "p", a, b, "ft")
for radius in ("1", "10", "25", "80", "500", "3000", "8000", "15000", "25000", "100000"):
    t("GEOSEARCH", "p", "FROMLONLAT", "2.35", "48.85", "BYRADIUS", radius, "km")
for lon, lat in (("179.9", "0"), ("-179.9", "0.5"), ("0", "84"), ("10", "-84"), ("0", "0"), ("90", "45")):
    for radius in ("50", "400", "2000", "6000"):
        t("GEOSEARCH", "p", "FROMLONLAT", lon, lat, "BYRADIUS", radius, "km")
for lon, lat, w, h in (("2.35", "48.85", "20", "20"), ("2.35", "48.85", "200", "10"), ("2.35", "48.85", "10", "200"),
                       ("0", "0", "700", "700"), ("179.9", "0", "600", "600"), ("0", "83", "3000", "600"),
                       ("-60", "-30", "9000", "9000"), ("0", "0", "40000", "20000")):
    t("GEOSEARCH", "p", "FROMLONLAT", lon, lat, "BYBOX", w, h, "km")
for member in ("c0", "w0", "n0", "q0"):
    t("GEOSEARCH", "p", "FROMMEMBER", member, "BYRADIUS", "900", "km", "WITHDIST")
t("GEOSEARCH", "p", "FROMLONLAT", "2.35", "48.85", "BYRADIUS", "30", "km", "COUNT", "5", "ANY", "WITHDIST", "WITHHASH", "WITHCOORD")
t("GEOSEARCH", "p", "FROMLONLAT", "2.35", "48.85", "BYRADIUS", "30", "km", "COUNT", "5", "WITHDIST")
t("GEOSEARCHSTORE", "q", "p", "FROMLONLAT", "2.35", "48.85", "BYRADIUS", "40", "mi", "STOREDIST")
t("ZRANGE", "q", "0", "-1", "WITHSCORES")
t("GEOSEARCHSTORE", "q2", "p", "FROMLONLAT", "0", "0", "BYRADIUS", "20000", "km", "STOREDIST", "COUNT", "25")
t("ZRANGE", "q2", "0", "-1", "WITHSCORES")

s.scene("resp3")
t("GEOADD", "g", *PALERMO, *CATANIA, on="a3")
t("GEOPOS", "g", "Palermo", "nope", on="a3")
t("GEODIST", "g", "Palermo", "Catania", on="a3")
t("GEODIST", "g", "Palermo", "nope", on="a3")
t("GEOHASH", "g", "Palermo", "nope", on="a3")
t("GEOSEARCH", "g", "FROMLONLAT", "15", "37", "BYRADIUS", "200", "km", "WITHCOORD", "WITHDIST", "WITHHASH", "ASC", on="a3")
t("GEORADIUS", "g", "15", "37", "200", "km", on="a3")

s.save(os.path.join(OUT, "geo.json"))
