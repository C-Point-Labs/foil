# Geometry behind the Atlas mock-up: orthographic globe, great-circle arcs and
# the folder disc. Writes atlas-preview.svg; kept as a reference for src/ui.
import json, math

R, CX, CY = 230, 280, 280
LAT0, LON0 = math.radians(42), math.radians(-20)

POLYS = [
 [(-9,37),(-9,43),(-2,43.5),(-4,48),(2,51),(5,53.5),(9,54),(9,57),(11,56),(12,54),(20,54.5),(22,57),(28,59.5),(30,60),(40,62),(50,60),(50,46),(40,47),(37,45),(33,45),(30,46),(28,42),(26,40.5),(24,40),(23,38),(21,38),(19,42),(14,45),(12,44),(16,41),(18,40),(16,38),(12,42),(9,44),(6,43),(3,43),(0,39),(-2,37),(-5,36)],
 [(30,60),(33,62),(36,64),(40,67),(44,68),(60,69),(68,73),(80,73),(100,77),(112,74),(130,72),(160,70),(180,68),(180,65),(170,60),(162,57),(156,51),(156,58),(142,54),(135,45),(129,41),(127,35),(122,39),(118,38),(122,31),(120,26),(110,21),(108,16),(109,12),(105,9),(100,13),(100,7),(103,2),(98,8),(97,16),(94,17),(91,22),(87,21),(80,15),(80,10),(77,8),(73,17),(72,21),(67,24),(61,25),(57,26),(51,30),(50,46),(50,60),(40,62)],
 [(26,40.5),(29,41),(35,42),(41,41),(44,40),(44,37),(36,36),(30,36.5),(27,37)],
 [(37,45),(40,47),(50,46),(50,40),(44,40),(41,41),(40,43)],
 [(44,40),(50,40),(54,37),(61,36),(61,25),(57,26),(51,30),(48,30),(44,37)],
 [(35,28),(34,31),(36,36),(44,37),(48,30),(51,25),(56,24),(59,22),(55,17),(45,13),(43,13),(39,21)],
 [(5,58),(8,58),(11,59),(12,56),(14,55.5),(16,56.5),(18,59),(17,61),(21,64),(24,65.7),(25,61),(22,60),(30,60),(31,63),(29,69),(25,71),(14,68),(5,62)],
 [(-5,50),(1,51),(1.5,53),(-2,56),(-2,58),(-5,58.5),(-6,56),(-3,54),(-5,52)],
 [(-10,52),(-6,52),(-6,55),(-8,55),(-10,54)],
 [(-24,65.5),(-22,64),(-14,64.5),(-14,66),(-22,66.5)],
 [(-17,15),(-16,21),(-13,27),(-9,30),(-6,35.5),(-1,35.5),(10,37),(11,33),(20,32),(25,31.5),(32,31),(35,28),(37,22),(39,15),(43,12),(51,12),(48,5),(42,-1),(40,-10),(40,-16),(35,-20),(35,-24),(32,-29),(27,-34),(20,-34.5),(18,-32),(15,-27),(12,-17),(13,-8),(9,-1),(9,4),(5,6),(-4,5),(-8,4.5),(-13,8)],
 [(-168,66),(-162,70),(-141,70),(-125,70),(-110,68),(-95,69),(-94,72),(-82,73),(-80,68),(-88,65),(-94,59),(-85,55),(-80,52),(-79,58),(-77,62),(-70,62),(-64,60),(-60,55),(-56,52),(-60,47),(-65,45),(-70,43),(-74,40),(-76,35),(-81,31),(-80,25),(-82,28),(-84,30),(-90,29),(-97,27),(-97,22),(-95,18),(-91,18.5),(-90,21),(-87,21),(-88,16),(-83,15),(-83,10),(-78,9),(-80,7),(-85,10),(-92,14.5),(-97,16),(-105,20),(-110,27),(-114,31),(-117,33),(-121,35),(-124,40),(-124,48),(-130,54),(-135,58),(-145,60),(-152,58),(-158,56),(-165,55),(-160,59),(-166,62)],
 [(-55,60),(-43,60),(-40,65),(-22,70),(-18,76),(-20,81),(-35,83),(-60,82),(-70,78),(-58,75),(-52,68)],
 [(-78,9),(-72,12),(-62,10.5),(-52,5),(-50,0),(-44,-2.5),(-35,-5),(-35,-9),(-39,-15),(-41,-22),(-48,-26),(-53,-33),(-58,-35),(-57,-38),(-65,-42),(-66,-47),(-69,-52),(-72,-54),(-75,-50),(-73,-40),(-71,-30),(-70,-18),(-76,-13),(-81,-5),(-80,0),(-77,4)],
]

def inside(lon, lat, poly):
    c = False
    n = len(poly)
    for i in range(n):
        x1, y1 = poly[i]; x2, y2 = poly[(i + 1) % n]
        if (y1 > lat) != (y2 > lat) and lon < (x2 - x1) * (lat - y1) / (y2 - y1) + x1:
            c = not c
    return c

def vec(lat, lon):
    p, l = math.radians(lat), math.radians(lon) - LON0
    x = math.cos(p) * math.sin(l)
    y = math.cos(LAT0) * math.sin(p) - math.sin(LAT0) * math.cos(p) * math.cos(l)
    z = math.sin(LAT0) * math.sin(p) + math.cos(LAT0) * math.cos(p) * math.cos(l)
    return x, y, z

def scr(v, k=1.0):
    return CX + R * v[0] * k, CY - R * v[1] * k

land = []
lat = -58.0
while lat <= 82:
    step = 1.9 / max(0.2, math.cos(math.radians(lat)))
    lon = -180.0
    while lon < 180:
        if any(inside(lon, lat, p) for p in POLYS):
            v = vec(lat, lon)
            if v[2] > 0.04:
                x, y = scr(v)
                land.append('M%d,%dh0' % (round(x), round(y)))
        lon += step
    lat += 1.9
LAND = ''.join(land)

grat = []
def line(pts):
    seg = []
    for la, lo in pts:
        v = vec(la, lo)
        if v[2] > 0:
            x, y = scr(v); seg.append('%.0f,%.0f' % (x, y))
        else:
            if len(seg) > 1: grat.append('M' + 'L'.join(seg))
            seg = []
    if len(seg) > 1: grat.append('M' + 'L'.join(seg))
for lo in range(-180, 180, 30): line([(la, lo) for la in range(-90, 91, 5)])
for la in range(-60, 90, 30): line([(la, lo) for lo in range(-180, 181, 5)])
GRAT = ''.join(grat)

HOME = (52.4, 4.9)
hv = vec(*HOME)
places = [
 ('Ashburn, US', 'example.org', 39.0, -77.5, 'firefox', 9),
 ('Frankfurt, DE', 'relay.example.net', 50.1, 8.7, 'syncthing', 5),
 ('Helsinki, FI', '192.0.2.14', 60.2, 24.9, 'ssh', 1),
 ('Dublin, IE', 'registry.example', 53.3, -6.3, 'node', 8),
 ('London, GB', 'cdn.example.org', 51.5, -0.1, 'firefox, node', 18),
 ('San Francisco, US', 'api.example.com', 37.8, -122.4, 'firefox', 6),
 ('São Paulo, BR', '203.0.113.9', -23.5, -46.6, 'transmission, syncthing', 16),
]
out = []
for city, host, la, lo, who, n in places:
    dv = vec(la, lo)
    dot = sum(a * b for a, b in zip(hv, dv))
    ang = math.acos(max(-1, min(1, dot)))
    pts = []
    for i in range(29):
        t = i / 28
        a = math.sin((1 - t) * ang) / math.sin(ang); b = math.sin(t * ang) / math.sin(ang)
        v = tuple(a * p + b * q for p, q in zip(hv, dv))
        k = 1 + (0.05 + 0.3 * ang / math.pi) * math.sin(math.pi * t)
        x, y = scr(v, k); pts.append('%.1f,%.1f' % (x, y))
    x, y = scr(dv)
    out.append(dict(city=city, host=host, who=who, n=n, x=round(x, 1), y=round(y, 1), d='M' + 'L'.join(pts)))
right = sorted([p for p in out if p['x'] > CX], key=lambda p: p['y'])
left = sorted([p for p in out if p['x'] <= CX], key=lambda p: p['y'])
for col, lx, anchor in ((right, 548, 'start'), (left, 30, 'end')):
    n = len(col)
    for i, p in enumerate(col):
        p['ly'] = round(sum(q['y'] for q in col) / n - (n - 1) * 24 + i * 48)
        p['lx'] = lx; p['anchor'] = anchor
        p['ex'] = lx - 8 if anchor == 'start' else lx + 8
hx, hy = scr(hv)

def sector(r0, r1, a0, a1):
    def pt(r, a):
        t = math.radians(a - 90)
        return '%.1f,%.1f' % (CX + r * math.cos(t), CY + r * math.sin(t))
    big = 1 if a1 - a0 > 180 else 0
    return 'M%s A%d,%d 0 %d 1 %s L%s A%d,%d 0 %d 0 %s Z' % (pt(r0, a0), r0, r0, big, pt(r0, a1), pt(r1, a1), r1, r1, big, pt(r1, a0))

folders = [
 ('~/Documents', 9880, [('archive', 5), ('work', 4), ('photos', 3), ('notes', 2), ('other', 1)]),
 ('~/Downloads', 1204, [('installers', 3), ('pdf', 2), ('other', 2)]),
 ('/tmp', 408, [('build', 2), ('cache', 1)]),
 ('~/.local/bin', 112, [('bin', 1)]),
 ('~/Desktop', 37, [('Desktop', 1)]),
]
tot = sum(math.sqrt(f[1]) for f in folders)
a = 0.0
dirs = []
for name, n, subs in folders:
    span = 360 * math.sqrt(n) / tot
    a0, a1 = a + 0.6, a + span - 0.6
    mid = (a0 + a1) / 2; t = math.radians(mid - 90)
    lx, ly = CX + 264 * math.cos(t), CY + 264 * math.sin(t)
    d = dict(name=name, n=n, d=sector(98, 150, a0, a1), a0=round(a, 2), a1=round(a + span, 2), lx=round(lx), ly=round(ly), anchor='start' if lx >= CX else 'end',
             x1=round(CX + 248 * math.cos(t)), y1=round(CY + 248 * math.sin(t)), x2=round(CX + 258 * math.cos(t)), y2=round(CY + 258 * math.sin(t)), subs=[])
    w = sum(s[1] for s in subs); b = a0
    for sn, sw in subs:
        e = b + (a1 - a0) * sw / w
        d['subs'].append(dict(name=sn, d=sector(155, 206, b + 0.4, e - 0.4), n=round(n * sw / w)))
        b = e
    dirs.append(d); a += span

DATA = json.dumps(dict(places=out, dirs=dirs, home=[round(hx, 1), round(hy, 1)]), ensure_ascii=False)



svg = ['<svg xmlns="http://www.w3.org/2000/svg" viewBox="-110 0 1560 560" width="1560" height="560"><rect x="-110" width="1560" height="560" fill="#171717"/>',
 '<circle cx="280" cy="280" r="230" fill="#141414" stroke="#5a5a5a"/>', '<path d="%s" fill="none" stroke="#2a2a2a"/>' % GRAT,
 '<path d="%s" fill="none" stroke="#6f6f6f" stroke-width="2.2" stroke-linecap="round"/>' % LAND]
for p in out:
    svg.append('<path d="%s" fill="none" stroke="#a6ada6"/><circle cx="%s" cy="%s" r="3.5" fill="#ccc"/><line x1="%s" y1="%s" x2="%s" y2="%s" stroke="#3a3a3a"/><text x="%s" y="%s" text-anchor="%s" font-size="13" fill="#ccc" font-family="monospace">%s</text>' % (p['d'], p['x'], p['y'], p['x'], p['y'], p['ex'], p['ly'] - 4, p['lx'], p['ly'], p['anchor'], p['city']))
svg.append('<circle cx="%.1f" cy="%.1f" r="9" fill="none" stroke="#fff"/>' % (hx, hy))
svg.append('<g transform="translate(780 0)">')
for d in dirs:
    svg.append('<path d="%s" fill="#333"/><line x1="%s" y1="%s" x2="%s" y2="%s" stroke="#5a5a5a"/><text x="%s" y="%s" text-anchor="%s" font-size="13" fill="#ccc" font-family="monospace">%s</text>' % (d['d'], d['x1'], d['y1'], d['x2'], d['y2'], d['lx'], d['ly'], d['anchor'], d['name']))
    for s in d['subs']: svg.append('<path d="%s" fill="#262626"/>' % s['d'])
svg.append('<circle cx="280" cy="280" r="228" fill="none" stroke="#a6ada6" stroke-width="26" stroke-dasharray="1 1.47"/><text x="280" y="276" text-anchor="middle" font-size="34" fill="#eee" font-family="monospace">0</text></g></svg>')
open('atlas-preview.svg', 'w').write(''.join(svg))
