import json, random, base64, sys

OUT = sys.argv[1]
random.seed(42)
ELEMENTS, FILES = [], {}

def rid():
    return "".join(random.choice("abcdefghijklmnopqrstuvwxyz0123456789") for _ in range(20))

def base(t, x, y, w, h, **kw):
    e = dict(type=t, id=rid(), x=x, y=y, width=w, height=h, angle=0,
             strokeColor=kw.get("stroke", "#1e1e1e"),
             backgroundColor=kw.get("bg", "transparent"),
             fillStyle="solid", strokeWidth=kw.get("sw", 1),
             strokeStyle=kw.get("style", "solid"), roughness=kw.get("rough", 0),
             opacity=100, groupIds=kw.get("groups", []), frameId=None,
             roundness=kw.get("roundness", None), seed=random.randint(1, 2**31),
             version=1, versionNonce=random.randint(1, 2**31), isDeleted=False,
             boundElements=None, updated=1, link=None, locked=False)
    return e

FONT_W = {5: 0.65, 6: 0.62, 7: 0.62, 8: 0.62}

def text(x, y, s, fs=16, font=6, color="#1e1e1e", align="left", groups=None):
    lines = s.split("\n")
    w = max(len(l) * (1.3 if l.isupper() else 1) for l in lines) * fs * FONT_W[font] + 4
    h = len(lines) * fs * 1.25
    if align == "center":
        x = x - w / 2
    e = base("text", x, y, w, h, stroke=color, groups=groups or [])
    e.update(text=s, originalText=s, fontSize=fs, fontFamily=font,
             textAlign=align, verticalAlign="top", containerId=None,
             autoResize=True, lineHeight=1.25)
    ELEMENTS.append(e)
    return e

def rect(x, y, w, h, stroke="#1e1e1e", bg="transparent", sw=1, style="solid",
         rounded=True, groups=None):
    e = base("rectangle", x, y, w, h, stroke=stroke, bg=bg, sw=sw, style=style,
             roundness={"type": 3} if rounded else None, groups=groups or [])
    ELEMENTS.append(e)
    return e

def line(x1, y1, x2, y2, color="#dee2e6", groups=None):
    e = base("line", x1, y1, x2 - x1, y2 - y1, stroke=color, groups=groups or [])
    e.update(points=[[0, 0], [x2 - x1, y2 - y1]], lastCommittedPoint=None,
             startBinding=None, endBinding=None, startArrowhead=None,
             endArrowhead=None)
    ELEMENTS.append(e)
    return e

def arrow(pts, color, sw=2, style="solid", head="arrow", groups=None):
    x0, y0 = pts[0]
    rel = [[px - x0, py - y0] for px, py in pts]
    xs = [p[0] for p in rel]; ys = [p[1] for p in rel]
    e = base("arrow", x0, y0, max(xs) - min(xs), max(ys) - min(ys),
             stroke=color, sw=sw, style=style, groups=groups or [])
    e.update(points=rel, lastCommittedPoint=None, startBinding=None,
             endBinding=None, startArrowhead=None, endArrowhead=head,
             elbowed=False)
    ELEMENTS.append(e)
    return e

def image(x, y, size, svg, groups=None):
    fid = rid()
    FILES[fid] = dict(mimeType="image/svg+xml", id=fid, created=1, lastRetrieved=1,
                      dataURL="data:image/svg+xml;base64," +
                      base64.b64encode(svg.encode()).decode())
    e = base("image", x, y, size, size, groups=groups or [])
    e.update(fileId=fid, status="saved", scale=[1, 1], crop=None)
    ELEMENTS.append(e)

def chip(cx, cy, s, color, fs=13, font=8, fill="#ffffff", groups=None):
    lines = s.split("\n")
    w = max(len(l) for l in lines) * fs * FONT_W[font] + 22
    h = len(lines) * fs * 1.25 + 12
    g = groups or [rid()]
    rect(cx - w / 2, cy - h / 2, w, h, stroke=color, bg=fill, sw=1, groups=g)
    text(cx, cy - h / 2 + 6, s, fs=fs, font=font, color=color, align="center", groups=g)

# ---------------------------------------------------------------- logos (SVG)
S = '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64">{}</svg>'
def badge(bg, inner):
    return S.format(f'<rect width="64" height="64" rx="14" fill="{bg}"/>' + inner)

LOGO = {
 "windows": S.format('<g fill="#0078D4"><rect x="6" y="6" width="25" height="25"/>'
     '<rect x="33" y="6" width="25" height="25"/><rect x="6" y="33" width="25" height="25"/>'
     '<rect x="33" y="33" width="25" height="25"/></g>'),
 "debian": S.format('<path d="M40 11 C22 6 8 19 9 35 C10 51 28 58 40 50 C50 43 47 29 36 28 '
     'C28 27 25 35 30 40" fill="none" stroke="#A80030" stroke-width="6" stroke-linecap="round"/>'),
 "ubuntu": S.format('<circle cx="32" cy="32" r="30" fill="#E95420"/>'
     '<circle cx="32" cy="32" r="13" fill="none" stroke="#fff" stroke-width="6"/>'
     + "".join(f'<circle cx="{cx}" cy="{cy}" r="6" fill="#fff" stroke="#E95420" stroke-width="3"/>'
               for cx, cy in [(52, 32), (22, 14.7), (22, 49.3)])),
 "vyos": S.format('<circle cx="32" cy="32" r="30" fill="#1d3b6e"/>'
     '<g stroke="#fff" stroke-width="4" stroke-linecap="round" fill="none">'
     '<path d="M32 10v16M26 16l6-6 6 6"/><path d="M32 54V38M26 48l6 6 6-6"/>'
     '<path d="M10 32h16M16 26l-6 6 6 6"/><path d="M54 32H38M48 26l6 6-6 6"/></g>'),
 "laptop": S.format('<rect x="12" y="14" width="40" height="27" rx="3" fill="none" stroke="#495057" stroke-width="4"/>'
     '<path d="M5 47h54l-4 6H9z" fill="#495057"/>'),
 "sysmon": badge("#0078D4", '<rect x="12" y="14" width="40" height="28" rx="3" fill="none" stroke="#fff" stroke-width="3.5"/>'
     '<path d="M16 29h8l4-8 6 14 4-6h10" fill="none" stroke="#fff" stroke-width="3" stroke-linejoin="round"/>'
     '<path d="M24 50h16M32 42v8" stroke="#fff" stroke-width="3.5"/>'),
 "nxlog": badge("#12263f", '<text x="32" y="38" font-family="Arial,Helvetica" font-weight="bold" font-size="26" '
     'fill="#fff" text-anchor="middle">nx</text><text x="32" y="53" font-family="Arial,Helvetica" '
     'font-weight="bold" font-size="12" fill="#3ec1a4" text-anchor="middle">LOG</text>'),
 "auditd": badge("#2b2b2b", '<circle cx="28" cy="28" r="13" fill="none" stroke="#fff" stroke-width="4.5"/>'
     '<path d="M38 38l13 13" stroke="#FCC624" stroke-width="7" stroke-linecap="round"/>'),
 "syslogng": badge("#0d5c9e", '<g stroke="#fff" stroke-width="3.5" stroke-linecap="round">'
     '<path d="M14 15h36M14 23h28M14 31h33"/></g><text x="32" y="55" font-family="Arial,Helvetica" '
     'font-weight="bold" font-size="20" fill="#7fd3ff" text-anchor="middle">ng</text>'),
 "python": S.format('<rect x="6" y="6" width="34" height="34" rx="10" fill="#3776AB"/>'
     '<rect x="24" y="24" width="34" height="34" rx="10" fill="#FFD43B"/>'
     '<circle cx="15" cy="15" r="3" fill="#fff"/><circle cx="49" cy="49" r="3" fill="#fff"/>'),
 "splunk": badge("#000", '<defs><linearGradient id="g" x1="0" x2="1"><stop offset="0" stop-color="#ED0080"/>'
     '<stop offset="1" stop-color="#F99D1C"/></linearGradient></defs>'
     '<path d="M20 16l22 16-22 16" fill="none" stroke="url(#g)" stroke-width="8" stroke-linecap="round" stroke-linejoin="round"/>'),
 "splunkuf": badge("#000", '<defs><linearGradient id="g" x1="0" x2="1"><stop offset="0" stop-color="#ED0080"/>'
     '<stop offset="1" stop-color="#F99D1C"/></linearGradient></defs>'
     '<path d="M14 14l18 13-18 13" fill="none" stroke="url(#g)" stroke-width="7" stroke-linecap="round" stroke-linejoin="round"/>'
     '<text x="46" y="55" font-family="Arial,Helvetica" font-weight="bold" font-size="15" fill="#fff" text-anchor="middle">UF</text>'),
 "suricata": badge("#F7941D", '<ellipse cx="32" cy="34" rx="15" ry="18" fill="#fff"/>'
     '<ellipse cx="22" cy="17" rx="4" ry="5" fill="#fff"/><ellipse cx="42" cy="17" rx="4" ry="5" fill="#fff"/>'
     '<circle cx="26" cy="31" r="4" fill="#2b2b2b"/><circle cx="38" cy="31" r="4" fill="#2b2b2b"/>'
     '<ellipse cx="32" cy="43" rx="4" ry="3" fill="#2b2b2b"/>'),
 "logrotate": badge("#495057", '<g fill="none" stroke="#fff" stroke-width="4" stroke-linecap="round">'
     '<path d="M48 30a16 16 0 0 0-30-7"/><path d="M16 34a16 16 0 0 0 30 7"/></g>'
     '<path d="M14 14v12h12z" fill="#fff"/><path d="M50 50V38H38z" fill="#fff"/>'),
 "plc": badge("#343a40", '<rect x="12" y="10" width="40" height="44" rx="3" fill="#dee2e6"/>'
     '<rect x="17" y="15" width="30" height="12" fill="#2b8a3e"/>'
     + "".join(f'<rect x="{17+i*8}" y="34" width="5" height="14" fill="#495057"/>' for i in range(4))
     + '<circle cx="42" cy="21" r="2.5" fill="#8ce99a"/>'),
}

# ---------------------------------------------------------------- cartes
DARK, MUTED, FAINT = "#1e1e1e", "#495057", "#adb5bd"
W, H = 380, 232

def card(x0, y0, role, color, name, ip, os_, hw, os_logo, apps, access=None, w=W):
    g = [rid()]
    rect(x0, y0, w, H, stroke=color, bg="#ffffff", sw=2, groups=g)
    text(x0 + 22, y0 + 16, role.upper(), fs=12, font=6, color=color, groups=g)
    text(x0 + 22, y0 + 34, name, fs=28, font=7, color=DARK, groups=g)
    text(x0 + 22, y0 + 76, ip, fs=16, font=8, color=DARK, groups=g)
    text(x0 + 22, y0 + 100, os_, fs=16, font=6, color=MUTED, groups=g)
    text(x0 + 22, y0 + 123, hw, fs=13, font=6, color=FAINT, groups=g)
    image(x0 + w - 70, y0 + 18, 48, LOGO[os_logo], groups=g)
    line(x0 + 22, y0 + 152, x0 + w - 22, y0 + 152, groups=g)
    for i, (logo, label) in enumerate(apps):
        ix = x0 + 22 + i * 118
        image(ix, y0 + 162, 40, LOGO[logo], groups=g)
        text(ix, y0 + 207, label, fs=12, font=6, color=MUTED, groups=g)
    if access:
        lw = len(access) * 12 * 0.6 + 22
        chip(x0 + w - 18 - lw / 2, y0, access, "#868e96", fs=12, fill="#f1f3f5", groups=g)

C = dict(win="#1971c2", lin="#2f9e44", alert="#e03131", uf="#6741d9",
         ot="#f08c00", modbus="#868e96", admin="#868e96")

# ---------------------------------------------------------------- titre
text(80, 30, "Architecture de détection — APT-H2G2", fs=38, font=7)
text(82, 82, "Binôme 2 · LAN 192.168.2.0/24 · Équipe 7raccoon · Workzone 48", fs=17, font=6, color=MUTED)

# ---------------------------------------------------------------- accès
pg = [rid()]
rect(80, 175, 300, 120, stroke="#868e96", bg="#f8f9fa", sw=2, groups=pg)
text(102, 191, "ADMIN", fs=12, color="#868e96", groups=pg)
text(102, 209, "Ton poste", fs=28, font=7, groups=pg)
text(102, 251, "réseau CyberRange", fs=16, color=MUTED, groups=pg)
image(300, 195, 56, LOGO["laptop"], groups=pg)

card(560, 120, "Passerelle / routeur", "#495057", "vyos",
     "192.168.2.254 · 192.168.1.148", "VyOS", "1 vCPU · 0,75 Go RAM", "vyos",
     [("vyos", "NAT / port-fwd")])
arrow([(380, 235), (560, 235)], C["admin"], style="dashed")
chip(470, 192, "→ 192.168.1.148\nSSH 23xx\nRDP 3390\nWeb 8001", C["admin"], fs=11)

# ---------------------------------------------------------------- LAN
rect(40, 400, 2000, 1000, stroke="#ced4da", bg="transparent", sw=2, style="dashed")
text(64, 414, "LAN binôme 2 — 192.168.2.0/24", fs=18, font=7, color="#868e96")
arrow([(750, 352), (750, 400)], C["admin"], style="dashed")
text(764, 364, "redirection de ports vers chaque VM", fs=12, color="#868e96")

card(100, 460, "Poste Windows (victime)", C["win"], "winserver2022-2",
     "192.168.2.30", "Windows Server 2022", "4 vCPU · 3,5 Go RAM", "windows",
     [("sysmon", "Sysmon"), ("nxlog", "NXLog")], access="SSH :2330 · RDP :3390")

card(100, 780, "Client Linux (victime)", C["lin"], "DEBIAN-13-CLI-2",
     "192.168.2.10", "Debian 13", "4 vCPU · 1 Go RAM", "debian",
     [("auditd", "auditd"), ("syslogng", "syslog-ng"), ("python", "client Modbus")],
     access="SSH :2310")

card(100, 1110, "Automate simulé (OT)", C["ot"], "plc-2",
     "192.168.2.50", "Debian 13", "1 vCPU · 1 Go RAM", "debian",
     [("plc", "Modbus/TCP :502")], access="SSH :2350")

card(640, 1110, "Sonde NIDS", C["alert"], "suricata-2",
     "192.168.2.40 + capture", "Ubuntu 24.04 LTS", "2 vCPU · 2 Go RAM", "ubuntu",
     [("suricata", "Suricata 8"), ("syslogng", "syslog-ng")], access="SSH :2340")

card(1100, 780, "Collecteur de logs", C["uf"], "ubuntu-2",
     "192.168.2.20", "Ubuntu 24.04 LTS", "4 vCPU · 1,5 Go RAM", "ubuntu",
     [("syslogng", "syslog-ng :601"), ("splunkuf", "Splunk UF"), ("logrotate", "logrotate")],
     access="SSH :2320")

card(1640, 780, "SIEM", C["uf"], "splunk-2",
     "192.168.2.90", "Ubuntu 24.04 LTS", "4 vCPU · 5 Go RAM", "ubuntu",
     [("splunk", "Splunk Enterprise")], access="SSH :2390 · Web :8001")

# ---------------------------------------------------------------- flux
# Windows -> collecteur
arrow([(480, 560), (1290, 560), (1290, 780)], C["win"], sw=3)
chip(830, 560, "Sysmon + Security → NXLog (JSON)\nsyslog RFC 5424 · TCP · éph. → 601", C["win"], fs=12)
# Linux -> collecteur
arrow([(480, 896), (1100, 896)], C["lin"], sw=3)
chip(790, 896, "auditd + syslog → syslog-ng\nRFC 5424 · TCP · éph. → 601", C["lin"], fs=12)
# Modbus legitime + 0x5A
arrow([(290, 1012), (290, 1110)], C["modbus"], sw=2)
text(305, 1046, "Modbus/TCP éph. → 502\n(trafic légitime + 0x5A)", fs=12, font=8, color=C["modbus"])
# Port miroir
arrow([(480, 1226), (640, 1226)], C["ot"], sw=2, style="dashed")
chip(560, 1180, "port miroir\nspan-sonde-2", C["ot"], fs=11)
text(486, 1252, "copie plc + LAN vyos\n(interface sans IP)", fs=11, font=8, color=C["ot"])
# Alertes Suricata -> collecteur
arrow([(1020, 1226), (1240, 1226), (1240, 1012)], C["alert"], sw=3)
chip(1240, 1110, "eve.json → syslog-ng\nRFC 5424 · TCP · éph. → 601", C["alert"], fs=12)
# Collecteur -> Splunk
arrow([(1480, 896), (1640, 896)], C["uf"], sw=4)
chip(1560, 856, "Splunk UF\nTCP 9997", C["uf"], fs=12)

# notes chemins
text(1122, 1030, "/syslog/<hôte>/*.log  (host_segment = 2)", fs=12, font=8, color=MUTED)
text(1662, 1030, "index superinfra : os_windows, os_linux\nindex nids : suricata_eve\nparsing props/transforms ici", fs=12, font=8, color=MUTED)

# ---------------------------------------------------------------- légende
LX, LY = 1100, 110
lg = [rid()]
rect(LX, LY, 940, 260, stroke="#ced4da", bg="#f8f9fa", sw=1, groups=lg)
text(LX + 24, LY + 16, "Légende", fs=22, font=7, groups=lg)
items = [
    (C["win"], "solid", 3, "Logs Windows (Sysmon, Security)"),
    (C["lin"], "solid", 3, "Logs Linux (auditd, syslog)"),
    (C["alert"], "solid", 3, "Alertes Suricata EVE JSON (bonus)"),
    (C["uf"], "solid", 4, "Collecteur → SIEM (Splunk UF)"),
    (C["ot"], "dashed", 2, "Copie de trafic (port miroir)"),
    (C["modbus"], "solid", 2, "Trafic Modbus/TCP"),
    (C["admin"], "dashed", 2, "Accès admin depuis ton poste"),
]
for i, (col, st, sw, lab) in enumerate(items):
    cx = LX + 24 + (i // 4) * 330
    cy = LY + 70 + (i % 4) * 44
    arrow([(cx, cy), (cx + 60, cy)], col, sw=sw, style=st, groups=lg)
    text(cx + 76, cy - 10, lab, fs=15, color=DARK, groups=lg)
kx = LX + 680
text(kx, LY + 56, "Carte = une VM", fs=15, font=7, groups=lg)
text(kx, LY + 80, "nom · IP · OS\nvCPU / RAM en gris\nlogos = applis installées", fs=13, color=MUTED, groups=lg)
chip(kx + 50, LY + 168, "SSH :23xx", "#868e96", fs=12, fill="#f1f3f5", groups=lg)
text(kx + 110, LY + 160, "= port d'accès\nvia vyos", fs=12, color=MUTED, groups=lg)
text(kx, LY + 206, "éph. = port source éphémère\nRFC 5424 · framing RFC 6587", fs=12, font=8, color=MUTED, groups=lg)

doc = dict(type="excalidraw", version=2, source="https://excalidraw.com",
           elements=ELEMENTS,
           appState=dict(viewBackgroundColor="#ffffff", gridSize=20),
           files=FILES)
with open(OUT, "w", encoding="utf-8") as f:
    json.dump(doc, f, ensure_ascii=False, indent=1)
print(len(ELEMENTS), "elements,", len(FILES), "images")
