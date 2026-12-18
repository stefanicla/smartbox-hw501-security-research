# -*- coding: utf-8 -*-
"""Inline SVG diagrams for the SmartBox HW501 readable report."""

from html import escape

NAVY = "#0e2742"
NAVY2 = "#1b3a57"
INK = "#1f2933"
MUTED = "#55636f"
FAINT = "#7b8794"
LINE = "#c9d4de"
PANEL = "#f4f7fa"
PANEL2 = "#eef3f7"
ACCENT = "#0e7490"
ACCENT_SOFT = "#e5f3f6"
CRIT = "#a61b1b"
CRIT_SOFT = "#fceceb"
HIGH = "#b54708"
HIGH_SOFT = "#fff0e4"
MED = "#8a5a00"
MED_SOFT = "#fff7df"
LOW = "#245c9c"
LOW_SOFT = "#eaf2fb"
OK = "#17663a"
OK_SOFT = "#e6f5ec"
PURPLE = "#5f4b8b"
PURPLE_SOFT = "#f0edf7"

SANS = "'Open Sans','Noto Sans',sans-serif"
MONO = "'DejaVu Sans Mono',monospace"


def _defs(p):
    return f"""<defs>
  <marker id="{p}-arrow" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6.5" markerHeight="6.5" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="{MUTED}"/></marker>
  <marker id="{p}-arrow-red" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6.5" markerHeight="6.5" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="{CRIT}"/></marker>
  <marker id="{p}-arrow-teal" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6.5" markerHeight="6.5" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="{ACCENT}"/></marker>
  <marker id="{p}-arrow-navy" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6.5" markerHeight="6.5" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="{NAVY}"/></marker>
  <marker id="{p}-arrow-ok" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6.5" markerHeight="6.5" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="{OK}"/></marker>
</defs>"""


def _open(p, w, h, title):
    return (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {w} {h}" '
            f'width="100%" role="img" aria-label="{escape(title)}">'
            f'<title>{escape(title)}</title>{_defs(p)}')


def _close():
    return "</svg>"


def _t(x, y, s, size=12, weight=400, fill=INK, anchor="middle", family=SANS,
       spacing=None, opacity=None):
    extra = f' letter-spacing="{spacing}"' if spacing else ""
    if opacity:
        extra += f' opacity="{opacity}"'
    return (f'<text x="{x}" y="{y}" font-family="{family}" font-size="{size}" '
            f'font-weight="{weight}" fill="{fill}" text-anchor="{anchor}"{extra}>'
            f'{escape(str(s))}</text>')


def _box(x, y, w, h, fill=PANEL, stroke=LINE, sw=1.2, rx=8, dash=None):
    d = f' stroke-dasharray="{dash}"' if dash else ""
    return (f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="{rx}" '
            f'fill="{fill}" stroke="{stroke}" stroke-width="{sw}"{d}/>')


def _arrow(x1, y1, x2, y2, color=MUTED, marker="arrow", dash=None, w=1.7):
    d = f' stroke-dasharray="{dash}"' if dash else ""
    return (f'<line x1="{x1}" y1="{y1}" x2="{x2}" y2="{y2}" stroke="{color}" '
            f'stroke-width="{w}"{d} marker-end="url(#{marker})"/>')


def _path(d, color=MUTED, marker="arrow", dash=None, w=1.7, fill="none"):
    ds = f' stroke-dasharray="{dash}"' if dash else ""
    mk = f' marker-end="url(#{marker})"' if marker else ""
    return (f'<path d="{d}" fill="{fill}" stroke="{color}" stroke-width="{w}"'
            f'{ds}{mk}/>')


def _tag(x, y, w, h, lines, fill="#ffffff", stroke=LINE, size=10.5, color=INK,
         weight=400, rx=4, anchor="middle"):
    out = _box(x, y, w, h, fill=fill, stroke=stroke, sw=0.9, rx=rx)
    cx = x + w / 2 if anchor == "middle" else x + 6
    start = y + (h - (len(lines) - 1) * (size + 2)) / 2 + size * 0.34
    for i, ln in enumerate(lines):
        out += _t(cx, start + i * (size + 2.4), ln, size=size, weight=weight,
                  fill=color, anchor=anchor)
    return out


# ---------------------------------------------------------------- figure 1

def system_context():
    p = "f1"
    s = _open(p, 720, 452, "How the SmartBox sits between the phone, the car, the internet and nearby attackers")
    # zone hints
    s += _t(100, 24, "YOUR DEVICES", 8.5, 700, FAINT, spacing="1.4")
    s += _t(620, 24, "EXTERNAL", 8.5, 700, FAINT, spacing="1.4")

    # vendor
    s += _box(535, 34, 170, 80, fill=PANEL, stroke=LINE)
    s += _t(620, 55, "Vendor servers", 12.5, 700, NAVY)
    s += _t(620, 71, "HTTP · no TLS", 10, 400, MUTED)
    s += _t(620, 86, "update · activation · logs", 9.5, 400, FAINT)
    s += _t(620, 101, "43.138.184.52 · 124.222.149.224", 8.6, 400, FAINT, family=MONO)

    # phone
    s += _box(15, 145, 170, 100, fill=OK_SOFT, stroke="#9cc7ae")
    s += _t(100, 175, "Your phone", 13.5, 700, NAVY)
    s += _t(100, 193, "CarPlay / Android Auto", 10.2, 400, MUTED)
    s += _t(100, 210, "Wi-Fi client", 10.2, 400, MUTED)
    s += _t(100, 230, "trusted device", 9.2, 700, OK)

    # car
    s += _box(535, 145, 170, 100, fill=OK_SOFT, stroke="#9cc7ae")
    s += _t(620, 175, "Car head unit", 13.5, 700, NAVY)
    s += _t(620, 193, "USB connection", 10.2, 400, MUTED)
    s += _t(620, 210, "audio · display · input", 10.2, 400, MUTED)
    s += _t(620, 230, "trusted device", 9.2, 700, OK)

    # device
    s += _box(230, 55, 260, 300, fill="#f6fafc", stroke=NAVY, sw=1.6)
    s += _t(360, 78, "SmartBox HW501", 14, 700, NAVY)
    s += _t(360, 92, "the device under assessment", 9.5, 400, FAINT)

    s += _box(245, 102, 110, 48, fill="#ffffff", stroke=LINE)
    s += _t(300, 121, "Wi-Fi access point", 10.4, 700, NAVY)
    s += _t(300, 136, "default PSK", 9.4, 400, CRIT, family=MONO)

    s += _box(365, 102, 110, 48, fill=CRIT_SOFT, stroke="#e2b3b0")
    s += _t(420, 121, "Web server :80", 10.4, 700, NAVY)
    s += _t(420, 136, "no authentication", 9.4, 700, CRIT)

    s += _box(245, 160, 110, 48, fill="#ffffff", stroke=LINE)
    s += _t(300, 179, "Bluetooth stack", 10.4, 700, NAVY)
    s += _t(300, 194, "AAP · HFP · A2DP", 9.2, 400, MUTED)

    s += _box(365, 160, 110, 48, fill="#ffffff", stroke=LINE)
    s += _t(420, 176, "CarPlay / AA", 10.4, 700, NAVY)
    s += _t(420, 191, "bridge engine", 9.2, 400, MUTED)
    s += _t(420, 203, "AirPlay receiver", 9.2, 400, MUTED)

    s += _box(305, 218, 110, 42, fill="#ffffff", stroke=LINE)
    s += _t(360, 237, "USB bridge", 10.4, 700, NAVY)
    s += _t(360, 251, "AOA gadget", 9.2, 400, MUTED)

    s += _box(245, 272, 230, 66, fill=CRIT_SOFT, stroke="#e2b3b0")
    s += _t(360, 290, "Writable storage", 10.4, 700, NAVY)
    s += _t(360, 305, "AirPlay private key · BT link keys", 9.4, 400, CRIT)
    s += _t(360, 319, "logs · settings · cached phone data", 9.4, 400, MUTED)

    # links
    s += _arrow(185, 195, 228, 195, MUTED, f"{p}-arrow")
    s += _t(207, 187, "Wi-Fi", 8.8, 700, MUTED)
    s += _arrow(490, 195, 533, 195, MUTED, f"{p}-arrow")
    s += _t(511, 186, "USB", 9.2, 700, MUTED)

    # device to vendor (elbow)
    s += _path("M 490 128 L 512 128 L 512 74 L 533 74", MUTED, f"{p}-arrow")

    # attacker
    s += _box(240, 395, 240, 42, fill=CRIT_SOFT, stroke=CRIT, sw=1.3, dash="5 4")
    s += _t(360, 412, "Anyone within Wi-Fi range", 11.5, 700, CRIT)
    s += _t(360, 427, "joins with the default password", 9.4, 400, MUTED)
    s += _arrow(360, 393, 360, 357, CRIT, f"{p}-arrow-red", dash="5 4")

    # legend
    s += _arrow(20, 444, 48, 444, MUTED, f"{p}-arrow")
    s += _t(54, 448, "normal data path", 9.4, 400, MUTED, anchor="start")
    s += _arrow(170, 444, 198, 444, CRIT, f"{p}-arrow-red", dash="5 4")
    s += _t(204, 448, "attack path", 9.4, 400, MUTED, anchor="start")
    s += _t(690, 448, "not to scale", 8.4, 400, FAINT, anchor="end")
    s += _close()
    return s


# ---------------------------------------------------------------- figure 2

def partition_map():
    p = "f2"
    s = _open(p, 720, 402, "Flash partition layout and what each region is used for")
    rows = [
        ("mtd0", "eGON.BT0 + U-Boot", "bootloader · FEL and fastboot available", NAVY, "#ffffff", "no secure boot observed"),
        ("mtd1–2", "env + env-redund", "boot commands · no verify / secure flags", NAVY2, "#ffffff", "read-only in normal use"),
        ("mtd3", "boot", "Linux 5.4.220 kernel · 4 MB", LOW, "#ffffff", "not updated by OTA"),
        ("mtd4", "private", "64 KB · opaque, high-entropy value", PURPLE, "#ffffff", "purpose unknown"),
        ("mtd5", "rootfs", "read-only OS · 5 MB · 324 inodes", ACCENT, "#ffffff", "not updated by OTA"),
        ("mtd6", "rootfs_data", "writable overlay · 512 KB JFFS2", HIGH, "#ffffff", "persists across reboot"),
        ("mtd7", "app", "Squashfs · v126 · 51 inodes · OTA target", "#0b3b5c", "#ffffff", "replaced without a signature"),
        ("mtd8", "UDISK", "1 MB · logs, settings, keys, BT cache", MED, "#ffffff", "writable · no integrity"),
    ]
    y = 30
    for mtd, name, desc, col, fg, note in rows:
        s += _t(14, y + 13, mtd, 9.2, 700, FAINT, anchor="start", family=MONO)
        s += _box(78, y, 132, 30, fill=col, stroke=col, rx=5)
        s += _t(144, y + 19.5, name, 10.8, 700, fg)
        s += _box(220, y, 300, 30, fill="#ffffff", stroke=LINE, sw=0.9, rx=5)
        s += _t(232, y + 19.5, desc, 10.2, 400, INK, anchor="start")
        s += _t(530, y + 19.5, note, 9.4, 400, MUTED, anchor="start")
        y += 40

    s += _t(78, 354, "Schematic, not to scale. Sizes are approximate.", 8.8, 400, FAINT, anchor="start")
    # legend, two rows to keep labels apart
    legend = [
        (NAVY, "boot", 78, 366), (ACCENT, "read-only OS", 218, 366),
        ("#0b3b5c", "OTA target", 388, 366), (HIGH, "writable overlay", 78, 381),
        (MED, "writable data", 238, 381), (PURPLE, "opaque", 420, 381),
    ]
    for col, lab, lx, ly in legend:
        s += f'<rect x="{lx}" y="{ly}" width="9" height="9" rx="2" fill="{col}"/>'
        s += _t(lx + 14, ly + 8, lab, 8.8, 400, MUTED, anchor="start")
    s += _close()
    return s


# ---------------------------------------------------------------- figure 3

def software_components():
    p = "f3"
    s = _open(p, 720, 374, "Main software components in the application partition and how they connect")
    # browser
    s += _box(18, 28, 168, 64, fill=PANEL, stroke=LINE)
    s += _t(102, 51, "Web UI", 12.5, 700, NAVY)
    s += _t(102, 67, "browser on phone or PC", 9.8, 400, MUTED)
    s += _t(102, 81, "jQuery · weui", 9.2, 400, FAINT)

    # update server
    s += _box(224, 22, 206, 78, fill=CRIT_SOFT, stroke=CRIT, sw=1.4)
    s += _t(327, 46, "UpdateServer", 13, 700, NAVY)
    s += _t(327, 62, "SHTTPD 1.42 · port 80", 9.8, 400, MUTED)
    s += _t(327, 77, "10 handlers · no authentication", 9.6, 700, CRIT)
    s += _t(327, 91, "OTA · settings · logs · reset", 9.2, 400, MUTED)

    # main engine
    s += _box(250, 148, 220, 92, fill=NAVY, stroke=NAVY)
    s += _t(360, 176, "CPAAProxyEx", 14.5, 700, "#ffffff")
    s += _t(360, 194, "main daemon · 2.39 MB", 9.8, 400, "#c9d8e6")
    s += _t(360, 209, "CarPlay (iAP2) · Android Auto", 9.4, 400, "#c9d8e6")
    s += _t(360, 223, "AirPlay · discovery · UI control", 9.4, 400, "#c9d8e6")

    # blueware
    s += _box(530, 148, 172, 92, fill=PANEL, stroke=LINE)
    s += _t(616, 172, "blueware", 13, 700, NAVY)
    s += _t(616, 188, "vendor BT stack", 9.6, 400, MUTED)
    s += _t(616, 203, "ZA_NAS_BT01 V2.7.2", 9.2, 400, MUTED, family=MONO)
    s += _t(616, 218, "AAP · iAP2 · HFP · A2DP", 9.2, 400, MUTED)
    s += _t(616, 232, "module authentication", 9.2, 400, FAINT)

    # mdnsd
    s += _box(530, 272, 172, 64, fill=PANEL, stroke=LINE)
    s += _t(616, 295, "mdnsd", 12.5, 700, NAVY)
    s += _t(616, 311, "Apple mDNSResponder", 9.4, 400, MUTED)
    s += _t(616, 325, "advertises CarPlay / AirPlay", 9.2, 400, FAINT)

    # libraries
    s += _box(250, 288, 220, 68, fill=PANEL2, stroke=LINE)
    s += _t(360, 309, "Support libraries", 10.8, 700, NAVY)
    s += _t(360, 324, "libcarplay · libiAP2Link", 9.2, 400, MUTED)
    s += _t(360, 338, "libAirPlay · libCarLifeStub", 9.2, 400, MUTED)
    s += _t(360, 352, "liblvgl · libwebrtc_aec", 9.2, 400, MUTED)

    # arrows
    s += _arrow(186, 60, 222, 60, MUTED, f"{p}-arrow")
    s += _t(204, 52, "HTTP", 8.4, 700, MUTED)
    s += _arrow(327, 100, 327, 146, MUTED, f"{p}-arrow")
    s += _t(340, 127, "launches", 8.6, 400, MUTED, anchor="start")
    s += _arrow(470, 194, 528, 194, MUTED, f"{p}-arrow")
    s += _t(499, 186, "BT", 8.4, 700, MUTED)
    s += _arrow(360, 240, 360, 286, MUTED, f"{p}-arrow")
    s += _t(372, 267, "uses", 8.4, 400, MUTED, anchor="start")

    s += _t(250, 368, "Hardware interfaces — Wi-Fi, USB, Bluetooth and audio — are reached through CPAAProxyEx and the vendor stack.",
            8.6, 400, FAINT, anchor="start")
    s += _close()
    return s


# ---------------------------------------------------------------- figure 4

def boot_flow():
    p = "f4"
    s = _open(p, 720, 442, "Boot sequence, normal startup and the recovery fallback")
    # row 1
    boxes = [
        (18, "Power on", "USB 5 V"),
        (158, "eGON.BT0", "Allwinner boot ROM"),
        (298, "U-Boot", "env, no verify"),
        (438, "Linux 5.4.220", "RISC-V 32-bit"),
        (578, "init script", "mounts and overlays"),
    ]
    for x, t1, t2 in boxes:
        s += _box(x, 38, 124, 56, fill=PANEL, stroke=LINE)
        s += _t(x + 62, 60, t1, 11.5, 700, NAVY)
        s += _t(x + 62, 77, t2, 9.2, 400, MUTED)
    for x in [142, 282, 422, 562]:
        s += _arrow(x, 66, x + 14, 66, MUTED, f"{p}-arrow")
    s += _tag(298, 106, 264, 28, ["no secure boot or verified boot observed"], fill=CRIT_SOFT,
              stroke="#e2b3b0", size=9.2, color=CRIT, weight=700)

    # row 2
    s += _arrow(640, 94, 640, 158, MUTED, f"{p}-arrow")
    s += _path("M 640 158 L 102 158 L 102 176", MUTED, f"{p}-arrow")
    s += _box(18, 178, 168, 58, fill=PANEL, stroke=LINE)
    s += _t(102, 201, "BusyBox init", 11.5, 700, NAVY)
    s += _t(102, 218, "PID 1 · reads /etc/inittab", 9.2, 400, MUTED)
    s += _tag(18, 242, 168, 26, ["root shell configured", "on /dev/console"], fill=CRIT_SOFT,
              stroke="#e2b3b0", size=8.8, color=CRIT, weight=700)

    s += _arrow(186, 207, 226, 207, MUTED, f"{p}-arrow")
    s += _box(228, 178, 112, 58, fill=PANEL, stroke=LINE)
    s += _t(284, 201, "rcS", 11.5, 700, NAVY)
    s += _t(284, 218, "init sequence", 9.2, 400, MUTED)

    s += _arrow(340, 207, 380, 207, MUTED, f"{p}-arrow")
    s += _box(382, 178, 112, 58, fill=PANEL, stroke=LINE)
    s += _t(438, 201, "rc.final", 11.5, 700, NAVY)
    s += _t(438, 218, "starts services", 9.2, 400, MUTED)

    s += _arrow(494, 207, 534, 207, MUTED, f"{p}-arrow")
    s += _box(536, 170, 166, 82, fill="#ffffff", stroke=LINE)
    s += _t(619, 189, "three services", 10.4, 700, NAVY)
    s += _t(619, 205, "CPAAProxyEx  (main app)", 9.2, 400, MUTED)
    s += _t(619, 219, "startap.sh  (Wi-Fi AP)", 9.2, 400, MUTED)
    s += _t(619, 233, "checkapp.sh (one-shot)", 9.2, 400, MUTED)

    # row 3
    s += _arrow(619, 252, 619, 284, MUTED, f"{p}-arrow")
    s += _box(470, 286, 250, 62, fill=PANEL, stroke=LINE)
    s += _t(595, 308, "checkapp.sh: one-shot at 5 seconds", 9.8, 700, NAVY)
    s += _t(595, 324, "is CPAAProxyEx still alive?", 9.6, 400, MUTED)
    s += _t(595, 339, "it is not a continuous watchdog", 8.8, 400, FAINT)

    s += _path("M 595 348 L 595 358", MUTED, None)
    s += _path("M 320 358 L 600 358", MUTED, None)
    s += _arrow(320, 358, 320, 368, MUTED, f"{p}-arrow")
    s += _arrow(600, 358, 600, 368, MUTED, f"{p}-arrow")

    s += _box(210, 370, 220, 50, fill=OK_SOFT, stroke="#9cc7ae")
    s += _t(320, 391, "yes: normal operation", 10.2, 700, OK)
    s += _t(320, 407, "web UI and streaming continue", 8.8, 400, MUTED)

    s += _box(480, 370, 240, 54, fill=CRIT_SOFT, stroke=CRIT, sw=1.3)
    s += _t(600, 389, "no: recovery mode", 10.2, 700, CRIT)
    s += _t(600, 404, "hostapd + /sbin/UpdateServer", 9.2, 400, CRIT)
    s += _t(600, 417, "(byte-identical to the app copy)", 8.4, 400, MUTED)

    s += _t(18, 441, "Even if the main application fails, the recovery server exposes the same unauthenticated API and the same command injection.",
            8.8, 400, FAINT, anchor="start")
    s += _close()
    return s


# ---------------------------------------------------------------- figure 5

def update_flow():
    p = "f5"
    s = _open(p, 720, 450, "How the browser-driven firmware update works and where authenticity is missing")
    s += _box(18, 38, 176, 78, fill=OK_SOFT, stroke="#9cc7ae")
    s += _t(106, 63, "Browser UI", 12.5, 700, NAVY)
    s += _t(106, 80, "phone or PC", 9.6, 400, MUTED)
    s += _t(106, 95, "downloads and posts chunks", 9.2, 400, FAINT)

    s += _box(272, 20, 186, 96, fill=PANEL, stroke=LINE)
    s += _t(365, 44, "Vendor server", 12.5, 700, NAVY)
    s += _t(365, 61, "43.138.184.52", 9.6, 400, MUTED, family=MONO)
    s += _t(365, 77, "plain HTTP · no TLS", 9.4, 700, CRIT)
    s += _t(365, 92, "lastversion · appdatas", 9.2, 400, MUTED)
    s += _t(365, 106, "log upload endpoint", 9.2, 400, MUTED)

    s += _box(530, 38, 172, 78, fill=CRIT_SOFT, stroke=CRIT, sw=1.3)
    s += _t(616, 63, "UpdateServer", 12.5, 700, NAVY)
    s += _t(616, 80, "device · port 80", 9.6, 400, MUTED)
    s += _t(616, 95, "no auth · no CSRF", 9.2, 700, CRIT)
    s += _t(616, 109, "runs with high privilege", 9.2, 400, MUTED)

    s += _box(530, 166, 172, 62, fill=PANEL, stroke=LINE)
    s += _t(616, 188, "Staging area", 11, 700, NAVY)
    s += _t(616, 204, "/tmp/appupdate/", 9.2, 400, MUTED, family=MONO)
    s += _t(616, 218, "tar · app.img · appmd5sum.txt", 8.8, 400, MUTED)

    s += _box(300, 190, 180, 74, fill=CRIT_SOFT, stroke=CRIT, sw=1.2)
    s += _t(390, 211, "MD5 comparison", 11, 700, NAVY)
    s += _t(390, 227, "app.img vs appmd5sum.txt", 8.8, 400, MUTED)
    s += _t(390, 241, "both come from the archive", 8.8, 700, CRIT)
    s += _t(390, 254, "not an authenticity check", 8.8, 400, CRIT)

    s += _box(530, 286, 172, 62, fill=CRIT_SOFT, stroke=CRIT, sw=1.3)
    s += _t(616, 307, "app partition", 11, 700, NAVY)
    s += _t(616, 323, "/dev/by-name/app", 9.2, 400, MUTED, family=MONO)
    s += _t(616, 337, "persistent across reboot", 9.2, 700, CRIT)

    # steps
    s += _arrow(194, 76, 270, 76, MUTED, f"{p}-arrow")
    s += _t(232, 66, "1 GET", 8.6, 700, MUTED)
    s += _arrow(365, 116, 365, 166, MUTED, f"{p}-arrow")
    s += _t(377, 145, "2 chunks", 8.6, 400, MUTED, anchor="start")
    s += _arrow(458, 76, 528, 76, MUTED, f"{p}-arrow")
    s += _t(493, 66, "3 POST", 8.6, 700, MUTED)
    s += _arrow(616, 116, 616, 164, MUTED, f"{p}-arrow")
    s += _t(628, 144, "4 append", 8.6, 400, MUTED, anchor="start")
    s += _arrow(530, 197, 482, 216, MUTED, f"{p}-arrow")
    s += _t(508, 198, "5 unpack", 8.6, 700, MUTED)
    s += _arrow(482, 235, 528, 311, MUTED, f"{p}-arrow")
    s += _t(492, 278, "6 dd", 8.6, 700, MUTED)

    # risk annotations
    s += _t(18, 146, "no transport encryption", 9.2, 700, CRIT, anchor="start")
    s += _t(18, 159, "the browser trusts the server", 9.2, 400, MUTED, anchor="start")
    s += _path("M 196 139 L 300 139 L 300 116", CRIT, f"{p}-arrow-red", dash="4 3", w=1.2)

    s += _t(18, 282, "an attacker on the path or a", 9.2, 700, CRIT, anchor="start")
    s += _t(18, 295, "compromised server can", 9.2, 700, CRIT, anchor="start")
    s += _t(18, 308, "substitute the image and", 9.2, 700, CRIT, anchor="start")
    s += _t(18, 321, "its checksum together.", 9.2, 400, MUTED, anchor="start")
    s += _path("M 196 270 L 258 270 L 258 76 L 268 76", CRIT, f"{p}-arrow-red", dash="4 3", w=1.2)

    s += _t(18, 372, "No signature, no hardware check, no downgrade protection was found in the update code.",
            9.2, 700, NAVY, anchor="start")
    s += _t(18, 388, "The update API itself is unauthenticated: anyone on the access point can drive steps 3–6 directly.",
            9.2, 400, MUTED, anchor="start")
    s += _close()
    return s


# ---------------------------------------------------------------- figure 6

def injection_flow():
    p = "f6"
    s = _open(p, 720, 330, "The confirmed command injection in the log export endpoint")
    # command strip
    s += _box(18, 16, 684, 46, fill="#0e2742", stroke="#0e2742", rx=5)
    s += _t(34, 35, "UpdateServer builds this shell command:", 8.8, 400, "#a9c2d6", anchor="start")
    s += _t(34, 52, 'tar -cvf "<webroot>/applogs-<datetime>-<brand>-<model>-<year>.tar" -C /tmp/logs .',
            8.6, 400, "#ffffff", anchor="start", family=MONO)
    s += _t(606, 52, "<datetime>", 8.6, 700, "#ff9f9f", anchor="start", family=MONO)

    # boxes
    s += _box(18, 110, 150, 88, fill=CRIT_SOFT, stroke=CRIT, sw=1.2)
    s += _t(93, 136, "Attacker", 12, 700, CRIT)
    s += _t(93, 153, "within Wi-Fi range", 9.2, 400, MUTED)
    s += _t(93, 169, "default PSK", 9.2, 400, MUTED)
    s += _t(93, 185, "no credentials", 9.2, 700, CRIT)

    s += _box(196, 118, 108, 72, fill=PANEL, stroke=LINE)
    s += _t(250, 143, "Wi-Fi AP", 10.8, 700, NAVY)
    s += _t(250, 159, "smartBox-xxxx", 8.8, 400, MUTED, family=MONO)
    s += _t(250, 174, "default PSK", 8.8, 400, MUTED, family=MONO)

    s += _box(332, 100, 182, 108, fill=CRIT_SOFT, stroke=CRIT, sw=1.3)
    s += _t(423, 124, "UpdateServer", 11.5, 700, NAVY)
    s += _t(423, 140, "POST /getlogs", 9.2, 400, MUTED, family=MONO)
    s += _t(423, 157, '{"datetime":', 9.2, 400, MUTED, family=MONO)
    s += _t(423, 173, '"20260101$(cmd)"}', 9.2, 700, CRIT, family=MONO)
    s += _t(423, 190, "input is not sanitized", 8.8, 400, MUTED)

    s += _box(542, 100, 160, 108, fill=CRIT_SOFT, stroke=CRIT, sw=1.3)
    s += _t(622, 124, "system()", 11.5, 700, NAVY)
    s += _t(622, 141, "shell runs the command", 9.0, 400, MUTED)
    s += _t(622, 157, "as Uid 0 / Gid 0", 10, 700, CRIT)
    s += _t(622, 174, "full capabilities", 8.8, 400, MUTED)
    s += _t(622, 190, "confirmed in test", 8.8, 700, CRIT)

    s += _box(332, 246, 182, 52, fill=PANEL, stroke=LINE)
    s += _t(423, 267, "web root", 10.4, 700, NAVY)
    s += _t(423, 283, "/tmp/boxupdate/", 8.8, 400, MUTED, family=MONO)

    s += _box(542, 246, 160, 52, fill=CRIT_SOFT, stroke=CRIT, sw=1.2)
    s += _t(622, 267, "attacker downloads", 9.8, 700, CRIT)
    s += _t(622, 283, "GET /<output-file>", 8.8, 400, MUTED, family=MONO)

    # arrows
    s += _arrow(168, 154, 194, 154, MUTED, f"{p}-arrow")
    s += _t(181, 145, "join", 7.8, 700, MUTED)
    s += _arrow(304, 154, 330, 154, MUTED, f"{p}-arrow")
    s += _t(317, 145, "HTTP", 7.8, 700, MUTED)
    s += _arrow(514, 154, 540, 154, MUTED, f"{p}-arrow")
    s += _t(527, 145, "tar", 7.8, 700, MUTED)
    s += _arrow(622, 208, 622, 244, MUTED, f"{p}-arrow")
    s += _t(634, 230, "write", 8.2, 400, MUTED, anchor="start")
    s += _arrow(514, 272, 540, 272, MUTED, f"{p}-arrow")
    s += _t(527, 263, "serve", 7.8, 700, MUTED)

    s += _t(18, 310, "Confirmed on 28 November 2026 with a harmless marker: the file was written and downloaded.",
            8.6, 400, FAINT, anchor="start")
    s += _t(18, 323, "and /proc/self/status reported Uid 0 / Gid 0. Markers were removed afterwards.",
            8.6, 400, FAINT, anchor="start")
    s += _close()
    return s


# ---------------------------------------------------------------- figure 7

def external_comms():
    p = "f7"
    s = _open(p, 720, 420, "External endpoints, the data associated with each, and what was actually observed")
    # device
    s += _box(28, 150, 188, 118, fill=NAVY, stroke=NAVY)
    s += _t(122, 180, "SmartBox HW501", 13.5, 700, "#ffffff")
    s += _t(122, 198, "firmware v126", 9.6, 400, "#c9d8e6")
    s += _t(122, 216, "local services:", 9.2, 400, "#c9d8e6")
    s += _t(122, 231, "web UI :80 · BT · mDNS", 9.2, 400, "#c9d8e6")
    s += _t(122, 250, "no inbound internet service", 8.8, 700, "#7dd3e0")

    # local browser
    s += _box(28, 34, 188, 78, fill=OK_SOFT, stroke="#9cc7ae")
    s += _t(122, 59, "Browser on the AP", 11.5, 700, NAVY)
    s += _t(122, 76, "phone or laptop", 9.4, 400, MUTED)
    s += _t(122, 92, "http://192.168.5.1", 9.0, 400, MUTED, family=MONO)
    s += _arrow(122, 114, 122, 148, OK, f"{p}-arrow-ok")
    s += _t(134, 134, "observed", 8.4, 700, OK, anchor="start")

    # endpoints
    eps = [
        (34, "43.138.184.52", "Update and log server", "HTTP · no TLS", "metadata · firmware chunks · logs", "browser-driven; not observed", "not observed automatically"),
        (152, "124.222.149.224", "Activation and licensing", "HTTP · no TLS", "cpuid · mfiid · OS version · sign", "not observed", "unit was already licensed"),
        (270, "49.234.37.233:8000", "Bluetooth module auth", "HTTP · AES-128-ECB", "user_name · bt_mac · wifi_mac · ids", "not demonstrated", "only local AUTHREQ seen"),
    ]
    for y, ip, role, proto, data, status1, status2 in eps:
        s += _box(430, y, 272, 92, fill=PANEL, stroke=LINE)
        s += _t(444, y + 20, ip, 11, 700, NAVY, anchor="start", family=MONO)
        s += _t(444, y + 37, role, 9.4, 700, ACCENT, anchor="start")
        s += _t(444, y + 52, proto, 8.8, 400, CRIT, anchor="start")
        s += _t(444, y + 66, data, 8.6, 400, MUTED, anchor="start")
        s += _t(444, y + 80, status1 + " · " + status2, 8.4, 400, FAINT, anchor="start")

    # dashed arrows
    s += _path("M 216 178 L 300 178 L 300 80 L 428 80", MUTED, f"{p}-arrow", dash="5 4")
    s += _path("M 216 208 L 400 208 L 400 198 L 428 198", MUTED, f"{p}-arrow", dash="5 4")
    s += _path("M 216 238 L 330 238 L 330 316 L 428 316", MUTED, f"{p}-arrow", dash="5 4")

    # legend
    s += _arrow(28, 398, 56, 398, OK, f"{p}-arrow-ok")
    s += _t(63, 402, "observed locally", 8.8, 400, MUTED, anchor="start")
    s += _arrow(175, 398, 203, 398, MUTED, f"{p}-arrow", dash="5 4")
    s += _t(210, 402, "capability in code/UI, not observed in testing", 8.8, 400, MUTED, anchor="start")
    s += _t(706, 402, "no autonomous external traffic in 240 s idle or after reboot", 8.8, 700, OK, anchor="end")
    s += _close()
    return s


# ---------------------------------------------------------------- figure 8

def risk_matrix():
    p = "f8"
    s = _open(p, 720, 444, "Everyday risk matrix: likelihood of exploitation versus practical impact")
    x0, y0, cw, ch = 132, 42, 190, 106
    cells = [
        (0, 0, "#eef6ef", "Unlikely / Severe"),
        (1, 0, "#fbe7e4", "Possible / Severe"),
        (2, 0, "#f6d3cf", "Likely / Severe"),
        (0, 1, "#f7f6ef", "Unlikely / Major"),
        (1, 1, "#fdece0", "Possible / Major"),
        (2, 1, "#f9dcc7", "Likely / Major"),
        (0, 2, "#f4f8f1", "Unlikely / Moderate"),
        (1, 2, "#fdf6e5", "Possible / Moderate"),
        (2, 2, "#fbecc6", "Likely / Moderate"),
    ]
    for cx, cy, fill, lab in cells:
        s += f'<rect x="{x0 + cx*cw}" y="{y0 + cy*ch}" width="{cw}" height="{ch}" fill="{fill}" stroke="#ffffff" stroke-width="2"/>'

    # axis labels
    s += _t(x0 + cw * 0.5, y0 + 3 * ch + 20, "Unlikely", 9.4, 700, MUTED)
    s += _t(x0 + cw * 1.5, y0 + 3 * ch + 20, "Possible", 9.4, 700, MUTED)
    s += _t(x0 + cw * 2.5, y0 + 3 * ch + 20, "Likely", 9.4, 700, MUTED)
    s += _t(x0 + 1.5 * cw, y0 + 3 * ch + 39, "Likelihood in everyday use", 9.2, 400, FAINT)

    s += _t(x0 - 14, y0 + ch * 0.5 + 4, "Severe", 9.4, 700, MUTED, anchor="end")
    s += _t(x0 - 14, y0 + ch * 1.5 + 4, "Major", 9.4, 700, MUTED, anchor="end")
    s += _t(x0 - 14, y0 + ch * 2.5 + 4, "Moderate", 9.4, 700, MUTED, anchor="end")
    s += (f'<text x="{x0 - 58}" y="{y0 + 1.5 * ch}" font-family="{SANS}" font-size="9.2" fill="{FAINT}" '
          f'text-anchor="middle" transform="rotate(-90 {x0 - 58} {y0 + 1.5 * ch})">Impact if exploited</text>')

    chips = [
        ("R-01", 0, 2, CRIT, CRIT_SOFT),
        ("R-02", 1, 1, CRIT, CRIT_SOFT),
        ("R-06", 1, 2, CRIT, CRIT_SOFT),
        ("R-05", 0, 0, HIGH, HIGH_SOFT),
        ("R-03", 2, 1, HIGH, HIGH_SOFT),
        ("R-04", 2, 2, HIGH, HIGH_SOFT),
        ("R-07", 1, 1, HIGH, HIGH_SOFT),
        ("R-09", 0, 1, MED, MED_SOFT),
        ("R-08", 2, 0, MED, MED_SOFT),
    ]
    # custom offsets to avoid overlap
    positions = {
        "R-01": (x0 + 2 * cw + cw / 2, y0 + 0 * ch + 58),
        "R-02": (x0 + 1 * cw + 48, y0 + 0 * ch + 48),
        "R-06": (x0 + 1 * cw + 130, y0 + 0 * ch + 76),
        "R-05": (x0 + 0 * cw + cw / 2, y0 + 0 * ch + 58),
        "R-03": (x0 + 2 * cw + 55, y0 + 1 * ch + 48),
        "R-04": (x0 + 2 * cw + 138, y0 + 1 * ch + 48),
        "R-07": (x0 + 1 * cw + cw / 2, y0 + 1 * ch + 76),
        "R-09": (x0 + 0 * cw + cw / 2, y0 + 1 * ch + 58),
        "R-08": (x0 + 2 * cw + cw / 2, y0 + 2 * ch + 58),
    }
    for fid, cx, cy, col, bg in chips:
        px, py = positions[fid]
        w = 46
        s += f'<rect x="{px - w/2}" y="{py - 13}" width="{w}" height="26" rx="13" fill="#ffffff" stroke="{col}" stroke-width="1.4"/>'
        s += _t(px, py + 4, fid, 9.4, 700, col)

    # legend, on its own row beneath the axis label
    s += _t(28, 426, "Technical severity:", 8.8, 700, MUTED, anchor="start")
    for i, (lab, col) in enumerate([("Critical", CRIT), ("High", HIGH), ("Medium", MED)]):
        s += f'<rect x="{160 + i*110}" y="418" width="9" height="9" rx="2" fill="{col}"/>'
        s += _t(174 + i*110, 426, lab, 8.8, 400, MUTED, anchor="start")
    s += _close()
    return s


# ---------------------------------------------------------------- figure 9

def methodology_steps():
    p = "f9"
    s = _open(p, 720, 132, "Five phases of the assessment")
    steps = [
        ("01", "Acquire & verify", "public OTA chunks\nMD5 + SHA-256"),
        ("02", "Static analysis", "Squashfs, ELF, strings\nREA / Ghidra"),
        ("03", "Live validation", "API probe, benign RCE\nrootfs and key dumps"),
        ("04", "Network behavior", "240 s capture\nreboot capture"),
        ("05", "Report & cleanup", "evidence index\nhost and device cleanup"),
    ]
    x = 18
    w = 132
    gap = 8
    for i, (num, title, detail) in enumerate(steps):
        s += _box(x, 28, w, 74, fill=PANEL if i != 2 else CRIT_SOFT,
                  stroke=LINE if i != 2 else "#e2b3b0", rx=6)
        s += _t(x + 12, 47, num, 8.4, 700, ACCENT if i != 2 else CRIT, anchor="start")
        s += _t(x + 12, 64, title, 9.8, 700, NAVY, anchor="start")
        for j, line in enumerate(detail.split("\n")):
            s += _t(x + 12, 80 + j * 12, line, 8.0, 400, MUTED, anchor="start")
        if i < 4:
            s += _arrow(x + w + 1, 65, x + w + gap - 1, 65, MUTED, f"{p}-arrow", w=1.4)
        x += w + gap
    s += _t(18, 120, "Each phase recorded commands, tool versions and evidence hashes; original firmware remained read-only.",
            8.4, 400, FAINT, anchor="start")
    s += _close()
    return s
