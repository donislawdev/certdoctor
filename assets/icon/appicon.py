"""Draw the Cert Doctor icon - a certificate's seal with a bean on it, under a bandage - from shapes.

    python assets/icon/appicon.py                  certdoctor.png, .ico and .icns beside this file
    python assets/icon/appicon.py --sheet out.png  every size on a light and a dark background
    python assets/icon/appicon.py --self-test      only the check every run starts with

Then make the resources of both Windows programs again, and the picture a
shared link shows, which has the icon on it:

    bash .github/scripts/winres.sh
    python assets/social-preview/social_preview.py

WHY A SCRIPT AND NOT A DRAWING. Made of shapes, the icon carries no artwork
anybody else made, so there is no copyright to inherit and nothing to attribute
in THIRD-PARTY-NOTICES.md. The shapes are written as SVG here and Inkscape
turns them into pixels. Inkscape and Pillow are tools on the machine that runs
this - neither is linked into anything we ship, and the pictures they write are
ours. Drawn with Inkscape 1.4 and Pillow 12.3.0.

WHAT USES WHICH FILE. certdoctor.ico becomes a Windows resource of both
programs, which .github/scripts/winres.sh makes and CI makes again to compare
the bytes. It is the installer's icon too. certdoctor.icns goes into the macOS
.app bundle. certdoctor.png is the picture for everything else - the window on
Linux, the bar across the top of the window, the website, the packages. A Linux
binary carries no icon at all.

WHY THIS PICTURE. The owner's other programs put a legume beside what the
program does: a bean under a Wi-Fi sign, chickpeas on a file, a bean and a
clock, beans in a list of services. This one is a certificate somebody treats,
which is the name of the program drawn out. The gold bean on blue stays from the
icon before it, a shield that said antivirus and lost its bean at 16 pixels.
Looked at and refused on 2026-12-29: a green badge with a cross (reads as
"add" when small), a padlock with a bandage (every password manager has one),
and a stethoscope on a certificate (the outline of two of the others).

WHAT AN ICON HAS TO SURVIVE. Few shapes, a thick outline in a darker shade of
what it goes round, and fine detail left OUT when small rather than shrunk. So
there are two drawings. The small one has no ribbon, no ring and no dots on
the bandage, a thicker outline, and larger parts that fill the space the
ribbon gave back.

EVERY SIZE IS DRAWN AT THAT SIZE, and the .ico and .icns writers below are
written by hand for that reason. Pillow's writers scale one picture into every
size, and a 16 px icon reduced from a detailed one is a smudge.
"""

import argparse
import io
import math
import os
import pathlib
import shutil
import struct
import subprocess
import tempfile

from PIL import Image, ImageChops, ImageDraw

HERE = pathlib.Path(__file__).resolve().parent

# The canvas the shapes are written on. Every number below is in its units.
CANVAS = 256

# Up to this size the small drawing is used - see the module comment.
SMALL_UP_TO = 24

# A picture is drawn this many times larger, though never above LARGEST
# pixels, and averaged down, square by square. Averaging cannot overshoot, where a sharper filter leaves a pale
# line round a dark outline on a light task bar.
OVER, LARGEST = 8, 4096

NAVY = "#13264D"
BROWN = "#5E3608"
# Light at the upper left, the colour itself at the lower right, the outline.
# The blue ends in the colour of the window's main action - Accent in
# internal/gui/look/palette.go.
BLUE = ("#6FB1FF", "#3570D6", NAVY)
GOLD = ("#FFDF7A", "#F0A024", BROWN)
RED = ("#F5786A", "#D43E2D", "#5A130C")
SKIN = ("#FFE3C2", "#F2BE8B", "#6B3A1B")
RING = "#BFDCFF"
PAD = "#FFF6EA"


class Drawing:
    """Pieces of SVG on the canvas, drawn in the order they are added."""

    def __init__(self):
        self.fades, self.pieces = [], []

    def add(self, *pieces):
        self.pieces.extend(pieces)

    def fade(self, light, base, along='x1="0" y1="0" x2="0.45" y2="1"'):
        name = f"f{len(self.fades)}"
        self.fades.append(f'<linearGradient id="{name}" {along}><stop offset="0" stop-color="{light}"/>'
                          f'<stop offset="1" stop-color="{base}"/></linearGradient>')
        return f"url(#{name})"

    def svg(self):
        return (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {CANVAS} {CANVAS}" width="{CANVAS}" height="{CANVAS}">'
                f'<defs>{"".join(self.fades)}</defs>{"".join(self.pieces)}</svg>\n')


# --------------------------------------------------------------------------- #
# the shapes
# --------------------------------------------------------------------------- #

def seal(d, x, y, r, line, points):
    """The seal of a certificate: a circle with a toothed edge."""
    corners = []
    for i in range(points * 2):
        turn = math.pi * i / points - math.pi / 2
        reach = r if i % 2 == 0 else r * 0.87
        corners.append(f"{x + reach * math.cos(turn):.2f} {y + reach * math.sin(turn):.2f}")
    light, base, edge = BLUE
    d.add(f'<path d="M {" L ".join(corners)} Z" fill="{d.fade(light, base)}" stroke="{edge}" stroke-width="{line}" '
          'stroke-linejoin="round"/>')


def ribbon(d, x, y, length, width, line):
    """The left end of the ribbon under the seal, notched. The right one is not
    drawn: the bandage covers it, and only splinters of it looked out."""
    light, base, edge = RED
    half = width / 2
    shape = f"M {-half} 0 H {half} V {length} L 0 {length - width * 0.42:.1f} L {-half} {length} Z"
    d.add(f'<path d="{shape}" fill="{d.fade(light, base)}" stroke="{edge}" stroke-width="{line}" stroke-linejoin="round" '
          f'transform="translate({x} {y}) rotate(22)"/>')


# A kidney bean standing on its end, 204 units tall, its hollow to the right:
# full round ends, one soft dent, and light down the other side. It is the bean
# of Better Windows Services, the same owner's, so the family shares one.
BEAN_TALL = 204
BEAN = ("M 0 -101 C 33 -101 57 -81 57 -52 C 57 -28 40 -24 40 0 C 40 24 59 28 59 54 "
        "C 59 84 35 103 2 103 C -38 103 -62 56 -62 4 C -62 -52 -40 -101 0 -101 Z")
BEAN_LIGHT = "M -9 82 C -33 78 -46 42 -45 2 C -44 -14 -31 -12 -31 2 C -32 34 -20 56 0 68 C 9 74 2 84 -9 82 Z"


def bean(d, x, y, length, line, detail):
    light, base, edge = GOLD
    turn, scale = 68, length / BEAN_TALL
    # The light comes from the upper left of the picture, not of the bean, so
    # the direction of the fade is turned back by what the bean is turned.
    back = math.radians(-turn)
    fx = -70 * math.cos(back) + 80 * math.sin(back)
    fy = -70 * math.sin(back) - 80 * math.cos(back)
    fill = d.fade(light, base, f'gradientUnits="userSpaceOnUse" x1="{fx:.1f}" y1="{fy:.1f}" x2="{-fx * 0.7:.1f}" y2="{-fy * 0.7:.1f}"')
    d.add(f'<g transform="translate({x} {y}) rotate({turn}) scale({scale:.4f})">', f'<path d="{BEAN}" fill="{fill}"/>')
    if detail:
        d.add(f'<path d="{BEAN_LIGHT}" fill="#FFFFFF" fill-opacity="0.75"/>',
              f'<ellipse cx="23" cy="1" rx="6.5" ry="17" fill="{edge}"/>')
    d.add(f'<path d="{BEAN}" fill="none" stroke="{edge}" stroke-width="{line / scale:.1f}" stroke-linejoin="round"/>', "</g>")


def bandage(d, x, y, length, width, line, detail):
    """A sticking plaster with its pale pad, lying from corner to corner."""
    light, base, edge = SKIN
    pad = width * 0.62
    d.add(f'<g transform="translate({x} {y}) rotate(-45)">',
          f'<rect x="{-length / 2}" y="{-width / 2}" width="{length}" height="{width}" rx="{width / 2}" '
          f'fill="{d.fade(light, base)}" stroke="{edge}" stroke-width="{line}"/>',
          f'<rect x="{-pad / 2:.1f}" y="{(line - width) / 2:.1f}" width="{pad:.1f}" height="{width - line:.1f}" fill="{PAD}"/>')
    if detail:
        for along in (-1, 1):
            for across in (-1, 1):
                d.add(f'<circle cx="{along * length * 0.335:.1f}" cy="{across * width * 0.16:.1f}" r="{width * 0.062:.1f}" '
                      f'fill="{edge}" fill-opacity="0.65"/>')
    d.add("</g>")


# --------------------------------------------------------------------------- #
# the picture
# --------------------------------------------------------------------------- #

def drawing(detail):
    """The icon. The bean stands off the middle of the seal, clear of the bandage."""
    d = Drawing()
    if not detail:
        seal(d, 114, 116, 104, 15, 12)
        bean(d, 108, 104, 140, 12, False)
        bandage(d, 188, 190, 134, 64, 13, False)
        return d
    ribbon(d, 85, 152, 90, 52, 10)
    seal(d, 116, 110, 102, 10, 14)
    d.add(f'<circle cx="116" cy="110" r="74.5" fill="none" stroke="{RING}" stroke-width="5" stroke-opacity="0.9"/>')
    bean(d, 111, 104, 118, 8, True)
    bandage(d, 188, 186, 130, 56, 8.5, True)
    return d


def inkscape():
    """Inkscape on PATH, or where its Windows installer puts it."""
    usual = pathlib.Path(os.environ.get("ProgramFiles", "")) / "Inkscape" / "bin" / "inkscape.exe"
    found = shutil.which("inkscape") or (str(usual) if usual.is_file() else None)
    if not found:
        raise SystemExit("appicon: Inkscape is needed to draw the icon - https://inkscape.org")
    return found


def pixels(d, side):
    """The drawing as a picture side pixels square."""
    with tempfile.TemporaryDirectory() as folder:
        source, target = pathlib.Path(folder) / "icon.svg", pathlib.Path(folder) / "icon.png"
        source.write_text(d.svg(), encoding="utf-8", newline="")
        done = subprocess.run([inkscape(), str(source), "--export-type=png", f"--export-width={side}",
                               f"--export-filename={target}"], capture_output=True, text=True, timeout=120)
        if done.returncode or not target.is_file():
            raise SystemExit(f"appicon: Inkscape drew nothing: {done.stderr[-300:]}")
        with Image.open(target) as picture:
            return picture.convert("RGBA").copy()


def leaves_its_frame(d):
    """Whether anything touches the edge of the canvas, so that a shape is cut off there.

    Asked at 1024 pixels whatever size is wanted. At 80 pixels the outermost
    one is three units of the canvas wide, and a drawing that keeps clear of
    the edge touches it all the same."""
    picture = pixels(d, 1024)
    border = Image.new("L", picture.size, 255)
    ImageDraw.Draw(border).rectangle([1, 1, picture.width - 2, picture.height - 2], fill=0)
    return ImageChops.multiply(picture.getchannel("A"), border).getbbox() is not None


def averaged(d, size):
    """The drawing at size, from one several times larger."""
    return pixels(d, size * min(OVER, LARGEST // size)).resize((size, size), Image.BOX)


_DRAWN = {}


def render(size):
    if size not in _DRAWN:
        _DRAWN[size] = averaged(drawing(size > SMALL_UP_TO), size)
    return _DRAWN[size]


def png_bytes(image):
    buffer = io.BytesIO()
    image.save(buffer, format="PNG", optimize=True)
    return buffer.getvalue()


# --------------------------------------------------------------------------- #
# the files
# --------------------------------------------------------------------------- #

# The sizes Windows shows an app's icon at, across its display scales: the
# target sizes of Microsoft's "Construct your Windows app's icon"
# (learn.microsoft.com, windows/apps/design/iconography/app-icon-construction,
# read 2026-12-29). 36 is the task bar at 150 percent. Without a size of its
# own Windows scales the next larger one.
ICO_SIZES = (16, 20, 24, 30, 32, 36, 40, 48, 60, 64, 72, 80, 96, 256)


def ico(path):
    """A Windows icon, one PNG per size, each drawn at that size.

    The layout is ICONDIR (reserved 0, type 1, count) and one 16 byte entry per
    image: width and height (0 means 256), colour count, reserved, planes,
    bits per pixel, payload length, payload offset. A PNG payload is accepted
    by Windows for every size since Vista."""
    payloads = [png_bytes(render(size)) for size in ICO_SIZES]
    offset = 6 + 16 * len(payloads)
    head = struct.pack("<HHH", 0, 1, len(payloads))
    entries = b""
    for size, payload in zip(ICO_SIZES, payloads):
        side = 0 if size == 256 else size
        entries += struct.pack("<BBBBHHII", side, side, 0, 0, 1, 32, len(payload), offset)
        offset += len(payload)
    path.write_bytes(head + entries + b"".join(payloads))


# What a .icns holds and the name macOS reads each size under, as iconutil
# writes them. A pixel size appears twice when it answers two questions - 32 px
# is the 32 point icon and the 16 point one on a Retina screen.
ICNS_TYPES = (
    (b"ic04", 16), (b"ic11", 32), (b"ic05", 32), (b"ic12", 64), (b"ic07", 128),
    (b"ic13", 256), (b"ic08", 256), (b"ic14", 512), (b"ic09", 512), (b"ic10", 1024),
)

# The two that are not a PNG. MEASURED on macOS 27.2.1 on 2026-12-29: a PNG
# under icp4 and icp5, which releases up to 0.4.0 carried, is drawn as coloured
# noise at 16 and 32 pixels on a screen that is not Retina. iconutil on the same
# system wrote these two types in the form argb_bytes makes, and that is drawn
# as the icon.
ICNS_ARGB = (b"ic04", b"ic05")


def packed(channel):
    """One channel of a small .icns picture, run length encoded.

    A byte below 128 says how many bytes follow as they are, less one. A byte
    from 128 up says how many times the next one repeats, less three, plus
    128."""
    out, plain, at = b"", b"", 0
    while at < len(channel):
        run = 1
        while run < 130 and at + run < len(channel) and channel[at + run] == channel[at]:
            run += 1
        if run < 3:
            plain, at = plain + channel[at:at + 1], at + 1
        if plain and (run >= 3 or len(plain) == 128 or at == len(channel)):
            out, plain = out + bytes([len(plain) - 1]) + plain, b""
        if run >= 3:
            out, at = out + bytes([run + 125, channel[at]]), at + run
    return out


def argb_bytes(image):
    """The small sizes of a .icns: the word ARGB and the four channels, alpha first."""
    red, green, blue, alpha = (channel.tobytes() for channel in image.split())
    return b"ARGB" + b"".join(packed(channel) for channel in (alpha, red, green, blue))


# The tile macOS gets and no other system does. MEASURED on macOS 27.0.1 on
# 2026-10-27, by asking NSWorkspace for the icon of a bundle carrying each
# candidate: a bare picture on a transparent canvas is put on a GREY tile of
# the system's own, a full opaque square is clipped to the system's rounded
# shape, and this - a rounded tile 824 px wide on a 1024 px canvas, the grid
# macOS used from Big Sur on - is shown exactly like the full square. So this
# one is right on macOS 27 and is already the right shape on the releases
# before it, which do not clip anything themselves.
MAC_TILE = ("#F6F9FD", "#D8E2F0")
#
# How wide the tile is on its canvas and the picture on the tile. At 16 and 32
# pixels, a line of a list, the tile has no margin: with one, macOS 27.2.1 puts
# it on a grey tile of its own and what is left of the picture is a dot
# (measured 2026-12-29).
MAC_LARGE = (824 / 1024, 0.80)
MAC_SMALL = (1.0, 0.90)
MAC_SMALL_UP_TO = 32


def mac_tile(size):
    wide, inset = MAC_SMALL if size <= MAC_SMALL_UP_TO else MAC_LARGE
    body = CANVAS * wide
    margin = (CANVAS - body) / 2
    d = Drawing()
    fill = d.fade(*MAC_TILE, 'x1="0" y1="0" x2="0" y2="1"')
    d.add(f'<rect x="{margin}" y="{margin}" width="{body}" height="{body}" rx="{body * 0.225:.2f}" fill="{fill}"/>')
    tile = averaged(d, size)
    inner = int(size * wide * inset)
    offset = (size - inner) // 2
    tile.alpha_composite(render(inner), (offset, offset))
    return tile


def icns(path):
    """A macOS icon: "icns", the total length, then chunks of a four letter
    type, a length that INCLUDES the chunk's own eight byte header, and a PNG
    or, for the two smallest, packed channels.
    No table of contents chunk - it is optional and a summary of the file kept
    inside the file is a second copy of the truth. macOS 27.2.1 was asked to
    draw a program carrying it at 16, 32 and 256 on 2026-12-29. That iconutil
    reads a size back out is no proof: it did so for the two drawn as noise."""
    tiles = {}
    chunks = b""
    for kind, size in ICNS_TYPES:
        if size not in tiles:
            tiles[size] = mac_tile(size)
        payload = argb_bytes(tiles[size]) if kind in ICNS_ARGB else png_bytes(tiles[size])
        chunks += kind + struct.pack(">I", len(payload) + 8) + payload
    path.write_bytes(b"icns" + struct.pack(">I", len(chunks) + 8) + chunks)


def sheet(path):
    """Every size of the .ico on a light and a dark background, the small ones magnified under them."""
    shown = tuple(reversed(ICO_SIZES))
    magnified = ((16, 10), (20, 8), (24, 7), (32, 6), (36, 5), (48, 4))
    pad, gap = 32, 18
    width = pad * 2 + sum(shown) + gap * (len(shown) - 1)
    row = 256 + 200 + pad * 3
    out = Image.new("RGB", (width, row * 2), (243, 243, 243))
    ImageDraw.Draw(out).rectangle([0, row, width, row * 2], fill=(32, 32, 32))
    for k in range(2):
        x, y = pad, k * row + pad
        for size in shown:
            art = render(size)
            out.paste(art, (x, y + 256 - size), art)
            x += size + gap
        x, y = pad, y + 256 + pad
        for size, times in magnified:
            box = (x, y, x + size, y + size)
            tile = Image.new("RGB", (size, size), out.getpixel((0, k * row)))
            tile.paste(render(size), (0, 0), render(size))
            out.paste(tile.resize((size * times, size * times), Image.NEAREST), box[:2])
            x += size * times + gap
    out.save(path)


def self_test():
    """A shape that reaches past the canvas has to be refused, and today's drawings have to pass."""
    cut = Drawing()
    seal(cut, 128, 128, 140, 10, 14)
    good = leaves_its_frame(cut) and not any(leaves_its_frame(drawing(detail)) for detail in (False, True))
    print("self test", "passed" if good else "FAILED")
    return 0 if good else 1


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--sheet", help="write one picture with every size instead of the icon files")
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()
    # Before every run and not only when asked: a drawing cut off at the edge
    # is never worth writing, and the check takes a second.
    failed = self_test()
    if failed or args.self_test:
        raise SystemExit(failed)
    if args.sheet:
        sheet(pathlib.Path(args.sheet))
        print("wrote", args.sheet)
        return
    render(1024).save(HERE / "certdoctor.png", optimize=True)
    ico(HERE / "certdoctor.ico")
    icns(HERE / "certdoctor.icns")
    for name in ("certdoctor.png", "certdoctor.ico", "certdoctor.icns"):
        print("wrote", HERE / name, (HERE / name).stat().st_size, "bytes")


if __name__ == "__main__":
    main()
