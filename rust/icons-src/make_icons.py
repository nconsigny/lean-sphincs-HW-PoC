"""Draws the app's icons: the Ethereum diamond, from the outline of the logo on ethereum.org (a 256 x 417 box).

    python rust/icons-src/make_icons.py      writes rust/app/icons and rust/app-144/icons

14 px (Nano: the dashboard and the home screen) is drawn by hand, one bit a pixel. 32 px (Stax) and 40 px (Flex)
are the dashboard's icons: the logo's facets in light greys on black. 64 px is drawn by the app on its own white
pages (Stax, Flex): the facets in the logo's dark greys on white.
"""
from pathlib import Path

from PIL import Image, ImageDraw

HERE = Path(__file__).resolve().parent
NANO = """
......##......
......##......
.....####.....
.....####.....
....######....
....######....
...########...
...########...
.....####.....
...#..##..#...
...###..###...
....######....
.....####.....
......##......
""".split()
# The six facets of the logo, with a grey level on black and one on white (the logo's own colours).
FACETS = [
    ([(128, 0), (0, 212.3), (128, 154.2)], 255, 140),
    ([(128, 0), (256, 212.3), (128, 154.2)], 170, 52),
    ([(0, 212.3), (128, 154.2), (128, 288)], 204, 57),
    ([(256, 212.3), (128, 154.2), (128, 288)], 102, 20),
    ([(0, 236.6), (128, 312.2), (128, 417)], 255, 140),
    ([(256, 236.6), (128, 312.2), (128, 417)], 170, 60),
]


def nano():
    im = Image.new("P", (14, 14), 0)
    im.putpalette([0, 0, 0, 255, 255, 255])
    for y, row in enumerate(NANO):
        assert len(row) == 14
        for x, c in enumerate(row):
            im.putpixel((x, y), int(c == "#"))
    return im


def touch(size, margin, on_white=False):
    k = 16  # drawn 16 times larger, then reduced
    im = Image.new("L", (size * k, size * k), 255 if on_white else 0)
    d = ImageDraw.Draw(im)
    s = (size - 2 * margin) * k / 417
    left = (size * k - 256 * s) / 2
    for points, on_black, dark in FACETS:
        d.polygon([(left + x * s, margin * k + y * s) for x, y in points], fill=dark if on_white else on_black)
    im = im.resize((size, size), Image.LANCZOS)
    return im.point(lambda v: min(15, (v + 8) // 17) * 17)  # 16 levels


for profile in ("app", "app-144"):
    out = HERE.parent / profile / "icons"
    nano().save(out / "ethereum_14px.gif", optimize=False)
    if profile == "app":
        for size, margin, on_white in ((32, 2, False), (40, 3, False), (64, 2, True)):
            touch(size, margin, on_white).save(out / f"ethereum_{size}px.gif", optimize=False)
print("icons written")
