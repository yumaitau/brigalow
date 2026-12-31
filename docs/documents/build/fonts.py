"""Turns IBM Plex web fonts into the static TTF files that PDF and Word need.

The fonts are under the SIL Open Font License, which allows embedding in documents. The TTF files are
temporary and are never committed."""
import functools
import pathlib

from fontTools.ttLib import TTFont
from fontTools.varLib import instancer

REPO = pathlib.Path(__file__).resolve().parents[3]
FONTS = {"plex-sans-latin": pathlib.Path(__file__).parent / "fonts", "plex-mono-latin": REPO / "crates/brigalow-server/static/vendor/fonts"}
WANTED = {"sans-400": ("plex-sans-latin", 400), "sans-600": ("plex-sans-latin", 600), "sans-700": ("plex-sans-latin", 700), "mono-400": ("plex-mono-latin", 400)}


def make(folder: pathlib.Path) -> dict[str, pathlib.Path]:
    folder.mkdir(parents=True, exist_ok=True)
    made = {}
    for name, (source, weight) in WANTED.items():
        path = folder / f"{name}.ttf"
        font = TTFont(FONTS[source] / f"{source}.woff2")
        if "fvar" in font:
            axes = {a.axisTag: a.defaultValue for a in font["fvar"].axes} | {"wght": weight}
            font = instancer.instantiateVariableFont(font, axes, inplace=True)
        family = "IBM Plex Mono" if source.startswith("plex-mono") else "IBM Plex Sans"
        style = "Bold" if weight >= 600 else "Regular"
        for record in list(font["name"].names):
            if record.nameID in (16, 17, 21, 22, 25):
                font["name"].removeNames(nameID=record.nameID)
        for name_id, value in ((1, family), (2, style), (4, f"{family} {style}"), (6, f"{family.replace(' ', '')}-{name}")):
            font["name"].setName(value, name_id, 3, 1, 0x409)
        font["OS/2"].usWeightClass = weight
        font["OS/2"].fsSelection = 0x20 if style == "Bold" else 0x40
        font["head"].macStyle = 1 if style == "Bold" else 0
        font.flavor = None
        font.save(path)
        made[name] = path
    return made


@functools.cache
def _metrics(path):
    font = TTFont(path)
    return font.getBestCmap(), font["hmtx"], font["head"].unitsPerEm


def width(text: str, size: float, path: pathlib.Path) -> float:
    cmap, hmtx, units = _metrics(path)
    return sum(hmtx[cmap.get(ord(c), cmap[ord("x")])][0] for c in text) * size / units
