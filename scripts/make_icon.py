"""Generate the Customs brand icon: a customs barrier in front of a puzzle piece.

Home Assistant (>= 2026.3) loads a custom integration's brand images from
``custom_components/<domain>/brand/``, ahead of the ``home-assistant/brands`` CDN,
and HACS checks that a repository provides them:

- ``icon.png`` (256x256) / ``icon@2x.png`` (512x512): the square icon.
- ``logo.png`` / ``logo@2x.png``: the integration page logo, a copy of the icon
  (the project has no wordmark).

The motif is original: the puzzle piece stands for a custom integration, the
striped boom for the check it goes through before it gets in.

Run with a Python that has Pillow (not a dependency of the project)::

    python scripts/make_icon.py
"""

from __future__ import annotations

from pathlib import Path

from PIL import Image, ImageDraw

OUT = Path(__file__).resolve().parent.parent / "custom_components" / "customs" / "brand"
SS = 4  # supersampling, then a LANCZOS downscale for clean edges
UNIT = 512  # coordinates below are on a 512 grid

BG_TOP = (22, 33, 52)
BG_BOTTOM = (31, 52, 78)
PIECE = (65, 189, 245)
POST = (226, 232, 240)
RED = (220, 64, 60)
WHITE = (246, 246, 246)


def _s(v: float) -> int:
    return round(v * SS * 1.0)


def _background(size: int) -> Image.Image:
    grad = Image.new("RGB", (1, size))
    for y in range(size):
        t = y / (size - 1)
        grad.putpixel((0, y), tuple(round(a + (b - a) * t) for a, b in zip(BG_TOP, BG_BOTTOM)))
    grad = grad.resize((size, size))
    mask = Image.new("L", (size, size), 0)
    ImageDraw.Draw(mask).rounded_rectangle([0, 0, size - 1, size - 1], radius=_s(112), fill=255)
    img = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    img.paste(grad, (0, 0), mask)
    return img


def _piece(size: int) -> Image.Image:
    """A puzzle piece: knobs on top and right, a socket on the left."""
    mask = Image.new("L", (size, size), 0)
    d = ImageDraw.Draw(mask)
    d.rounded_rectangle([_s(190), _s(250), _s(390), _s(450)], radius=_s(22), fill=255)
    d.ellipse([_s(250), _s(198), _s(330), _s(278)], fill=255)  # top knob
    d.ellipse([_s(362), _s(310), _s(442), _s(390)], fill=255)  # right knob
    d.ellipse([_s(152), _s(312), _s(228), _s(388)], fill=0)  # left socket
    layer = Image.new("RGBA", (size, size), PIECE + (255,))
    layer.putalpha(mask)
    return layer


def _barrier(img: Image.Image) -> None:
    d = ImageDraw.Draw(img)
    d.rounded_rectangle([_s(58), _s(424), _s(138), _s(452)], radius=_s(8), fill=POST)  # base
    d.rounded_rectangle([_s(80), _s(120), _s(116), _s(436)], radius=_s(10), fill=POST)  # post
    left, right, top, bottom = 98, 462, 132, 178
    arm = Image.new("L", img.size, 0)
    ImageDraw.Draw(arm).rounded_rectangle([_s(left), _s(top), _s(right), _s(bottom)], radius=_s(23), fill=255)
    stripes = Image.new("RGBA", img.size, WHITE + (255,))
    sd = ImageDraw.Draw(stripes)
    step = 52
    for i, x in enumerate(range(left - step, right + step, step)):
        if i % 2 == 0:
            sd.polygon(
                [(_s(x), _s(bottom)), (_s(x + step), _s(bottom)), (_s(x + step + 30), _s(top)), (_s(x + 30), _s(top))],
                fill=RED + (255,),
            )
    stripes.putalpha(arm)
    img.alpha_composite(stripes)
    d.ellipse([_s(78), _s(135), _s(118), _s(175)], fill=(150, 160, 175))  # hinge


def build(size_out: int) -> Image.Image:
    size = UNIT * SS
    img = _background(size)
    img.alpha_composite(_piece(size))
    _barrier(img)
    return img.resize((size_out, size_out), Image.LANCZOS)


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    icon, icon_2x = build(256), build(512)
    for name, image in (("icon", icon), ("icon@2x", icon_2x), ("logo", icon), ("logo@2x", icon_2x)):
        image.save(OUT / f"{name}.png", optimize=True)


if __name__ == "__main__":
    main()
