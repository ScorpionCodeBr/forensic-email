#!/usr/bin/env python3
"""Generate cronohash.ico from the app's own mark (app/icon.svg).

Deep near-black rounded square, one brass ring, white clock
hands: clean white and deep black with brass only as a thread,
the same palette as the window itself.  Reproducible with
Pillow; sizes 16..256 so desktop, Start Menu and taskbar all
stay readable.
"""
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

DEEP = (12, 13, 16, 255)        # #0c0d10, as in icon.svg
BRASS = (176, 141, 87, 255)     # #b08d57
WHITE = (245, 245, 242, 255)    # #f5f5f2


def draw(size: int) -> Image.Image:
    s = size * 8  # supersample; thin ring and hands stay clean
    img = Image.new("RGBA", (s, s), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    # icon.svg on a 64 grid: rect rx=14, ring r=19 stroke 2,
    # hands M32 20v12l8 5 stroke 3, round caps and join.
    k = s / 64
    d.rounded_rectangle([0, 0, s - 1, s - 1], radius=14 * k,
                        fill=DEEP)
    ring = max(2, round(2 * k))
    d.ellipse([(32 - 19) * k, (32 - 19) * k,
               (32 + 19) * k, (32 + 19) * k],
              outline=BRASS, width=ring)
    hand = max(2, round(3 * k))
    points = [(32 * k, 20 * k), (32 * k, 32 * k), (40 * k, 37 * k)]
    d.line(points, fill=WHITE, width=hand, joint="curve")
    for x, y in points:  # round caps, as the SVG says
        r = hand / 2
        d.ellipse([x - r, y - r, x + r, y + r], fill=WHITE)
    # One brass tick at twelve, so 16 px still reads as a clock.
    x, y = 32 * k, (32 - 19) * k
    r = max(1.5, 1.6 * k)
    d.ellipse([x - r, y - r, x + r, y + r], fill=BRASS)
    return img.resize((size, size), Image.LANCZOS)


def _font(size):
    for candidate in (
            "/usr/share/fonts/truetype/liberation/LiberationSerif-Regular.ttf",
            "/usr/share/fonts/truetype/dejavu/DejaVuSerif.ttf"):
        if Path(candidate).is_file():
            return ImageFont.truetype(candidate, size)
    return ImageFont.load_default()


def wizard_bitmaps() -> None:
    """The installer's own face: deep black, the clock, one
    brass thread -- never the wizard toolkit's stock art.
    Sizes are the ones MUI2 stretches least (welcome 164x314,
    header 150x57), written as plain BMP."""
    here = Path(__file__).parent
    scale = 4
    welcome = Image.new("RGB", (164 * scale, 314 * scale), DEEP[:3])
    clock = draw(112 * scale)
    welcome.paste(clock, ((164 - 112) * scale // 2, 52 * scale), clock)
    d = ImageDraw.Draw(welcome)
    font = _font(21 * scale)
    d.text((82 * scale, 196 * scale), "CronoHash", font=font,
           fill=WHITE[:3], anchor="ma")
    d.line([(52 * scale, 232 * scale), (112 * scale, 232 * scale)],
           fill=BRASS[:3], width=scale)
    welcome.resize((164, 314), Image.LANCZOS).save(
        here / "wizard-welcome.bmp")
    header = Image.new("RGB", (150 * scale, 57 * scale), DEEP[:3])
    clock = draw(45 * scale)
    header.paste(clock, (8 * scale, 6 * scale), clock)
    d = ImageDraw.Draw(header)
    d.text((62 * scale, 28 * scale), "CronoHash",
           font=_font(15 * scale), fill=WHITE[:3], anchor="lm")
    d.line([(0, 57 * scale - scale), (150 * scale, 57 * scale - scale)],
           fill=BRASS[:3], width=scale)
    header.resize((150, 57), Image.LANCZOS).save(
        here / "wizard-header.bmp")


def main() -> int:
    out = Path(__file__).with_name("cronohash.ico")
    sizes = [16, 24, 32, 48, 64, 128, 256]
    imgs = [draw(n) for n in sizes]
    imgs[-1].save(out, format="ICO",
                  sizes=[(n, n) for n in sizes],
                  append_images=imgs[:-1])
    draw(256).save(Path(__file__).with_name("cronohash-icon-preview.png"))
    wizard_bitmaps()
    print(f"wrote {out} ({out.stat().st_size} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
