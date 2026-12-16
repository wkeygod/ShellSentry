"""Draw logo.png from ghost.txt (needs Pillow and the Noto Sans CJK JP font): python3 tools/make_logo.py"""
from pathlib import Path
import unicodedata
from PIL import Image, ImageDraw, ImageFilter, ImageFont

HERE = Path(__file__).resolve().parent.parent
FONT = '/usr/share/fonts/opentype/noto/NotoSansCJK-Bold.ttc'
CELL = 34                      # pixels for one wide character (two terminal columns)
RED, DARK, WHITE = (214, 16, 40), (110, 8, 20), (245, 240, 235)

lines = (HERE / 'ghost.txt').read_text(encoding='utf-8').splitlines()
glyph = ImageFont.truetype(FONT, int(CELL * 0.92), index=0)
cols = max(sum(2 if unicodedata.east_asian_width(c) in 'WF' else 1 for c in ln) for ln in lines)
width = cols * CELL // 2 + 2 * CELL * 2
top = CELL * 2
height = top + len(lines) * CELL + CELL * 6
art = Image.new('RGBA', (width, height), (0, 0, 0, 0))
draw = ImageDraw.Draw(art)
left = (width - cols * CELL // 2) // 2
for row, ln in enumerate(lines):
    y = top + row * CELL
    x_col = 0
    i = 0
    while i < len(ln):
        ch = ln[i]
        x = left + x_col * CELL // 2
        if ch in '●▲' and ln[i:i + 2] == ch * 2:          # one eye / the nose = one cell
            cx, cy = x + CELL // 2, y + CELL // 2
            if ch == '●':                                   # an eye drawn on two rows = one tall eye
                above = row and lines[row - 1][i:i + 2] == ch * 2
                below = row + 1 < len(lines) and lines[row + 1][i:i + 2] == ch * 2
                if not above:
                    r, h = CELL * 0.45, CELL * (0.95 if below else 0.45)
                    cy += CELL // 2 if below else 0
                    draw.ellipse((cx - r, cy - h, cx + r, cy + h), fill=WHITE)
                    draw.ellipse((cx - r * .5, cy - h * .5, cx + r * .5, cy + h * .5), fill=RED)
            else:
                r = CELL * 0.38
                draw.polygon([(cx, cy - r), (cx - r, cy + r * .8), (cx + r, cy + r * .8)], fill=DARK)
            i, x_col = i + 2, x_col + 2
            continue
        wide = unicodedata.east_asian_width(ch) in 'WF'
        if not ch.isspace():
            colour = WHITE if ch == '見' else (255, 60, 60) if ch in '死【】' else RED
            draw.text((x + CELL // 2 if wide else x + CELL // 4, y + CELL // 2), ch, font=glyph, fill=colour, anchor='mm')
        i, x_col = i + 1, x_col + (2 if wide else 1)

title = ImageFont.truetype(FONT, int(CELL * 2.1), index=0)
name = ImageFont.truetype(FONT, int(CELL * 1.05), index=0)
by = top + len(lines) * CELL + CELL * 1.6
draw.text((width // 2, by), '見ているぞ', font=title, fill=RED, anchor='mm')
draw.text((width // 2, by + CELL * 2.1), 'S H E L L   S E N T R Y', font=name, fill=WHITE, anchor='mm')

glow = art.filter(ImageFilter.GaussianBlur(CELL * 0.35))
img = Image.new('RGBA', (width, height), (8, 6, 8, 255))
img.alpha_composite(glow)
img.alpha_composite(art)
img.convert('RGB').save(HERE / 'logo.png', optimize=True)
print('logo.png', img.size)
