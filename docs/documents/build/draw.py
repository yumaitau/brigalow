"""Draws a diagram once and writes it three ways: SVG for the PDF, PNG for Word and an editable draw.io file."""
import base64
import pathlib
import re
from html import escape

import fonts

INK, MUTED, RULE, PAPER = "#0d111b", "#39434f", "#c9d0da", "#f5f7fa"
# fill, border, text
STYLES = {
    "plain": ("#ffffff", "#aab4c2", INK), "dark": (INK, INK, "#ffffff"), "soft": (PAPER, RULE, INK),
    "orange": ("#fdeee2", "#eb6c0f", INK), "cyan": ("#e5f3fb", "#2f8fc7", INK), "good": ("#e6f4ea", "#2c7a46", INK),
    "bad": ("#fbe9e7", "#b3261e", INK), "warn": ("#fff4d6", "#a86a00", INK), "ghost": ("none", "none", INK),
}
FONTS: dict[str, pathlib.Path] = {}
LINE = 1.28
ICONS = pathlib.Path(__file__).with_name("icons")


def wrap(text, size, bold, room, mono=False):
    font = FONTS["mono-400" if mono else "sans-600" if bold else "sans-400"]
    lines = []
    for part in text.split("\n"):
        line = ""
        for word in part.split(" "):
            trial = f"{line} {word}" if line else word
            if line and fonts.width(trial, size, font) > room:
                lines.append(line)
                line = word
            else:
                line = trial
        lines.append(line)
    return lines


class Diagram:
    def __init__(self, name, title, width=760, height=400):
        self.name, self.title, self.w, self.h = name, title, width, height
        self.svg, self.cells, self.boxes, self.n = [], [], {}, 1
        self.over = []

    def _cell(self, xml):
        self.cells.append(xml)

    def _id(self):
        self.n += 1
        return f"c{self.n}"

    def _text(self, x, y, lines, size, bold, colour, anchor="middle", mono=False):
        family = "IBM Plex Mono" if mono else "IBM Plex Sans"
        weight = ' font-weight="600"' if bold else ""
        for i, line in enumerate(lines):
            self.over.append(f'<text x="{x:.1f}" y="{y + i * size * LINE:.1f}" font-family="{family}" font-size="{size}"{weight} fill="{colour}" text-anchor="{anchor}" xml:space="preserve">{escape(line)}</text>')

    def box(self, key, x, y, w, h, head="", body="", style="plain", size=12, round=6, align="center", dash=False, mono=False, top=False):
        """A box with a bold heading, ordinary text, or both. `top` pins the text to the top, for containers."""
        fill, border, colour = STYLES[style]
        dashed = ' stroke-dasharray="5 4"' if dash else ""
        self.svg.append(f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="{round}" fill="{fill}" stroke="{border}" stroke-width="1.3"{dashed}/>')
        room = w - 16
        heads = wrap(head, size, True, room) if head else []
        bodies = wrap(body, size - 0.5, False, room, mono) if body else []
        gap = 3 if heads and bodies else 0
        tall = len(heads) * size * LINE + gap + len(bodies) * (size - 0.5) * LINE
        if tall > h - 4 and not top:
            print(f"  {self.name}: text is too tall for box {key} ({tall:.0f} > {h})")
        for line, s, bold in [(l, size, True) for l in heads] + [(l, size - 0.5, False) for l in bodies]:
            wide = fonts.width(line, s, FONTS["mono-400" if mono and not bold else "sans-600" if bold else "sans-400"])
            if wide > w - 6:
                print(f"  {self.name}: '{line}' is too wide for box {key} ({wide:.0f} > {w})")
        start = y + 8 + size * 0.95 if top else y + (h - tall) / 2 + size * 0.95
        tx, anchor = (x + 10, "start") if align == "left" else (x + w / 2, "middle")
        self._text(tx, start, heads, size, True, colour, anchor)
        self._text(tx, start + len(heads) * size * LINE + gap - (1 if heads else 0), bodies, size - 0.5, False, colour if style == "dark" or not heads else MUTED if style in ("plain", "soft") else colour, anchor, mono)
        cid = self._id()
        self.boxes[key] = (x, y, w, h, cid)
        label = (f"<b>{escape(head)}</b>" if head else "") + ("<br>" if head and body else "") + (f'<font style="font-size:{size - 0.5}px">{escape(body)}</font>' if body else "")
        label = label.replace("\n", "<br>")
        style_text = (f"rounded=1;arcSize={round * 100 // max(1, min(w, h))};whiteSpace=wrap;html=1;fillColor={fill};strokeColor={border};fontColor={colour};fontFamily=IBM Plex Sans;"
                      f"fontSize={size};align={align};verticalAlign={'top' if top else 'middle'};spacing=6;" + ("dashed=1;" if dash else ""))
        self._cell(f'<mxCell id="{cid}" value="{escape(label, quote=True)}" style="{style_text}" vertex="1" parent="1"><mxGeometry x="{x}" y="{y}" width="{w}" height="{h}" as="geometry"/></mxCell>')

    def icon(self, name, x, y, size=26):
        """One of Microsoft's own icons, never altered. Keep the product's name beside it."""
        source = (ICONS / f"{name}.svg").read_text()
        view = re.search(r'viewBox="([^"]+)"', source).group(1)
        inner = re.search(r"<svg[^>]*>(.*)</svg>", source, re.S).group(1)
        inner = re.sub(r"<title>.*?</title>|<!--.*?-->|<metadata>.*?</metadata>", "", inner, flags=re.S)
        # The same icon can appear twice, so its gradients need names of their own.
        mark = f"i{self.n}-"
        inner = re.sub(r'\bid="([^"]+)"', lambda m: f'id="{mark}{m[1]}"', inner)
        inner = re.sub(r"url\(#([^)]+)\)", lambda m: f"url(#{mark}{m[1]})", inner)
        inner = re.sub(r'href="#([^"]+)"', lambda m: f'href="#{mark}{m[1]}"', inner)
        self.over.append(f'<svg x="{x}" y="{y}" width="{size}" height="{size}" viewBox="{view}">{inner}</svg>')
        data = base64.b64encode(source.encode()).decode()
        self._cell(f'<mxCell id="{self._id()}" value="" style="shape=image;aspect=fixed;imageAspect=0;image=data:image/svg+xml,{data};" vertex="1" parent="1"><mxGeometry x="{x}" y="{y}" width="{size}" height="{size}" as="geometry"/></mxCell>')

    def node(self, key, x, y, w, h, icon, head, body="", style="plain", size=12, dash=False):
        """A box with an icon on the left and its name beside it."""
        fill, border, colour = STYLES[style]
        dashed = ' stroke-dasharray="5 4"' if dash else ""
        self.svg.append(f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="6" fill="{fill}" stroke="{border}" stroke-width="1.3"{dashed}/>')
        room = w - 56
        heads, bodies = wrap(head, size, True, room), wrap(body, size - 0.5, False, room) if body else []
        tall = len(heads) * size * LINE + (2 if bodies else 0) + len(bodies) * (size - 0.5) * LINE
        if tall > h - 4 or any(fonts.width(l, size, FONTS["sans-600"]) > room + 4 for l in heads):
            print(f"  {self.name}: text doesn't fit node {key} ({tall:.0f} > {h})")
        top = y + (h - tall) / 2 + size * 0.95
        self._text(x + 46, top, heads, size, True, colour, "start")
        self._text(x + 46, top + len(heads) * size * LINE + 1, bodies, size - 0.5, False, colour if style != "plain" else MUTED, "start")
        cid = self._id()
        self.boxes[key] = (x, y, w, h, cid)
        label = f"<b>{escape(head)}</b>" + (f'<br><font style="font-size:{size - 0.5}px">{escape(body)}</font>' if body else "")
        self._cell(f'<mxCell id="{cid}" value="{escape(label, quote=True)}" style="rounded=1;arcSize=8;whiteSpace=wrap;html=1;fillColor={fill};strokeColor={border};fontColor={colour};fontFamily=IBM Plex Sans;fontSize={size};align=left;verticalAlign=middle;spacingLeft=44;spacing=4;{"dashed=1;" if dash else ""}" vertex="1" parent="1"><mxGeometry x="{x}" y="{y}" width="{w}" height="{h}" as="geometry"/></mxCell>')
        self.icon(icon, x + 10, y + (h - 26) / 2)

    def zone(self, key, x, y, w, h, head, icon=None, style="soft", dash=False, size=12):
        """A container with its name, and maybe an icon, in the top left corner."""
        fill, border, colour = STYLES[style]
        dashed = ' stroke-dasharray="6 4"' if dash else ""
        self.svg.append(f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="8" fill="{fill}" stroke="{border}" stroke-width="1.3"{dashed}/>')
        self._text(x + (34 if icon else 12), y + 20, [head], size, True, colour, "start")
        cid = self._id()
        self.boxes[key] = (x, y, w, h, cid)
        self._cell(f'<mxCell id="{cid}" value="{escape(escape(head), quote=True)}" style="rounded=1;arcSize=3;whiteSpace=wrap;html=1;fontStyle=1;fillColor={fill};strokeColor={border};fontColor={colour};fontFamily=IBM Plex Sans;fontSize={size};align=left;verticalAlign=top;spacingLeft={30 if icon else 6};spacingTop=2;{"dashed=1;" if dash else ""}" vertex="1" parent="1"><mxGeometry x="{x}" y="{y}" width="{w}" height="{h}" as="geometry"/></mxCell>')
        if icon:
            self.icon(icon, x + 10, y + 7, 18)

    def label(self, x, y, text, size=11, bold=False, colour=MUTED, anchor="start", room=None, mono=False):
        lines = wrap(text, size, bold, room or 9999, mono)
        self._text(x, y, lines, size, bold, colour, anchor, mono)
        wide = room or max(fonts.width(l, size, FONTS["sans-600" if bold else "sans-400"]) for l in lines) + 8
        left = x if anchor == "start" else x - wide / 2 if anchor == "middle" else x - wide
        align = {"start": "left", "middle": "center", "end": "right"}[anchor]
        value = escape(escape("\n".join(lines)).replace("\n", "<br>"), quote=True)
        self._cell(f'<mxCell id="{self._id()}" value="{value}" style="text;html=1;fontFamily=IBM Plex Sans;fontSize={size};fontColor={colour};align={align};verticalAlign=top;{"fontStyle=1;" if bold else ""}" vertex="1" parent="1"><mxGeometry x="{left:.0f}" y="{y - size:.0f}" width="{wide:.0f}" height="{len(lines) * size * LINE:.0f}" as="geometry"/></mxCell>')

    def _side(self, key, side):
        x, y, w, h, cid = self.boxes[key]
        name, _, at = side.partition(":")
        t = float(at or 0.5)
        fx, fy = {"l": (0, t), "r": (1, t), "t": (t, 0), "b": (t, 1)}[name]
        return x + w * fx, y + h * fy, fx, fy, cid

    def arrow(self, a, b, text="", via=(), colour=INK, dash=False, at=None, both=False, room=110, head=True, anchor="middle"):
        """`a` and `b` are "box side", such as "app r" or "db t:0.3". `via` lists bends."""
        ax, ay, afx, afy, aid = self._side(*a.split())
        bx, by, bfx, bfy, bid = self._side(*b.split())
        points = [(ax, ay), *via, (bx, by)]
        dashed = ' stroke-dasharray="5 4"' if dash else ""
        tail = f' marker-start="url(#s{colour[1:]})"' if both else ""
        tip = f' marker-end="url(#e{colour[1:]})"' if head else ""
        path = " ".join(f"{x:.1f},{y:.1f}" for x, y in points)
        self.svg.append(f'<polyline points="{path}" fill="none" stroke="{colour}" stroke-width="1.5"{dashed}{tail}{tip}/>')
        self.colours = getattr(self, "colours", set()) | {colour}
        if text:
            if at is None:
                longest = max(zip(points, points[1:]), key=lambda p: abs(p[0][0] - p[1][0]) + abs(p[0][1] - p[1][1]))
                at = ((longest[0][0] + longest[1][0]) / 2, (longest[0][1] + longest[1][1]) / 2)
            lines = wrap(text, 10.5, False, room)
            wide = max(fonts.width(l, 10.5, FONTS["sans-400"]) for l in lines) + 6
            tall = len(lines) * 10.5 * LINE
            left = at[0] - wide / 2 if anchor == "middle" else at[0] - 3
            self.over.append(f'<rect x="{left:.1f}" y="{at[1] - tall / 2 - 1:.1f}" width="{wide:.1f}" height="{tall + 2:.1f}" fill="#ffffff" opacity="0.94"/>')
            self._text(at[0], at[1] - tall / 2 + 10, lines, 10.5, False, "#333c4a", anchor)
        bends = "".join(f'<mxPoint x="{x:.0f}" y="{y:.0f}"/>' for x, y in via)
        array = f'<Array as="points">{bends}</Array>' if via else ""
        style = (f"edgeStyle=none;rounded=0;html=1;strokeColor={colour};strokeWidth=1.5;fontFamily=IBM Plex Sans;fontSize=11;labelBackgroundColor=#ffffff;"
                 f"exitX={afx};exitY={afy};entryX={bfx};entryY={bfy};endArrow={'block' if head else 'none'};" + ("startArrow=block;" if both else "") + ("dashed=1;" if dash else ""))
        self._cell(f'<mxCell id="{self._id()}" value="{escape(text, quote=True)}" style="{style}" edge="1" parent="1" source="{aid}" target="{bid}"><mxGeometry relative="1" as="geometry">{array}</mxGeometry></mxCell>')

    def line(self, x1, y1, x2, y2, colour=RULE, dash=False, wide=1.2):
        dashed = ' stroke-dasharray="5 4"' if dash else ""
        self.svg.append(f'<line x1="{x1}" y1="{y1}" x2="{x2}" y2="{y2}" stroke="{colour}" stroke-width="{wide}"{dashed}/>')
        self._cell(f'<mxCell id="{self._id()}" value="" style="endArrow=none;html=1;strokeColor={colour};strokeWidth={wide};{"dashed=1;" if dash else ""}" edge="1" parent="1"><mxGeometry relative="1" as="geometry"><mxPoint x="{x1}" y="{y1}" as="sourcePoint"/><mxPoint x="{x2}" y="{y2}" as="targetPoint"/></mxGeometry></mxCell>')

    def to_svg(self, embed=False):
        faces = ""
        if embed:
            for name, family, weight in (("sans-400", "IBM Plex Sans", 400), ("sans-600", "IBM Plex Sans", 600), ("mono-400", "IBM Plex Mono", 400)):
                data = base64.b64encode(FONTS[name].read_bytes()).decode()
                faces += f"@font-face{{font-family:'{family}';font-weight:{weight};src:url(data:font/ttf;base64,{data})}}"
            faces = f"<style>{faces}</style>"
        marks = "".join(
            f'<marker id="e{c[1:]}" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto"><path d="M0 0.8 10 5 0 9.2z" fill="{c}"/></marker>'
            f'<marker id="s{c[1:]}" viewBox="0 0 10 10" refX="1" refY="5" markerWidth="7" markerHeight="7" orient="auto"><path d="M10 0.8 0 5 10 9.2z" fill="{c}"/></marker>'
            for c in sorted(getattr(self, "colours", set())))
        return (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {self.w} {self.h}" width="{self.w}" height="{self.h}">{faces}<defs>{marks}</defs>'
                f'<rect width="{self.w}" height="{self.h}" fill="#ffffff"/>{"".join(self.svg)}{"".join(self.over)}</svg>')

    def to_drawio(self):
        return (f'<mxfile host="brigalow"><diagram name="{escape(self.title, quote=True)}" id="{self.name}"><mxGraphModel dx="800" dy="600" grid="0" page="1" pageWidth="{self.w}" pageHeight="{self.h}" background="#ffffff">'
                f'<root><mxCell id="0"/><mxCell id="1" parent="0"/>{"".join(self.cells)}</root></mxGraphModel></diagram></mxfile>\n')


def lanes(name, title, people, steps, links, columns=None, row=92, width=760):
    """A swimlane: `people` are (key, name, style), `steps` are (key, lane, column, heading, body, style)."""
    columns = columns or max(s[2] for s in steps) + 1
    left, height = 88, row * len(people)
    d = Diagram(name, title, width, height + 2)
    order = [p[0] for p in people]
    for i, (_, who, style) in enumerate(people):
        d.box(f"lane-{i}", 1, 1 + i * row, width - 2, row, style="soft" if i % 2 == 0 else "plain", round=0)
        d.box(f"who-{i}", 1, 1 + i * row, left - 8, row, who, style=style, size=11.5, round=0)
    pitch = (width - left - 4) / columns
    for key, lane, column, head, body, style in steps:
        wide, tall = pitch - 20, row - 22
        d.box(key, left + column * pitch + 8, 1 + order.index(lane) * row + 11, wide, tall, head, body, style, size=11.5)
    place = {s[0]: (order.index(s[1]), s[2]) for s in steps}
    for link in links:
        a, b, text = (*link, "")[:3]
        colour = link[3] if len(link) > 3 else INK
        (la, ca), (lb, cb) = place[a], place[b]
        if la == lb:
            d.arrow(f"{a} {'r' if cb > ca else 'l'}", f"{b} {'l' if cb > ca else 'r'}", text, colour=colour, room=60)
        elif ca == cb:
            d.arrow(f"{a} {'b' if lb > la else 't'}", f"{b} {'t' if lb > la else 'b'}", text, colour=colour)
        else:
            x = left + max(ca, cb) * pitch - 2 if cb > ca else left + ca * pitch - 2
            ax, ay = d._side(a, "r" if cb > ca else "l")[:2]
            bx, by = d._side(b, "l" if cb > ca else "r")[:2]
            if abs(cb - ca) > 1:
                # Leave from the top or bottom, so the line doesn't cross the boxes between.
                bx2, by2 = d._side(b, "t" if lb > la else "b")[:2]
                d.arrow(f"{a} r", f"{b} {'t' if lb > la else 'b'}", text, via=[(bx2, ay)], colour=colour)
            else:
                d.arrow(f"{a} {'r' if cb > ca else 'l'}", f"{b} {'l' if cb > ca else 'r'}", text, via=[(x, ay), (x, by)], colour=colour, at=(x, (ay + by) / 2), room=66)
    return d
