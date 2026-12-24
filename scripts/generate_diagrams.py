"""Draw every diagram once and write it as SVG and as draw.io file."""

from __future__ import annotations

from dataclasses import dataclass, field
from html import escape
from pathlib import Path

OUTPUT = Path(__file__).parents[1] / "docs" / "diagrams"
FONT = "Inter, 'Segoe UI', Helvetica, Arial, sans-serif"
INK, MUTED, LINE = "#1f2937", "#4b5563", "#64748b"
# Fill and border of each kind of box.
PALETTE = {
    "panel": ("#f8fafc", "#cbd5e1"),
    "entry": ("#e0f2fe", "#0284c7"),
    "core": ("#e0e7ff", "#4f46e5"),
    "guard": ("#fef3c7", "#d97706"),
    "authority": ("#dcfce7", "#16a34a"),
    "storage": ("#f3e8ff", "#9333ea"),
    "recovery": ("#ffffff", "#94a3b8"),
}


@dataclass(frozen=True)
class Box:
    """A rounded box with a title and lines of explanation."""

    x: int
    y: int
    width: int
    height: int
    kind: str
    title: str
    lines: tuple[str, ...] = ()
    top: bool = False


@dataclass(frozen=True)
class Arrow:
    """A line through the given points, ending in an arrow head."""

    points: tuple[tuple[int, int], ...]
    dashed: bool = False
    both: bool = False


@dataclass(frozen=True)
class Diagram:
    """Everything on one page."""

    name: str
    title: str
    subtitle: str
    width: int
    height: int
    boxes: tuple[Box, ...]
    arrows: tuple[Arrow, ...] = field(default=())


def _column(x: int, y: int, width: int, kind: str, items: list[tuple[str, str]]) -> list[Box]:
    return [
        Box(x, y + index * 70, width, 56, kind, title, (text,))
        for index, (title, text) in enumerate(items)
    ]


ARCHITECTURE = Diagram(
    "architecture",
    "certmesh architecture",
    "Four ways in, one core, one guard in front of every upstream",
    1200,
    750,
    (
        Box(40, 100, 250, 328, "panel", "Ways in", top=True),
        *_column(
            60,
            144,
            210,
            "entry",
            [
                ("Command line", "People, CronJob, ECS task"),
                ("Python library", "Your own program"),
                ("REST API", "Token and scope required"),
                ("MCP server", "AI assistants, reads only"),
            ],
        ),
        Box(360, 100, 480, 392, "panel", "Core", top=True),
        Box(
            380,
            144,
            210,
            126,
            "core",
            "Issuance",
            ("Store the key first,", "order once,", "verify, then deliver"),
        ),
        Box(
            610,
            144,
            210,
            126,
            "core",
            "Renewal",
            ("One run at a time,", "failures stay isolated,", "exit code tells the result"),
        ),
        Box(
            380,
            300,
            440,
            172,
            "guard",
            "Guard for each upstream",
            (
                "Retry by cause of failure, with jitter",
                "Total deadline for every operation",
                "Circuit breaker",
                "Limit for parallel requests",
            ),
        ),
        Box(910, 100, 250, 468, "panel", "Authorities", top=True),
        *_column(
            930,
            144,
            210,
            "authority",
            [
                ("DigiCert", "CertCentral"),
                ("Venafi", "Trust Protection Platform"),
                ("Vault PKI", "Private authority"),
                ("AWS ACM", "Public certificates"),
                ("AWS Private CA", "Private authority"),
                ("ACME", "Let's Encrypt and others"),
            ],
        ),
        Box(360, 556, 480, 164, "panel", "Storage: files, Vault or AWS Secrets Manager", top=True),
        Box(380, 604, 210, 92, "storage", "State", ("Open requests, inventory,", "run lease")),
        Box(
            610,
            604,
            210,
            92,
            "storage",
            "Destinations",
            ("Certificate, chain and key,", "replaced together"),
        ),
    ),
    (
        Arrow(((290, 264), (360, 264))),
        Arrow(((485, 270), (485, 300))),
        Arrow(((715, 270), (715, 300))),
        Arrow(((840, 386), (910, 386))),
        Arrow(((600, 492), (600, 556)), both=True),
    ),
)

STEPS = [
    (
        "1  Check",
        "core",
        ("Settings valid,", "destinations writable"),
        ("Nothing was ordered.", "Run it again."),
    ),
    (
        "2  Store the key",
        "storage",
        ("Key and request", "saved as pending"),
        ("Look the request up.", "Order only if it is", "not there."),
    ),
    (
        "3  Order once",
        "guard",
        ("Never repeated when", "the answer is lost"),
        ("The order is known.", "Keep waiting for it."),
    ),
    (
        "4  Verify",
        "authority",
        ("Certificate must match", "the stored key"),
        ("Certificate is stored.", "Deliver it again."),
    ),
    (
        "5  Deliver",
        "storage",
        ("Written beside the old", "version, then switched"),
        ("Old or new version,", "never a mixture."),
    ),
]

ISSUANCE = Diagram(
    "issuance",
    "How a certificate is issued",
    "Every step can be interrupted. The lower row shows what the next run does",
    1200,
    480,
    (
        *(
            Box(40 + index * 228, 110, 200, 120, kind, title, lines)
            for index, (title, kind, lines, _) in enumerate(STEPS)
        ),
        *(
            Box(40 + index * 228, 300, 200, 130, "recovery", "Stopped after this?", after)
            for index, (_, _, _, after) in enumerate(STEPS)
        ),
    ),
    (
        *(Arrow(((240 + index * 228, 170), (268 + index * 228, 170))) for index in range(4)),
        *(
            Arrow(((140 + index * 228, 230), (140 + index * 228, 300)), dashed=True)
            for index in range(5)
        ),
    ),
)


def to_svg(diagram: Diagram) -> str:
    """The diagram as a standalone picture on a light card."""

    def text(x: float, y: float, value: str, size: int, colour: str, weight: int = 400) -> str:
        anchor = "start" if y < 80 else "middle"
        return (
            f'<text x="{x:g}" y="{y:g}" font-size="{size}" font-weight="{weight}" '
            f'fill="{colour}" text-anchor="{anchor}">{escape(value)}</text>'
        )

    def box(item: Box) -> list[str]:
        fill, border = PALETTE[item.kind]
        dash = ' stroke-dasharray="5 4"' if item.kind == "recovery" else ""
        middle = item.x + item.width / 2
        height = 20 + 19 * len(item.lines)
        first = item.y + (30 if item.top else (item.height - height) / 2 + 16)
        return [
            f'<rect x="{item.x}" y="{item.y}" width="{item.width}" height="{item.height}" rx="10" '
            f'fill="{fill}" stroke="{border}" stroke-width="1.5"{dash}/>',
            text(middle, first, item.title, 16, INK, 600),
            *(
                text(middle, first + 21 + 19 * number, line, 13, MUTED)
                for number, line in enumerate(item.lines)
            ),
        ]

    def arrow(item: Arrow) -> str:
        path = " ".join(f"{x},{y}" for x, y in item.points)
        dash = ' stroke-dasharray="5 4"' if item.dashed else ""
        start = ' marker-start="url(#head)"' if item.both else ""
        return (
            f'<polyline points="{path}" fill="none" stroke="{LINE}" stroke-width="2"{dash}{start} '
            'marker-end="url(#head)"/>'
        )

    body = [
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {diagram.width} {diagram.height}" '
        f'width="{diagram.width}" height="{diagram.height}" role="img" '
        f'aria-label="{escape(diagram.title)}" font-family="{escape(FONT)}">',
        f"<title>{escape(diagram.title)}</title>",
        f"<desc>{escape(diagram.subtitle)}</desc>",
        '<defs><marker id="head" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" '
        f'markerHeight="7" orient="auto-start-reverse"><path d="M0 0 10 5 0 10z" fill="{LINE}"/>'
        "</marker></defs>",
        f'<rect width="{diagram.width}" height="{diagram.height}" rx="14" fill="#ffffff"/>',
        text(40, 48, diagram.title, 24, INK, 700),
        text(40, 74, diagram.subtitle, 15, MUTED),
        *(line for item in diagram.boxes for line in box(item)),
        *(arrow(item) for item in diagram.arrows),
        "</svg>",
    ]
    return "\n".join(body) + "\n"


def to_drawio(diagram: Diagram) -> str:
    """The same diagram for draw.io, where it can be edited."""

    def vertex(name: str, value: str, style: str, x: int, y: int, width: int, height: int) -> str:
        return (
            f'<mxCell id="{name}" value="{escape(value)}" style="{style}" vertex="1" parent="1">'
            f'<mxGeometry x="{x}" y="{y}" width="{width}" height="{height}" as="geometry"/></mxCell>'
        )

    def box(number: int, item: Box) -> str:
        fill, border = PALETTE[item.kind]
        lines = "".join(f"<br>{escape(line)}" for line in item.lines)
        value = (
            f'<b style="font-size:16px;color:{INK}">{escape(item.title)}</b>'
            f'<span style="font-size:13px;color:{MUTED}">{lines}</span>'
        )
        style = (
            f"rounded=1;absoluteArcSize=1;arcSize=20;html=1;fillColor={fill};strokeColor={border};"
            f"strokeWidth=1.5;fontFamily=Helvetica;verticalAlign={'top' if item.top else 'middle'};"
            f"spacingTop={10 if item.top else 0};dashed={int(item.kind == 'recovery')};"
        )
        return vertex(f"box{number}", value, style, item.x, item.y, item.width, item.height)

    def arrow(number: int, item: Arrow) -> str:
        style = (
            f"html=1;strokeColor={LINE};strokeWidth=2;endArrow=block;endFill=1;"
            f"dashed={int(item.dashed)};startArrow={'block' if item.both else 'none'};startFill=1;"
        )
        first, *between, last = item.points
        points = "".join(f'<mxPoint x="{x}" y="{y}"/>' for x, y in between)
        return (
            f'<mxCell id="arrow{number}" style="{style}" edge="1" parent="1">'
            '<mxGeometry relative="1" as="geometry">'
            f'<mxPoint x="{first[0]}" y="{first[1]}" as="sourcePoint"/>'
            f'<mxPoint x="{last[0]}" y="{last[1]}" as="targetPoint"/>'
            f'<Array as="points">{points}</Array></mxGeometry></mxCell>'
        )

    heading = "text;html=1;align=left;verticalAlign=middle;fontFamily=Helvetica;"
    cells = [
        vertex("title", diagram.title, f"{heading}fontSize=24;fontStyle=1;", 40, 24, 900, 32),
        vertex("subtitle", diagram.subtitle, f"{heading}fontSize=15;", 40, 58, 900, 24),
        *(box(number, item) for number, item in enumerate(diagram.boxes)),
        *(arrow(number, item) for number, item in enumerate(diagram.arrows)),
    ]
    return "\n".join(
        [
            '<mxfile host="app.diagrams.net">',
            f'<diagram id="{diagram.name}" name="{escape(diagram.title)}">',
            f'<mxGraphModel grid="1" gridSize="10" page="1" pageWidth="{diagram.width}" '
            f'pageHeight="{diagram.height}" background="#ffffff"><root>',
            '<mxCell id="0"/>',
            '<mxCell id="1" parent="0"/>',
            *cells,
            "</root></mxGraphModel>",
            "</diagram>",
            "</mxfile>",
            "",
        ]
    )


def files() -> dict[Path, str]:
    """Every generated file and its content."""
    return {
        OUTPUT / f"{diagram.name}.{suffix}": draw(diagram)
        for diagram in (ARCHITECTURE, ISSUANCE)
        for suffix, draw in (("svg", to_svg), ("drawio", to_drawio))
    }


if __name__ == "__main__":
    OUTPUT.mkdir(parents=True, exist_ok=True)
    for path, content in files().items():
        path.write_text(content, encoding="utf-8")
