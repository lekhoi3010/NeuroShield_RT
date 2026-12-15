"""Dependency-free SVG trajectory visualization; coordinates in meters."""

from pathlib import Path


def write_svg(path, points):
    if not points:
        return
    extent = max(0.1, *(abs(v) for point in points for v in point))
    scale = 180 / extent
    polyline = ' '.join(f'{220+x*scale:.2f},{220-y*scale:.2f}' for x, y in points)
    x, y = points[-1]
    Path(path).write_text(
        '<svg xmlns="http://www.w3.org/2000/svg" width="440" height="440" viewBox="0 0 440 440">'
        '<rect width="440" height="440" fill="white"/>'
        '<path d="M20 220H420M220 20V420" stroke="#bbb"/>'
        f'<polyline points="{polyline}" fill="none" stroke="#167" stroke-width="3"/>'
        f'<circle cx="{220+x*scale:.2f}" cy="{220-y*scale:.2f}" r="7" fill="#c43"/>'
        f'<text x="20" y="25" font-family="sans-serif">AMR trajectory; extent {extent:.3f} m</text></svg>\n'
    )
