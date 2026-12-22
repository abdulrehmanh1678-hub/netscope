import json
from dataclasses import dataclass

from netscope.output import paint, render_table, to_json


def test_render_table_alignment():
    out = render_table(["A", "LONGER"], [[1, None], ["wide-cell", "x"]]).splitlines()
    assert out[0] == "A          LONGER"
    assert out[1] == "---------  ------"
    assert out[2] == "1          -"
    assert out[3] == "wide-cell  x"


def test_colour_does_not_break_alignment():
    out = render_table(["S", "N"], [[paint("open", "green", True), 1], ["closed", 2]]).splitlines()
    assert out[2].replace("\033[32m", "").replace("\033[0m", "") == "open    1"
    assert out[3] == "closed  2"


def test_paint_disabled():
    assert paint("x", "green", False) == "x"
    assert paint("x", "nonsense", True) == "x"


def test_to_json_handles_nested_dataclasses():
    @dataclass
    class Inner:
        n: int

    @dataclass
    class Outer:
        name: str
        items: list

    data = json.loads(to_json(Outer("o", [Inner(1), Inner(2)])))
    assert data == {"name": "o", "items": [{"n": 1}, {"n": 2}]}
