import runpy
from pathlib import Path

EXAMPLES = Path(__file__).parent.parent / "examples"


def test_hotel_guest_erasure_demo_runs(tmp_path):
    demo = runpy.run_path(str(EXAMPLES / "hotel_guest_erasure.py"))
    demo["main"](tmp_path)
