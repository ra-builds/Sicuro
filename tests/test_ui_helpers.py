import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from logic.ui_helpers import stretch


def new_style_widget(label, width=None, **kwargs):
    return ("new", label, width, kwargs)


def old_style_widget(label, use_container_width=False, type=None):
    # like a real old Streamlit button: it REJECTS arguments it does not know (e.g. width=)
    return ("old", label, use_container_width, {"type": type})


def test_new_streamlit_uses_width_stretch():
    assert stretch(new_style_widget, "Go", type="primary") == ("new", "Go", "stretch", {"type": "primary"})


def test_old_streamlit_falls_back_to_use_container_width():
    assert stretch(old_style_widget, "Go", type="primary") == ("old", "Go", True, {"type": "primary"})


def test_positional_arguments_are_kept():
    assert stretch(new_style_widget, "Share")[1] == "Share"
