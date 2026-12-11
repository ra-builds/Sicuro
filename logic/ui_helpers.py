"""ui_helpers.py - small helpers for the Streamlit screen."""


def stretch(widget, *args, **kwargs):
    """Make a button full width on ANY Streamlit version.
    Newer versions use width="stretch"; older ones use use_container_width=True."""
    try:
        return widget(*args, width="stretch", **kwargs)
    except TypeError:
        return widget(*args, use_container_width=True, **kwargs)
