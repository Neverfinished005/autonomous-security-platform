"""HTML for a user row. Needs the third-party packages in requirements.txt (Task 054)."""

import six
from markupsafe import Markup, escape


def user_row(user_id: int, name: str) -> Markup:
    return Markup("<li data-id={}>{}</li>").format(six.text_type(user_id), escape(name))
