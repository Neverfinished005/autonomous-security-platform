"""autosp's poetry entry point (Task 061, D-052): poetry with every source build switched off.

poetry has no option that stops `poetry lock` / `poetry update --lock` from building a package
whose release has no dependency metadata on PyPI and no wheel: it downloads the sdist and runs its
build backend (poetry/inspection/info.py, get_pep517_metadata, through isolated_builder; checked
in poetry 2.5.3). Here both raise instead, so no package code can run: the resolve fails and
autosp refuses the upgrade. autosp also refuses any lock with a package that has no wheel.
"""

import sys

import poetry.inspection.info as info
import poetry.utils.isolated_build as isolated_build


def _refuse(*args: object, **kwargs: object) -> None:
    raise RuntimeError(
        f"autosp: poetry wanted to build {args[0] if args else 'a package'} from source; source "
        "builds are disabled (D-052)"
    )


for module, name in (
    (info, "get_pep517_metadata"),
    (info, "isolated_builder"),
    (isolated_build, "isolated_builder"),
):
    if not callable(getattr(module, name, None)):  # a poetry upgrade moved it: refuse to run
        sys.exit(f"autosp: poetry has no {module.__name__}.{name}; the build guard can't be set")
    setattr(module, name, _refuse)

from poetry.console.application import main  # noqa: E402  (after the guard, on purpose)

sys.exit(main())
