"""A Flask-shaped app without Flask: routes call views; tests use create_app().post()."""


class App:
    def __init__(self) -> None:
        from app import views

        self.routes = {"/login": views.login, "/health": views.health, "/report": views.report}

    def post(self, path: str, form: dict[str, str]) -> list[tuple[str, ...]]:
        return self.routes[path](form)


def create_app() -> App:
    return App()
