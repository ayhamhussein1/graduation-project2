"""Isolated stage-2 application fixtures; no scanners or network services run."""

from html.parser import HTMLParser

import pytest
from flask_migrate import upgrade
from werkzeug.security import generate_password_hash

from toolkit import create_app
from toolkit.extensions import db
from toolkit.models import Account

TEST_USERNAME = "test_operator"
TEST_PASSWORD = "TEST_ONLY-local-password-42"


class _CSRFParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.token = None

    def handle_starttag(self, tag, attrs):
        values = dict(attrs)
        if tag == "input" and values.get("name") == "csrf_token":
            self.token = values.get("value")


@pytest.fixture
def csrf_token():
    def parse(response):
        parser = _CSRFParser()
        parser.feed(response.get_data(as_text=True))
        assert parser.token, "The rendered form must contain an actual CSRF token."
        return parser.token

    return parse


@pytest.fixture
def app_config(tmp_path):
    return {
        "INSTANCE_PATH": str(tmp_path / "instance"),
        "SECRET_KEY": "TEST_ONLY_" + "a" * 64,
        "TESTING": True,
        "SQLALCHEMY_DATABASE_URI": f"sqlite:///{(tmp_path / 'test.sqlite').as_posix()}",
        "ALLOWED_TARGETS": [],
        # CSRF stays enabled: tests must exercise the real forms and session.
    }


@pytest.fixture
def app(app_config):
    application = create_app(app_config)
    with application.app_context():
        upgrade()
        db.session.add(
            Account(username=TEST_USERNAME, password_hash=generate_password_hash(TEST_PASSWORD))
        )
        db.session.commit()
    yield application
    with application.app_context():
        db.session.remove()
        db.engine.dispose()


@pytest.fixture
def client(app):
    return app.test_client()


@pytest.fixture
def login(client, csrf_token):
    def authenticate(username=TEST_USERNAME, password=TEST_PASSWORD):
        token = csrf_token(client.get("/login"))
        return client.post(
            "/login", data={"username": username, "password": password, "csrf_token": token}
        )

    return authenticate


@pytest.fixture
def authenticated_client(client, login):
    assert login().status_code == 302
    return client
