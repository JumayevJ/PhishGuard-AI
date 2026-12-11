import os
import tempfile
from pathlib import Path

os.environ["SECRET_KEY"] = "test-only-signing-key-which-is-not-used-in-production"
os.environ["DATABASE_URL"] = os.environ.get(
    "TEST_DATABASE_URL", "sqlite:///" + str(Path(tempfile.gettempdir()) / "phishguard-test.db")
)
os.environ["MODEL_DIR"] = str(Path(tempfile.gettempdir()) / "phishguard-no-model")
os.environ["REPUTATION_PATH"] = str(Path(tempfile.gettempdir()) / "phishguard-no-feed.json")
os.environ["PUBLIC_ORIGIN"] = "http://testserver"
os.environ["REDIS_URL"] = ""

import pytest
from fastapi.testclient import TestClient

from app.db.session import Base, SessionLocal, engine
from app.main import app
from app.security.limits import _local


@pytest.fixture(autouse=True)
def database():
    Base.metadata.drop_all(engine)
    Base.metadata.create_all(engine)
    _local.clear()
    yield


@pytest.fixture
def client():
    with TestClient(app) as client:
        yield client


@pytest.fixture
def account(client):
    response = client.post(
        "/api/v1/auth/register",
        json={
            "email": "alice@example.com",
            "username": "Alice",
            "password": "a-long-test-password-123",
        },
    )
    assert response.status_code == 201, response.text
    data = response.json()
    return {
        "user": data["user"],
        "headers": {"Authorization": "Bearer " + data["access_token"]},
        "token": data["access_token"],
    }


@pytest.fixture
def db():
    with SessionLocal() as db:
        yield db
