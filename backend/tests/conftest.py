import os
import tempfile

os.environ["CUSTOS_DATABASE_URL"] = f"sqlite:///{tempfile.mkdtemp()}/test.db"
os.environ["CUSTOS_LLM_PROVIDER"] = "mock"
os.environ["CUSTOS_STEP_DELAY"] = "0"
os.environ["CUSTOS_SEED_ON_START"] = "true"

import pytest
from fastapi.testclient import TestClient

from app.database import Base, engine
from app.main import app


@pytest.fixture()
def client():
    Base.metadata.drop_all(engine)
    with TestClient(app) as test_client:
        yield test_client
