import pytest
from harness import Host


@pytest.fixture
def host(tmp_path):
    host = Host(tmp_path)
    yield host
    host.run("lock")
