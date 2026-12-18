import pytest
from fastapi.testclient import TestClient

from neurawall.core.config import load_settings
from neurawall.security.integrity import EphemeralSigner
from neurawall.services.control_plane.app import create_app
from neurawall.services.control_plane.service import ControlPlane

ADMIN = ("admin@neurawall.local", "Admin-Password-1!")


@pytest.fixture
def env(tmp_path):
    settings = load_settings(
        environment="test",
        data_dir=tmp_path,
        log_json=False,
        auth={"bootstrap_admin_password": ADMIN[1]},
    )
    cp = ControlPlane(settings, signer=EphemeralSigner(), advisor_backend=None)
    app = create_app(settings, control_plane=cp, start_background=False)
    with TestClient(app) as c:
        r = c.post("/api/v1/auth/login", json={"email": ADMIN[0], "password": ADMIN[1]})
        yield cp, c, {"Authorization": f"Bearer {r.json()['access_token']}"}


def test_an_unlinked_installation_is_community_with_one_node_and_offline_ai(env):
    cp, c, h = env
    st = c.get("/api/v1/billing", headers=h).json()
    assert st["plan"]["id"] == "community"
    assert st["source"] == "community"
    assert st["linked"] is False
    assert st["manage_url"].endswith("/billing")
    assert "self_serve" not in st
    assert all("purchasable" not in p for p in st["plans"])
    cp.enroll_node(
        cp.create_enrollment_token("a"),
        name="n1",
        hostname="",
        agent_version="1",
        backend="dry-run",
    )
    token = cp.create_enrollment_token("a")
    with pytest.raises(Exception, match="includes 1 enforcement node"):
        cp.enroll_node(
            token,
            name="n2",
            hostname="",
            agent_version="1",
            backend="dry-run",
        )
    assert cp.advisor.mode == "offline"


def test_the_stripe_routes_are_gone(env):
    _cp, c, h = env
    for path in ("/api/v1/billing/checkout", "/api/v1/billing/portal", "/api/v1/billing/webhook"):
        assert c.post(path, json={}, headers=h).status_code in (404, 405), path


def test_a_local_subscription_row_never_grants_a_plan(env):
    """Only NEXORA decides the plan: a leftover Stripe row from before billing moved there
    does not count, linked or not."""
    import time

    from neurawall.services.control_plane import db

    cp, _c, _h = env
    with cp.db.session() as s:
        s.add(
            db.Subscription(
                provider="stripe",
                provider_subscription_id="sub_old",
                plan_id="business",
                status="active",
                current_period_end=time.time() + 86400,
                updated_at=time.time(),
            )
        )
    assert cp.plan().plan_id == "community"
