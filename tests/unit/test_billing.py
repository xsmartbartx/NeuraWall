import warnings

from neurawall.modules.billing import PLANS, PlanId, check_nodes, entitlements


def test_plans_match_financial_model():
    assert [
        (p.name, p.price_cents_month, p.nodes_limit, p.retention_days) for p in PLANS.values()
    ] == [
        ("Community", 0, 1, 7),
        ("Pro", 14900, 5, 7),
        ("Business", 49900, 25, 30),
        ("Enterprise", 300000, 100, 90),
        ("Enterprise Dedicated", 500000, None, None),
    ]
    assert all(
        p.price_cents_year == 10 * p.price_cents_month for p in PLANS.values() if p.self_serve
    )  # two months free
    assert not PLANS[PlanId.COMMUNITY].llm_advisor_allowed


def test_entitlements_fail_closed():
    assert entitlements(None).plan_id == PlanId.COMMUNITY
    assert entitlements("platinum").plan_id == PlanId.COMMUNITY
    assert entitlements("business").plan_id == PlanId.BUSINESS


def test_node_quota():
    assert check_nodes(0, PLANS[PlanId.COMMUNITY]).allowed
    d = check_nodes(1, PLANS[PlanId.COMMUNITY])
    assert not d.allowed
    assert "Community plan includes 1 enforcement node;" in d.reason
    assert check_nodes(10_000, PLANS[PlanId.DEDICATED]).allowed


def test_retired_stripe_and_licence_settings_are_ignored():
    """Plans are bought in the NEXORA Console only; an old environment must not stop the
    control plane, and must not grant a plan."""
    from neurawall.core.config import load_settings

    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        s = load_settings(
            environment="test",
            billing={
                "stripe_secret_key": "sk_live_x",
                "stripe_webhook_secret": "",
                "price_pro_month": "price_1",
                "plan": "business",
            },
        )
    assert not hasattr(s.billing, "plan")
    assert any("NEXORA Console" in str(w.message) for w in caught)
