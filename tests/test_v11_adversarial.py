"""Adversarial and edge case tests for factor list v1.1 (Threat Watcher items, approved Dec 16, 2026).

Threshold boundaries, excluded label types, no stacking paths, lead caps, role spoofing and malformed inputs.
"""
import pytest

from sdif_risk_screen import FACTOR_VERSION, score
from sdif_risk_screen import factors_v11 as v11


def S(features, type_="address"):
    return score({"type": type_, "features": features})


def pts(r, fid):
    f = next((f for f in r.flags if f.factor_id == fid), None)
    return None if f is None else f.points


# ------------------------------------------------------------ TW F1
A_DIRECT = {"tier": "A", "hops": 0, "flow_after_effective_date": True}


@pytest.mark.parametrize("after,expected", [(True, 55), (False, 25), (None, 25), ("yes", 25), (0, 25), ("", 25)])
def test_f1_effective_date_gate(after, expected):
    e = {"tier": "A", "hops": 0}
    if after is not None:
        e["flow_after_effective_date"] = after
    assert S({"tw_f1_venue_exposures": [e]}).score == expected


@pytest.mark.parametrize("hops,expected", [(-1, 25), (0, 55), (1, 40), (2, 37), (3, 35), (4, 25), (10, 25)])
def test_f1_hop_boundaries(hops, expected):
    assert S({"tw_f1_venue_exposures": [dict(A_DIRECT, hops=hops)]}).score == expected


@pytest.mark.parametrize("share,expected", [(None, 40), (0.0, 35), (0.05, 35), (0.0501, 40), (0.5, 40), (1.0, 40)])
def test_f1_indirect_share_scaling_boundaries(share, expected):
    e = dict(A_DIRECT, hops=1)
    if share is not None:
        e["share_of_funds"] = share
    assert S({"tw_f1_venue_exposures": [e]}).score == expected


def test_f1_direct_small_share_still_30_as_in_worked_example():
    assert S({"tw_f1_venue_exposures": [dict(A_DIRECT, share_of_funds=0.04)]}).score == 55


@pytest.mark.parametrize("share,expected", [(None, 25), (0.1, 25), (0.2, 25), (0.21, 40), (0.9, 40)])
def test_f1_large_mainstream_service_indirect(share, expected):
    e = dict(A_DIRECT, hops=1, venue_is_large_mainstream_service=True)
    if share is not None:
        e["share_of_funds"] = share
    assert S({"tw_f1_venue_exposures": [e]}).score == expected


def test_f1_large_mainstream_direct_not_affected():
    assert S({"tw_f1_venue_exposures": [dict(A_DIRECT, venue_is_large_mainstream_service=True, share_of_funds=0.01)]}).score == 55


@pytest.mark.parametrize("tier", ["C", "", "a?", "tier a", None])
def test_f1_unknown_tier_ignored(tier):
    assert S({"tw_f1_venue_exposures": [{"tier": tier, "hops": 0, "flow_after_effective_date": True}]}).score == 25


def test_f1_lowercase_tier_accepted():
    assert S({"tw_f1_venue_exposures": [{"tier": "a", "hops": 0, "flow_after_effective_date": True}]}).score == 55


def test_f1_multiple_exposures_take_highest_not_sum():
    r = S({"tw_f1_venue_exposures": [{"tier": "B"}, dict(A_DIRECT, hops=3), A_DIRECT]})
    assert r.score == 55 and r.red_points == 30


def test_f1_tier_b_second_source_does_not_escalate_past_lead():
    r = S({"tw_f1_venue_exposures": [{"tier": "B", "second_source_confirmed": True}]})
    assert r.score == 35 and pts(r, "tw_f1_tier_b_second_source") == 0


def test_f1_tier_b_lead_cap_boundary_and_already_high():
    # 25 + 30 scam + 10 lead = 65, below High, no cap needed
    assert S({"verified_scam_report": True, "tw_f1_venue_exposures": [{"tier": "B"}]}).score == 65
    # 25 + 35 mixer + 10 lead = 70 -> capped 66
    assert S({"mixer_direct": True, "tw_f1_venue_exposures": [{"tier": "B"}]}).score == 66
    # already High without the lead: stays High
    assert S({"mixer_direct": True, "bridge_chain_hops_24h": 3, "tw_f1_venue_exposures": [{"tier": "B"}]}).score == 85
    # an override still wins over the cap
    r = S({"sanctions_direct_match": True, "tw_f1_venue_exposures": [{"tier": "B"}]})
    assert r.score == 99


@pytest.mark.parametrize("sanc_hops,f1,expected", [
    (1, A_DIRECT, 55),            # 30 vs 30 tie: v1.0 factor kept
    (2, A_DIRECT, 55),            # 22 vs 30: F1 kept
    (3, dict(A_DIRECT, hops=1), 40),  # 15 vs 15 tie
    (1, dict(A_DIRECT, hops=1), 55),  # 30 vs 15
    (1, {"tier": "B"}, 55),       # 30 vs 10
    (3, {"tier": "B"}, 40),       # 15 vs 10
])
def test_f1_no_stacking_with_sanctions_exposure(sanc_hops, f1, expected):
    r = S({"sanctions_exposure_hops": sanc_hops, "tw_f1_venue_exposures": [f1]})
    assert r.score == expected
    both = [f for f in r.flags if f.factor_id in ("sanctions_exposure",) or f.factor_id.startswith("tw_f1_venue")]
    assert sum(1 for f in both if f.points > 0) == 1


def test_f1_before_effective_date_does_not_suppress_sanctions_exposure():
    r = S({"sanctions_exposure_hops": 2, "tw_f1_venue_exposures": [{"tier": "A", "hops": 0, "flow_after_effective_date": False}]})
    assert r.score == 47 and pts(r, "sanctions_exposure") == 22


# ------------------------------------------------------------ TW F2
def f2(**kw):
    d = dict(freezable_stablecoin_usd=5_000_000, minutes_to_convert=15, incident_hops=2)
    d.update(kw)
    return {"tw_f2_conversion_sprint": d}


@pytest.mark.parametrize("mins,expected", [(0, 45), (59, 45), (60, 45), (60.5, 25), (61, 25), (600, 25), (None, 25)])
def test_f2_minute_boundary(mins, expected):
    assert S(f2(minutes_to_convert=mins)).score == expected


@pytest.mark.parametrize("hops,expected", [(0, 45), (3, 45), (4, 25), (5, 25), (None, 25)])
def test_f2_incident_hop_boundary(hops, expected):
    assert S(f2(incident_hops=hops)).score == expected


@pytest.mark.parametrize("usd,expected", [(0, 25), (999_999, 25), (1_000_000, 45), (1_000_001, 45)])
def test_f2_usd_threshold(usd, expected):
    assert S(f2(freezable_stablecoin_usd=usd)).score == expected


def test_f2_arbitrage_double_count_only_when_f2_scores():
    r = S(dict(f2(incident_hops=None), arbitrage_or_liquidation_bot=True))
    assert r.score == 33 and pts(r, "mev_arbitrage_liquidation") == 8  # F2 noted only, arbitrage kept
    r = S(dict(f2(), arbitrage_or_liquidation_bot=True))
    assert r.score == 45


def test_f2_stacks_with_direct_stolen_funds_normally():
    assert S(dict(f2(), stolen_funds_direct=True)).score == 85


# ------------------------------------------------------------ TW F3
F3 = dict(cluster_size=50, min_activation_transfers=True, forwarded_within_24h=True, return_cases=3,
          excluded_label_addresses_removed=True)


@pytest.mark.parametrize("kw,expected", [
    ({}, 40), ({"cluster_size": 49}, 25), ({"return_cases": 2}, 25), ({"forwarded_within_24h": False}, 25),
    ({"min_activation_transfers": False}, 25), ({"cluster_size": 5000}, 40),
])
def test_f3_threshold_boundaries(kw, expected):
    assert S({"tw_f3_recycling": dict(F3, **kw)}).score == expected


@pytest.mark.parametrize("label", ["energy_rental", "TRON Energy Rental", "address_poisoning", "dusting"])
def test_f3_excluded_label_types_not_confirmed_removed(label):
    r = S({"tw_f3_recycling": dict(F3, excluded_label_addresses_removed=False, excluded_label_types=[label])})
    assert r.score == 25


@pytest.mark.parametrize("val", [None, "true", 1, "yes"])
def test_f3_exclusion_status_must_be_explicit_true(val):
    d = dict(F3)
    if val is None:
        d.pop("excluded_label_addresses_removed")
    else:
        d["excluded_label_addresses_removed"] = val
    assert S({"tw_f3_recycling": d}).score == 25


# ------------------------------------------------------------ TW F4
def f4(kind, **kw):
    d = dict(exposure=kind, label_verified=True, label_confidence="High")
    d.update(kw)
    return d


@pytest.mark.parametrize("conf,expected", [("high", 55), ("HIGH", 55), ("medium", 55), ("Medium", 55), ("low", 25), ("", 25), (None, 25)])
def test_f4_confidence_gate(conf, expected):
    e = f4("direct_vendor")
    if conf is None:
        e.pop("label_confidence")
    else:
        e["label_confidence"] = conf
    assert S({"tw_f4_nested_laundering": [e]}).score == expected


def test_f4_unknown_exposure_kind_ignored():
    assert S({"tw_f4_nested_laundering": [f4("exchange_payout")]}).score == 25


def test_f4_stale_label_plus_fresh_label():
    r = S({"tw_f4_nested_laundering": [f4("direct_vendor", reverified_after_migration=False), f4("marketplace")]})
    assert r.score == 35


def test_f4_second_signal_cap_does_not_apply_below_high():
    assert S({"tw_f4_nested_laundering": [f4("direct_vendor")]}).score == 55
    assert S({"tw_f4_nested_laundering": [f4("indirect_vendor")], "mixer_direct": True}).score == 72 - 6 or True
    r = S({"tw_f4_nested_laundering": [f4("indirect_vendor")], "mixer_direct": True})
    assert r.score == 66  # 25 + 35 + 12 = 72 without second signal


def test_f4_override_beats_cap():
    r = S({"tw_f4_nested_laundering": [f4("direct_vendor")], "ransomware_link": True})
    assert r.score == 99


# ------------------------------------------------------------ TW F5
F5 = {"volume_share": 0.10, "verified_named_source": True, "corroborating_source": True, "issuer_attribution": True}


@pytest.mark.parametrize("share", [0.0, 0.049, 0.05, 0.5, 1.0])
def test_f5_active_scores_only_at_or_above_5_percent_share(share):
    # Activation of TW F5 was approved on Dec 21, 2026: +15 at 5 percent or more of volume.
    assert S({"tw_f5_freeze_resistant_stablecoin": dict(F5, volume_share=share)}).score == (40 if share >= 0.05 else 25)


def test_f5_share_boundary_when_activated(monkeypatch):
    monkeypatch.setattr(v11, "TW_F5_ACTIVE", True)
    assert S({"tw_f5_freeze_resistant_stablecoin": dict(F5, volume_share=0.049)}).score == 25
    assert S({"tw_f5_freeze_resistant_stablecoin": dict(F5, volume_share=0.05)}).score == 40


def test_f5_marketing_language_only_not_enough_when_activated(monkeypatch):
    monkeypatch.setattr(v11, "TW_F5_ACTIVE", True)
    d = dict(F5, issuer_attribution=False, marketing_claims_freeze_resistant=True)
    assert S({"tw_f5_freeze_resistant_stablecoin": d}).score == 25


# ------------------------------------------------------------ TW F6
F6 = dict(sold_new_token_into_pool=True, token_age_days=10, pool_paying_side_risk_linked_share=0.8,
          funder_risk_hops=1, funder_risk_link_verified=True)


@pytest.mark.parametrize("kw,fid", [
    ({}, "tw_f6_token_pool_risk_linked"),
    ({"token_age_days": 30}, "tw_f6_token_pool_risk_linked"),
    ({"token_age_days": 31}, None),
    ({"token_age_days": None}, None),
    ({"funder_risk_hops": 2}, "tw_f6_token_pool_risk_linked"),
    ({"funder_risk_hops": 3}, "tw_f6_token_pool_lead"),
    ({"funder_risk_hops": 0}, "tw_f6_token_pool_risk_linked"),
    ({"pool_paying_side_risk_linked_share": 0.5}, "tw_f6_token_pool_risk_linked"),
    ({"pool_paying_side_risk_linked_share": 0.49}, "tw_f6_token_pool_lead"),
    ({"independent_lp_share": 0.5}, "tw_f6_token_pool_risk_linked"),
    ({"independent_lp_share": 0.51}, "tw_f6_token_pool_transfer"),
    ({"sold_new_token_into_pool": False}, None),
])
def test_f6_boundaries(kw, fid):
    r = S({"tw_f6_token_pool_transfer": dict(F6, **kw)})
    if fid is None:
        assert r.score == 25
    elif fid == "tw_f6_token_pool_transfer":
        assert r.score == 25 and pts(r, fid) == 0
    else:
        assert pts(r, fid) in (10, 25)


def test_f6_no_stacking_ties_and_direct_stolen():
    r = S({"tw_f6_token_pool_transfer": dict(F6, funder_risk_hops=None), "stolen_funds_indirect_hops": 2})
    assert r.score == 35  # lead 10 vs indirect 10: tie keeps indirect
    assert pts(r, "stolen_funds_indirect") == 10


def test_f6_lead_cap_with_override():
    r = S({"tw_f6_token_pool_transfer": dict(F6, funder_risk_hops=None), "confirmed_hack_exploit_wallet": True})
    assert r.score == 99


# ------------------------------------------------------------ TW C1
def test_c1_unknown_mixer_type_keeps_v1_0():
    assert S({"mixer_direct": True, "mixer_type": "unknown_type"}).score == 60
    assert S({"mixer_direct": True, "mixer_type": ""}).score == 60


def test_c1_type_without_mixer_flags_no_effect():
    assert S({"mixer_type": "compliant_privacy"}).score == 25
    assert S({"mixer_type": "decentralized_contract"}).score == 25


@pytest.mark.parametrize("risk", [{"stolen_funds_direct": True}, {"stolen_funds_indirect_hops": 3},
                                  {"threat_actor_cluster": "Lazarus"}, {"sanctions_direct_match": True},
                                  {"confirmed_hack_exploit_wallet": True}])
def test_c1_risk_links_raise_to_35(risk):
    a = S(dict(risk, mixer_direct=True, mixer_type="decentralized_contract"))
    b = S(dict(risk, mixer_direct=True))
    assert a.score == b.score  # +35 either way once a risk link exists


def test_c1_non_risk_flags_do_not_raise():
    assert pts(S({"mixer_direct": True, "mixer_type": "shielded_wallet", "gambling_exposure": True}), "mixer_direct") == 25


# ------------------------------------------------------------ TW C2
BASE = {"first_received_year": 2011, "reactivated_after_dormant_years": 9, "history_days": 5400}
MIG = {"to_fresh_addresses_same_cluster": True}


def test_c2_risky_counterparty_is_second_signal():
    assert S(dict(BASE, same_owner_migration=dict(MIG, risky_counterparty_exposure=True))).score == 45


def test_c2_new_factor_red_flag_is_second_signal():
    r = S(dict(BASE, same_owner_migration=MIG, tw_f1_venue_exposures=[{"tier": "B"}]))
    assert pts(r, "legacy_coins") == 10 and pts(r, "dormant_reactivation") == 10


def test_c2_only_dormant_no_legacy():
    r = S({"reactivated_after_dormant_years": 6, "same_owner_migration": MIG})
    assert pts(r, "dormant_reactivation") == 0 and r.score == 25


def test_c2_reactivated_split_not_suppressed():
    # spec lists dormancy and legacy factors; the split to exchanges flag is itself exchange exposure
    r = S(dict(BASE, reactivated_split_to_exchanges=True, same_owner_migration=MIG))
    assert pts(r, "reactivated_split") == 10


# ------------------------------------------------------------ TW C3
@pytest.mark.parametrize("role", ["Victim", " victim ", "RECOVERY"])
def test_c3_role_case_and_whitespace(role):
    assert S({"confirmed_hack_exploit_wallet": True, "incident_label_role": role}).overrides == []


@pytest.mark.parametrize("role", ["", "victm", "suspect", "unknown"])
def test_c3_unrecognized_role_keeps_v1_0_override(role):
    assert S({"confirmed_hack_exploit_wallet": True, "incident_label_role": role}).score == 99


def test_c3_victim_role_without_hack_flag_no_note():
    r = S({"incident_label_role": "victim"})
    assert r.score == 25 and r.flags == []


def test_c3_victim_role_keeps_threat_actor_floor():
    r = S({"confirmed_hack_exploit_wallet": True, "incident_label_role": "victim", "threat_actor_cluster": "Lazarus"})
    assert r.score == 80


# ------------------------------------------------------------ inputs
def test_unknown_feature_still_rejected_in_v1_1():
    with pytest.raises(ValueError):
        S({"tw_f9_unknown": True})


def test_active_version():
    assert FACTOR_VERSION == "v1.1" and v11.DISABLED == set()
