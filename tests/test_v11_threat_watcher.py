"""Factor list v1.1: Threat Watcher factors TW F1 to TW F6 and calibrations TW C1 to TW C4.

Approved Dec 16, 2026. Worked examples come from
the Day 1 Threat Watcher playbook and
the weekly threat watch report of Dec 14, 2026.
"""
import pytest

from sdif_risk_screen import AddressFeatures, FACTOR_VERSION, score, score_address
from sdif_risk_screen import factors_v11 as v11


def S(features, type_="address"):
    return score({"type": type_, "features": features})


def flag(r, fid):
    return next((f for f in r.flags if f.factor_id == fid), None)


def pts(r, fid):
    f = flag(r, fid)
    return None if f is None else f.points


# ---------------------------------------------------------------- version
def test_active_version_is_v1_1():
    assert FACTOR_VERSION == "v1.1"
    assert S({}).factor_version == "v1.1"
    assert S({}, "token").factor_version == "v1.1"


def test_v1_0_still_reproducible_and_rejects_v1_1_keys():
    r = score({"type": "address", "features": {"mixer_direct": True, "bridge_chain_hops_24h": 3}}, factor_version="v1.0")
    assert r.score == 75 and r.factor_version == "v1.0"
    with pytest.raises(ValueError):
        score({"type": "address", "features": {"mixer_type": "centralized"}}, factor_version="v1.0")


V10_EXAMPLES = [
    (dict(funded_only_by_regulated_custodian=True, regulated_exchange_inflow_share=1.0, tx_count=2, address_age_days=10), 5, "Low"),
    (dict(first_received_year=2011, reactivated_after_dormant_years=9, history_days=5400), 45, "Medium"),
    (dict(first_received_year=2011, reactivated_after_dormant_years=9, history_days=5400, darknet_indirect=True), 55, "Medium"),
    (dict(mixer_direct=True, bridge_chain_hops_24h=3), 75, "High"),
    (dict(sandwich_or_frontrunning=True, address_age_days=12, tx_count=4200, pass_through=True), 85, "High"),
    (dict(tokens_deployed_30d=30, confirmed_rugs=2, bundled_launch_buys=True), 99, "High"),
    (dict(regulated_exchange_inflow_share=0.7, mixer_indirect=True, gambling_exposure=True, no_kyc_exchange_share=0.25), 47, "Medium"),
]


@pytest.mark.parametrize("features,expected,band", V10_EXAMPLES)
def test_section_4_3_examples_unchanged_under_v1_1_dispatch(features, expected, band):
    r = S(features)
    assert (r.score, r.band) == (expected, band)


def test_every_new_flag_has_explanation_and_evidence_list():
    r = S({"tw_f1_venue_exposures": [{"tier": "A", "hops": 0, "flow_after_effective_date": True, "evidence": ["tx1"]}]})
    f = flag(r, "tw_f1_venue_tier_a_direct")
    assert f.points == 30 and f.explanation and f.evidence == ["tx1"]


# ---------------------------------------------------------------- TW F1
def test_f1_worked_example_direct_tier_a_55_medium():
    r = S({"tw_f1_venue_exposures": [{"tier": "A", "hops": 0, "flow_after_effective_date": True,
                                      "share_of_funds": 0.04, "venue": "Tier A venue"}]})
    assert (r.score, r.band) == (55, "Medium")
    assert not r.overrides  # no floor


@pytest.mark.parametrize("hops,expected", [(1, 15), (2, 12), (3, 10)])
def test_f1_indirect_scaled_by_hops(hops, expected):
    r = S({"tw_f1_venue_exposures": [{"tier": "A", "hops": hops, "flow_after_effective_date": True}]})
    assert pts(r, "tw_f1_venue_tier_a_indirect") == expected


def test_f1_indirect_small_share_drops_to_bottom_of_range():
    r = S({"tw_f1_venue_exposures": [{"tier": "A", "hops": 1, "flow_after_effective_date": True, "share_of_funds": 0.03}]})
    assert pts(r, "tw_f1_venue_tier_a_indirect") == 10


def test_f1_indirect_beyond_3_hops_ignored():
    r = S({"tw_f1_venue_exposures": [{"tier": "A", "hops": 4, "flow_after_effective_date": True}]})
    assert r.score == 25


def test_f1_before_effective_date_noted_only():
    for after in (False, None):
        e = {"tier": "A", "hops": 0}
        if after is not None:
            e["flow_after_effective_date"] = after
        r = S({"tw_f1_venue_exposures": [e]})
        assert r.score == 25
        assert pts(r, "tw_f1_before_effective_date") == 0


def test_f1_tier_b_lead_10():
    r = S({"tw_f1_venue_exposures": [{"tier": "B", "hops": 0}]})
    assert (r.score, pts(r, "tw_f1_venue_tier_b_lead")) == (35, 10)


def test_f1_tier_b_lead_cannot_reach_high_alone():
    # 25 + 35 sandwich + 10 lead = 70, but the lead cannot push the band to High
    r = S({"sandwich_or_frontrunning": True, "tw_f1_venue_exposures": [{"tier": "B"}]})
    assert r.score == 66 and r.band == "Medium"


def test_f1_does_not_stack_with_sanctions_exposure_higher_wins():
    r = S({"sanctions_exposure_hops": 1, "tw_f1_venue_exposures": [{"tier": "A", "hops": 2, "flow_after_effective_date": True}]})
    assert r.score == 55  # sanctions exposure +30 kept, F1 indirect +12 not added
    assert pts(r, "sanctions_exposure") == 30 and pts(r, "tw_f1_venue_tier_a_indirect") == 0
    r = S({"sanctions_exposure_hops": 3, "tw_f1_venue_exposures": [{"tier": "A", "hops": 0, "flow_after_effective_date": True}]})
    assert r.score == 55  # F1 direct +30 kept, sanctions exposure +15 not added
    assert pts(r, "tw_f1_venue_tier_a_direct") == 30 and pts(r, "sanctions_exposure") == 0


def test_f1_direct_sanctions_list_match_stays_99():
    r = S({"sanctions_direct_match": True, "tw_f1_venue_exposures": [{"tier": "B"}]})
    assert r.score == 99


# ---------------------------------------------------------------- TW F2
def _f2(**kw):
    d = dict(freezable_stablecoin_usd=5_000_000, minutes_to_convert=15, incident_hops=2, incident="the Binance incident")
    d.update(kw)
    return {"tw_f2_conversion_sprint": d}


def test_f2_worked_example_55_medium():
    f = _f2()
    f["stolen_funds_indirect_hops"] = 2
    r = S(f)
    assert (r.score, r.band) == (55, "Medium")
    assert pts(r, "tw_f2_conversion_sprint") == 20


def test_f2_without_incident_link_noted_only():
    assert S(_f2(incident_hops=None)).score == 25
    assert pts(S(_f2(incident_hops=None)), "tw_f2_conversion_sprint") == 0
    assert S(_f2(incident_hops=4)).score == 25


def test_f2_outside_60_minutes_or_below_threshold_no_flag():
    assert S(_f2(minutes_to_convert=61)).score == 25
    assert S(_f2(freezable_stablecoin_usd=999_999)).score == 25
    assert S(_f2(minutes_to_convert=60)).score == 45


def test_f2_whitehat_excluded():
    assert S(_f2(whitehat_or_returned_funds=True)).score == 25


def test_f2_not_double_counted_with_arbitrage_bot():
    r = S(dict(_f2(), arbitrage_or_liquidation_bot=True))
    assert r.score == 45 and pts(r, "mev_arbitrage_liquidation") == 0


# ---------------------------------------------------------------- TW F3
F3_OK = dict(cluster_size=60, min_activation_transfers=True, forwarded_within_24h=True, return_cases=3,
             excluded_label_addresses_removed=True)


def test_f3_worked_example_55_medium():
    r = S({"tw_f3_recycling": F3_OK, "pass_through": True})
    assert (r.score, r.band) == (55, "Medium")


def test_f3_thresholds():
    assert S({"tw_f3_recycling": dict(F3_OK, cluster_size=49)}).score == 25
    assert S({"tw_f3_recycling": dict(F3_OK, return_cases=2)}).score == 25


def test_f3_exclusions_energy_rental_poisoning_dusting_and_processors():
    r = S({"tw_f3_recycling": dict(F3_OK, excluded_label_addresses_removed=False)})
    assert r.score == 25 and pts(r, "tw_f3_programmatic_recycling") == 0
    r = S({"tw_f3_recycling": {k: v for k, v in F3_OK.items() if k != "excluded_label_addresses_removed"}})
    assert r.score == 25  # unknown exclusion status: conservative, noted only
    r = S({"tw_f3_recycling": dict(F3_OK, exchange_batch_or_payment_processor=True)})
    assert r.score == 25


# ---------------------------------------------------------------- TW F4
def _f4(kind, **kw):
    d = dict(exposure=kind, label_verified=True, label_confidence="high")
    d.update(kw)
    return d


def test_f4_worked_example_direct_plus_pass_through_70_high():
    r = S({"tw_f4_nested_laundering": [_f4("direct_vendor")], "pass_through": True})
    assert (r.score, r.band) == (70, "High")


def test_f4_tiers():
    assert S({"tw_f4_nested_laundering": [_f4("direct_vendor")], "pass_through": True}).red_points == 45
    assert pts(S({"tw_f4_nested_laundering": [_f4("indirect_vendor")]}), "tw_f4_nested_vendor_indirect") == 12
    assert pts(S({"tw_f4_nested_laundering": [_f4("marketplace")]}), "tw_f4_guarantee_marketplace") == 10


def test_f4_highest_tier_only_no_internal_stacking():
    r = S({"tw_f4_nested_laundering": [_f4("marketplace"), _f4("direct_vendor")], "pass_through": True})
    assert r.score == 70


def test_f4_label_guardrails():
    assert S({"tw_f4_nested_laundering": [_f4("direct_vendor", label_confidence="low")]}).score == 25
    assert S({"tw_f4_nested_laundering": [_f4("direct_vendor", label_verified=False)]}).score == 25
    assert S({"tw_f4_nested_laundering": [_f4("direct_vendor", reverified_after_migration=False)]}).score == 25
    assert S({"tw_f4_nested_laundering": [_f4("direct_vendor", label_confidence="medium")]}).score == 55


def test_f4_needs_second_signal_before_high():
    # 25 + 30 + 15 no KYC = 70, but no KYC is not a listed second signal: capped below High
    r = S({"tw_f4_nested_laundering": [_f4("direct_vendor")], "no_kyc_exchange_share": 0.3})
    assert r.score == 66 and r.band == "Medium"
    r = S({"tw_f4_nested_laundering": [_f4("direct_vendor")], "verified_scam_report": True})
    assert r.score == 85 and r.band == "High"
    r = S({"tw_f4_nested_laundering": [_f4("direct_vendor", fragmentation_or_consolidation=True)], "no_kyc_exchange_share": 0.3})
    assert r.score == 70


def test_f4_already_high_without_it_stays_high():
    r = S({"tw_f4_nested_laundering": [_f4("marketplace")], "mixer_direct": True, "bridge_chain_hops_24h": 3})
    assert r.score == 85


# ---------------------------------------------------------------- TW F5
F5 = {"volume_share": 0.10, "verified_named_source": True, "corroborating_source": True, "issuer_attribution": True}


def test_f5_active_by_default_with_verified_source():
    # Activation of TW F5 was approved on Dec 21, 2026.
    assert v11.TW_F5_ACTIVE is True
    r = S({"tw_f5_freeze_resistant_stablecoin": F5})
    assert (r.score, r.band) == (40, "Medium") and pts(r, "tw_f5_freeze_resistant_stablecoin") == 15


def test_f5_token_active_by_default():
    # Activation of TW F5 was approved on Dec 21, 2026.
    r = S({"freeze_resistant_criminal_stablecoin": True, "freeze_resistant_verified_named_source": True,
           "freeze_resistant_corroborating_source": True}, "token")
    assert r.score == 50 and pts(r, "tw_f5_freeze_resistant_token") == 25


def test_f5_worked_example_when_activated_40_medium(monkeypatch):
    monkeypatch.setattr(v11, "TW_F5_ACTIVE", True)
    r = S({"tw_f5_freeze_resistant_stablecoin": F5})
    assert (r.score, r.band) == (40, "Medium")


def test_f5_inactive_without_verified_named_source_even_when_activated(monkeypatch):
    monkeypatch.setattr(v11, "TW_F5_ACTIVE", True)
    for missing in ("verified_named_source", "corroborating_source", "issuer_attribution"):
        d = dict(F5, **{missing: False})
        r = S({"tw_f5_freeze_resistant_stablecoin": d})
        assert r.score == 25 and pts(r, "tw_f5_freeze_resistant_stablecoin") == 0
    assert S({"tw_f5_freeze_resistant_stablecoin": dict(F5, volume_share=0.04)}).score == 25


def test_f5_token_when_activated_removes_regulated_issuer_green(monkeypatch):
    monkeypatch.setattr(v11, "TW_F5_ACTIVE", True)
    r = S({"freeze_resistant_criminal_stablecoin": True, "freeze_resistant_verified_named_source": True,
           "freeze_resistant_corroborating_source": True, "regulated_issuer_with_attestations": True}, "token")
    assert r.score == 50 and pts(r, "regulated_issuer") == 0
    r = S({"freeze_resistant_criminal_stablecoin": True, "regulated_issuer_with_attestations": True}, "token")
    assert r.score == 10  # unverified: dormant behavior, regulated issuer green kept


# ---------------------------------------------------------------- TW F6
F6_RISK = dict(sold_new_token_into_pool=True, token_age_days=10, pool_paying_side_risk_linked_share=0.8,
               funder_risk_hops=1, funder_risk_link_verified=True)


def test_f6_worked_example_50_medium():
    r = S({"tw_f6_token_pool_transfer": F6_RISK})
    assert (r.score, r.band) == (50, "Medium")


def test_f6_lead_tier_10():
    r = S({"tw_f6_token_pool_transfer": dict(F6_RISK, funder_risk_hops=None, pool_paying_side_risk_linked_share=0)})
    assert (r.score, pts(r, "tw_f6_token_pool_lead")) == (35, 10)


def test_f6_unverified_risk_link_is_lead_only():
    r = S({"tw_f6_token_pool_transfer": dict(F6_RISK, funder_risk_link_verified=False)})
    assert pts(r, "tw_f6_token_pool_lead") == 10


def test_f6_lead_cannot_reach_high_alone():
    r = S({"sandwich_or_frontrunning": True,
           "tw_f6_token_pool_transfer": dict(F6_RISK, funder_risk_hops=None)})
    assert r.score == 66 and r.band == "Medium"


def test_f6_takes_higher_of_f6_and_indirect_stolen_no_stacking():
    r = S({"tw_f6_token_pool_transfer": F6_RISK, "stolen_funds_indirect_hops": 1})
    assert r.score == 50  # +25 beats +15
    assert pts(r, "stolen_funds_indirect") == 0 and pts(r, "tw_f6_token_pool_risk_linked") == 25
    r = S({"tw_f6_token_pool_transfer": dict(F6_RISK, funder_risk_hops=None), "stolen_funds_indirect_hops": 1})
    assert r.score == 40  # +15 beats lead +10
    assert pts(r, "stolen_funds_indirect") == 15 and pts(r, "tw_f6_token_pool_lead") == 0


def test_f6_direct_stolen_still_stacks_as_specified_only_for_indirect():
    r = S({"tw_f6_token_pool_transfer": F6_RISK, "stolen_funds_direct": True})
    assert r.score == 90


def test_f6_exclusions_and_thresholds():
    assert S({"tw_f6_token_pool_transfer": dict(F6_RISK, independent_lp_share=0.6)}).score == 25
    assert S({"tw_f6_token_pool_transfer": dict(F6_RISK, large_mainstream_pool=True)}).score == 25
    assert S({"tw_f6_token_pool_transfer": dict(F6_RISK, token_age_days=31)}).score == 25
    # under half the paying side risk linked: lead tier
    assert pts(S({"tw_f6_token_pool_transfer": dict(F6_RISK, pool_paying_side_risk_linked_share=0.4)}), "tw_f6_token_pool_lead") == 10
    # funders 3 hops away: not within 2 hops, lead tier
    assert pts(S({"tw_f6_token_pool_transfer": dict(F6_RISK, funder_risk_hops=3)}), "tw_f6_token_pool_lead") == 10


# ---------------------------------------------------------------- TW C1
def test_c1_default_and_centralized_nested_keep_v1_0():
    assert S({"mixer_direct": True}).score == 60
    assert S({"mixer_direct": True, "mixer_type": "centralized"}).score == 60
    assert S({"mixer_direct": True, "mixer_type": "nested"}).score == 60
    assert S({"mixer_indirect": True, "mixer_type": "nested"}).score == 37
    assert S({"mixer_direct": True, "bridge_chain_hops_24h": 3}).score == 75  # worked example 4


def test_c1_decentralized_and_shielded_25_rising_to_35():
    assert S({"mixer_direct": True, "mixer_type": "decentralized_contract"}).score == 50
    assert S({"mixer_direct": True, "mixer_type": "shielded_wallet"}).score == 50
    assert S({"mixer_direct": True, "mixer_type": "decentralized_contract", "verified_scam_report": True}).score == 90
    assert S({"mixer_direct": True, "mixer_type": "shielded_wallet", "sanctions_exposure_hops": 2}).score == 82
    # indirect: no figure given, v1.0 +12 kept
    assert S({"mixer_indirect": True, "mixer_type": "decentralized_contract"}).score == 37


def test_c1_compliant_privacy_tool_noted_only():
    r = S({"mixer_direct": True, "mixer_type": "compliant_privacy"})
    assert r.score == 25 and pts(r, "mixer_compliant_privacy_tool") == 0
    r = S({"mixer_indirect": True, "mixer_type": "compliant_privacy", "gambling_exposure": True})
    assert r.score == 35


# ---------------------------------------------------------------- TW C2
MIG = {"to_fresh_addresses_same_cluster": True}


def test_c2_same_owner_migration_noted_only():
    r = S({"first_received_year": 2011, "reactivated_after_dormant_years": 9, "history_days": 5400, "same_owner_migration": MIG})
    # 25 minus the long clean history green (10): with the dormancy flags noted only, no red flag remains
    assert r.score == 15 and r.band == "Low" and pts(r, "long_clean_history") == -10
    assert pts(r, "legacy_coins") == 0 and pts(r, "dormant_reactivation") == 0
    assert r.provenance_trace_required is True  # provenance trace still triggered


def test_c2_second_signal_restores_points():
    base = {"first_received_year": 2011, "reactivated_after_dormant_years": 9, "history_days": 5400}
    assert S(dict(base, darknet_indirect=True, same_owner_migration=MIG)).score == 55  # worked example 3
    assert S(dict(base, same_owner_migration=dict(MIG, exchange_exposure=True))).score == 45
    assert S(dict(base, same_owner_migration=dict(MIG, mixer_exposure=True))).score == 45
    assert S(dict(base, reactivated_split_to_exchanges=True, same_owner_migration=MIG)).score == 55


def test_c2_worked_examples_2_and_3_still_pass_without_migration_flag():
    assert S({"first_received_year": 2011, "reactivated_after_dormant_years": 9, "history_days": 5400}).score == 45
    assert S({"first_received_year": 2011, "reactivated_after_dormant_years": 9, "same_owner_migration": {"to_fresh_addresses_same_cluster": False}}).score == 45


# ---------------------------------------------------------------- TW C3
@pytest.mark.parametrize("role", ["victim", "recovery"])
def test_c3_victim_or_recovery_role_no_override(role):
    r = S({"confirmed_hack_exploit_wallet": True, "incident_label_role": role,
           "funded_only_by_regulated_custodian": True, "institutional_multisig": True})
    assert r.score == 0 or r.score < 67
    assert r.overrides == [] and r.band == "Low"
    assert pts(r, "incident_role_" + role) == 0


@pytest.mark.parametrize("role", ["attacker", "laundering", "unknown", None])
def test_c3_attacker_laundering_or_unlabeled_keep_override(role):
    f = {"confirmed_hack_exploit_wallet": True}
    if role is not None:
        f["incident_label_role"] = role
    r = S(f)
    assert r.score == 99 and [o.floor for o in r.overrides] == [99]


def test_c3_victim_role_does_not_touch_other_overrides():
    r = S({"sanctions_direct_match": True, "incident_label_role": "victim"})
    assert r.score == 99
