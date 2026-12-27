"""TW F1-E1: EU transaction bans, including the country wide ban on crypto providers established in Kyrgyzstan,
count as TW F1 Tier A. Approved Monday Dec 21, 2026.

Spec: weekly threat watch report, Dec 21, 2026 (Section 4).
Venue names below are placeholders unless the test is about the large mainstream service rule.
"""
import pytest

from sdif_risk_screen import score


def S(features, version=None):
    return score({"type": "address", "features": features}, factor_version=version)


def F1(entry, extra=None):
    f = {"tw_f1_venue_exposures": [entry]}
    if extra:
        f.update(extra)
    return S(f)


def pts(r, fid):
    f = next((x for x in r.flags if x.factor_id == fid), None)
    return None if f is None else f.points


def EU(**kw):
    e = {"measure": "eu_transaction_ban", "listing_verified": True, "venue": "Example EU Listed Venue",
         "flow_after_effective_date": True, "hops": 0}
    e.update(kw)
    return e


def KG(**kw):
    e = {"measure": "eu_jurisdiction_transaction_ban", "established_jurisdiction": "Kyrgyzstan",
         "established_jurisdiction_verified": True, "venue": "Example Unnamed Provider",
         "flow_after_effective_date": True, "hops": 0}
    e.update(kw)
    return e


V10_EXAMPLES = [
    (dict(funded_only_by_regulated_custodian=True, regulated_exchange_inflow_share=1.0, tx_count=2, address_age_days=10), 5, "Low"),
    (dict(first_received_year=2011, reactivated_after_dormant_years=9, history_days=5400), 45, "Medium"),
    (dict(first_received_year=2011, reactivated_after_dormant_years=9, history_days=5400, darknet_indirect=True), 55, "Medium"),
    (dict(mixer_direct=True, bridge_chain_hops_24h=3), 75, "High"),
    (dict(sandwich_or_frontrunning=True, address_age_days=12, tx_count=4200, pass_through=True), 85, "High"),
    (dict(tokens_deployed_30d=30, confirmed_rugs=2, bundled_launch_buys=True), 99, "High"),
    (dict(regulated_exchange_inflow_share=0.7, mixer_indirect=True, gambling_exposure=True, no_kyc_exchange_share=0.25), 47, "Medium"),
]


# ------------------------------------------------------------ EU transaction ban, named venue
def test_eu_named_direct_post_effective_30():
    r = F1(EU(hops=0))
    assert (r.score, r.band) == (55, "Medium")
    assert pts(r, "tw_f1_venue_tier_a_direct") == 30
    assert "EU transaction ban" in next(x for x in r.flags if x.factor_id == "tw_f1_venue_tier_a_direct").explanation


@pytest.mark.parametrize("hops,points", [(1, 15), (2, 12), (3, 10)])
def test_eu_named_indirect_scaled_by_hops(hops, points):
    r = F1(EU(hops=hops))
    assert pts(r, "tw_f1_venue_tier_a_indirect") == points
    assert r.score == 25 + points


@pytest.mark.parametrize("hops", [1, 2, 3])
@pytest.mark.parametrize("share", [0.0, 0.03, 0.05])
def test_eu_named_indirect_small_share_drops_to_10(hops, share):
    assert pts(F1(EU(hops=hops, share_of_funds=share)), "tw_f1_venue_tier_a_indirect") == 10


def test_eu_named_indirect_share_just_above_5_percent_keeps_hop_value():
    assert pts(F1(EU(hops=1, share_of_funds=0.0501)), "tw_f1_venue_tier_a_indirect") == 15


def test_eu_named_direct_small_share_still_30():
    assert F1(EU(hops=0, share_of_funds=0.02)).score == 55


@pytest.mark.parametrize("hops", [4, 5, -1])
def test_eu_named_beyond_3_hops_or_bad_hops_ignored(hops):
    assert F1(EU(hops=hops)).score == 25


@pytest.mark.parametrize("entry", [
    EU(flow_after_effective_date=False),
    EU(flow_after_effective_date=None),
    EU(flow_after_effective_date="yes"),
    EU(flow_date="2026-12-17"),
    EU(flow_date="2026-12-01", flow_after_effective_date=True),
    EU(flow_date="not a date"),
    EU(flow_date="2026-12-20", flow_after_effective_date=False),
])
def test_eu_named_pre_effective_or_unknown_timing_noted_only(entry):
    for hops in (0, 1):
        r = F1(dict(entry, hops=hops))
        assert (r.score, r.band) == (25, "Low")
        assert pts(r, "tw_f1_before_effective_date") == 0


@pytest.mark.parametrize("d", ["2026-12-18", "2026-12-19", "2027-01-07"])
def test_eu_named_flow_date_on_or_after_effective_scores(d):
    e = EU(flow_date=d)
    e.pop("flow_after_effective_date")
    assert F1(e).score == 55


def test_eu_named_flow_date_before_caller_effective_date_noted_only():
    assert F1(EU(flow_date="2026-12-20", effective_date="2026-12-25")).score == 25


def test_eu_transaction_ban_without_wallet_addresses_still_tier_a():
    # The EU measure lists no wallet addresses; evidence may be empty and the venue match is not a list match.
    r = F1(EU(evidence=[]))
    assert r.score == 55


@pytest.mark.parametrize("verified", [False, None, "true", 1, "yes"])
def test_eu_named_listing_not_verified_does_not_fire_tier_a(verified):
    e = EU()
    if verified is None:
        e.pop("listing_verified")
    else:
        e["listing_verified"] = verified
    r = F1(e)
    assert (r.score, r.band) == (25, "Low")
    assert pts(r, "tw_f1e1_eu_listing_unverified") == 0


def test_eu_named_unverified_claimed_tier_a_does_not_fire():
    assert F1(EU(listing_verified=False, tier="A")).score == 25


def test_eu_named_unverified_existing_tier_b_stays_lead_10():
    # Asterium style: vendor assessment stays Tier B until the EU annex is verified.
    r = F1(EU(listing_verified=False, tier="B", venue="Asterium"))
    assert r.score == 35 and pts(r, "tw_f1_venue_tier_b_lead") == 10


def test_eu_named_verified_upgrades_tier_b_to_tier_a():
    assert F1(EU(tier="B")).score == 55


def test_eu_measure_case_insensitive():
    assert F1(EU(measure="EU_Transaction_Ban")).score == 55


# ------------------------------------------------------------ Kyrgyzstan country wide ban
def test_kg_unnamed_provider_direct_post_jan_7_30():
    r = F1(KG(hops=0))
    assert (r.score, r.band) == (55, "Medium")
    assert pts(r, "tw_f1_venue_tier_a_direct") == 30


@pytest.mark.parametrize("hops,points", [(1, 15), (2, 12), (3, 10)])
def test_kg_indirect_scaled_by_hops(hops, points):
    assert pts(F1(KG(hops=hops)), "tw_f1_venue_tier_a_indirect") == points


@pytest.mark.parametrize("hops", [1, 2])
def test_kg_indirect_small_share_drops_to_10(hops):
    assert pts(F1(KG(hops=hops, share_of_funds=0.05)), "tw_f1_venue_tier_a_indirect") == 10


def test_kg_jurisdiction_case_insensitive():
    assert F1(KG(established_jurisdiction=" kyrgyzstan ")).score == 55


@pytest.mark.parametrize("entry", [
    KG(flow_after_effective_date=False),
    KG(flow_after_effective_date=None),
    KG(flow_date="2027-01-06"),
    KG(flow_date="2026-12-20"),
    KG(flow_date="2027-01-06", flow_after_effective_date=True),
])
def test_kg_pre_jan_7_noted_only(entry):
    r = F1(entry)
    assert (r.score, r.band) == (25, "Low")
    assert pts(r, "tw_f1_before_effective_date") == 0


def test_kg_flow_on_jan_7_scores():
    e = KG(flow_date="2027-01-07")
    e.pop("flow_after_effective_date")
    assert F1(e).score == 55


@pytest.mark.parametrize("tier", [None, "A", "B"])
def test_user_located_in_kyrgyzstan_does_not_trigger_tier_a(tier):
    e = {"measure": "eu_jurisdiction_transaction_ban", "user_jurisdiction": "Kyrgyzstan",
         "flow_after_effective_date": True, "hops": 0}
    if tier:
        e["tier"] = tier
    r = F1(e)
    assert pts(r, "tw_f1_venue_tier_a_direct") is None
    # Conservative: a jurisdiction ban entry without a verified establishment is noted only, even with tier B.
    assert r.score == 25


def test_user_location_does_not_substitute_for_unverified_establishment():
    r = F1(KG(established_jurisdiction_verified=False, user_jurisdiction="Kyrgyzstan"))
    assert r.score == 25


@pytest.mark.parametrize("verified", [False, None, "true", 1])
@pytest.mark.parametrize("tier", [None, "A"])
def test_kg_unverified_establishment_does_not_trigger_tier_a(verified, tier):
    e = KG()
    if verified is None:
        e.pop("established_jurisdiction_verified")
    else:
        e["established_jurisdiction_verified"] = verified
    if tier:
        e["tier"] = tier
    r = F1(e)
    assert (r.score, r.band) == (25, "Low")
    assert pts(r, "tw_f1e1_jurisdiction_unverified") == 0


def test_kg_unverified_existing_tier_b_stays_lead_10():
    assert F1(KG(established_jurisdiction_verified=False, tier="B")).score == 25



def test_jurisdiction_ban_other_jurisdiction_not_covered():
    assert F1(KG(established_jurisdiction="Uzbekistan")).score == 25


def test_unknown_measure_noted_only_unless_tier_b():
    assert F1({"measure": "some_other_measure", "tier": "A", "hops": 0, "flow_after_effective_date": True}).score == 25
    assert F1({"measure": "some_other_measure", "tier": "B", "hops": 0}).score == 35


# ------------------------------------------------------------ large mainstream service (KuCoin)
@pytest.mark.parametrize("share", [None, 0.05, 0.1, 0.2])
@pytest.mark.parametrize("make", [EU, KG])
def test_kucoin_indirect_at_or_below_20_percent_noted_only(share, make):
    e = make(hops=1, venue="KuCoin", venue_is_large_mainstream_service=True)
    if share is not None:
        e["share_of_funds"] = share
    r = F1(e)
    assert (r.score, r.band) == (25, "Low")
    assert pts(r, "tw_f1_large_service_small_share") == 0


@pytest.mark.parametrize("make", [EU, KG])
def test_kucoin_indirect_above_20_percent_scores_tier_a(make):
    r = F1(make(hops=1, venue="KuCoin", venue_is_large_mainstream_service=True, share_of_funds=0.21))
    assert r.score == 40 and pts(r, "tw_f1_venue_tier_a_indirect") == 15


def test_kucoin_direct_not_limited_by_share_rule():
    assert F1(EU(hops=0, venue="KuCoin", venue_is_large_mainstream_service=True, share_of_funds=0.01)).score == 55


# ------------------------------------------------------------ no stacking with v1.0 sanctions exposure
@pytest.mark.parametrize("make", [EU, KG])
def test_no_stacking_sanctions_exposure_higher_keeps_sanctions(make):
    r = F1(make(hops=2), {"sanctions_exposure_hops": 1})  # sanctions +30 vs F1 +12
    assert r.score == 55
    assert pts(r, "sanctions_exposure") == 30 and pts(r, "tw_f1_venue_tier_a_indirect") == 0


@pytest.mark.parametrize("make", [EU, KG])
def test_no_stacking_f1_higher_keeps_f1(make):
    r = F1(make(hops=0), {"sanctions_exposure_hops": 3})  # F1 +30 vs sanctions +15
    assert r.score == 55
    assert pts(r, "tw_f1_venue_tier_a_direct") == 30 and pts(r, "sanctions_exposure") == 0


@pytest.mark.parametrize("make", [EU, KG])
def test_no_stacking_tie_keeps_sanctions(make):
    r = F1(make(hops=0), {"sanctions_exposure_hops": 1})  # 30 vs 30
    assert r.score == 55
    assert pts(r, "sanctions_exposure") == 30 and pts(r, "tw_f1_venue_tier_a_direct") == 0


@pytest.mark.parametrize("make", [EU, KG])
def test_direct_sanctions_list_match_stays_99(make):
    assert F1(make(hops=0), {"sanctions_direct_match": True}).score == 99


def test_pre_effective_eu_does_not_suppress_sanctions_exposure():
    r = F1(EU(flow_after_effective_date=False), {"sanctions_exposure_hops": 2})
    assert pts(r, "sanctions_exposure") == 22


# ------------------------------------------------------------ multiple exposures, highest counts
def test_multiple_exposures_take_highest_not_sum():
    r = S({"tw_f1_venue_exposures": [EU(hops=3), KG(hops=0), {"tier": "B"}]})
    assert r.score == 55


# ------------------------------------------------------------ backward compatibility
def test_entries_without_measure_unchanged():
    assert F1({"tier": "A", "hops": 0, "flow_after_effective_date": True}).score == 55
    assert F1({"tier": "A", "hops": 0, "flow_after_effective_date": False}).score == 25
    assert F1({"tier": "B"}).score == 35


def test_v1_0_reproducible_and_rejects_f1_keys():
    r = S({"mixer_direct": True, "bridge_chain_hops_24h": 3}, "v1.0")
    assert (r.score, r.factor_version) == (75, "v1.0")
    with pytest.raises(ValueError):
        S({"tw_f1_venue_exposures": [EU()]}, "v1.0")


@pytest.mark.parametrize("features,expected,band", V10_EXAMPLES)
def test_section_4_3_worked_examples_exact(features, expected, band):
    r = S(features)
    assert (r.score, r.band) == (expected, band)
    r0 = S(features, "v1.0")
    assert (r0.score, r0.band) == (expected, band)


def test_ablation_switch_disables_f1e1():
    from sdif_risk_screen import factors_v11 as v11
    v11.DISABLED.add("TW F1")
    try:
        assert F1(EU()).score == 25
    finally:
        v11.DISABLED.discard("TW F1")
