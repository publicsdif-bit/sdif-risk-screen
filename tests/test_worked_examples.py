"""Section 4.3 worked examples, override floors, clamping and calibration rules (factor list v1.0)."""
import pytest

from sdif_risk_screen import AddressFeatures, TokenFeatures, score_address, score_token, band_for, FACTOR_VERSION

WORKED_EXAMPLES = [
    ("1 new wallet, 2 withdrawals from Kraken only",
     dict(funded_only_by_regulated_custodian=True, regulated_exchange_inflow_share=1.0, tx_count=2, address_age_days=10),
     5, "Low"),
    ("2 coins from 2011, dormant 9 years, clean trace",
     dict(first_received_year=2011, reactivated_after_dormant_years=9, history_days=5400),
     45, "Medium"),
    ("3 same, trace finds indirect darknet exposure",
     dict(first_received_year=2011, reactivated_after_dormant_years=9, history_days=5400, darknet_indirect=True),
     55, "Medium"),
    ("4 direct mixer user who bridged across 3 chains in a day",
     dict(mixer_direct=True, bridge_chain_hops_24h=3),
     75, "High"),
    ("5 new Solana wallet running sandwich attacks",
     dict(sandwich_or_frontrunning=True, address_age_days=12, tx_count=4200, pass_through=True),
     85, "High"),
    ("6 Solana deployer: 30 tokens in a month, 2 rugs, bundled launches",
     dict(tokens_deployed_30d=30, confirmed_rugs=2, bundled_launch_buys=True),
     99, "High"),
    ("7 mostly Coinbase and Kraken funded, indirect mixer 2 hops, gambling, no KYC exchange above 20%",
     dict(regulated_exchange_inflow_share=0.7, mixer_indirect=True, gambling_exposure=True, no_kyc_exchange_share=0.25),
     47, "Medium"),
]


@pytest.mark.parametrize("name,features,score,band", WORKED_EXAMPLES, ids=[w[0] for w in WORKED_EXAMPLES])
def test_worked_example(name, features, score, band):
    r = score_address(AddressFeatures(**features))
    assert r.score == score
    assert r.band == band
    assert r.factor_version == FACTOR_VERSION == "v1.1"  # active version since Dec 16, 2026; scores and bands unchanged


def test_example6_is_capped_from_140():
    r = score_address(AddressFeatures(tokens_deployed_30d=30, confirmed_rugs=2, bundled_launch_buys=True))
    assert r.raw_score == 140 and r.score == 99


def test_example2_satoshi_era_is_medium_with_provenance_trace():
    r = score_address(AddressFeatures(first_received_year=2011, reactivated_after_dormant_years=9, history_days=5400))
    assert r.provenance_trace_required is True
    assert r.band == "Medium"
    assert "long_clean_history" not in {f.factor_id for f in r.flags}


# Override floors
@pytest.mark.parametrize("features,floor", [
    (dict(sanctions_direct_match=True), 99),
    (dict(ransomware_link=True), 99),
    (dict(confirmed_hack_exploit_wallet=True), 99),
    (dict(threat_actor_cluster="Lazarus"), 80),
    (dict(stablecoin_frozen=True), 70),
])
def test_override_floor_on_clean_profile(features, floor):
    clean = dict(funded_only_by_regulated_custodian=True, institutional_multisig=True)
    r = score_address(AddressFeatures(**clean, **features))
    assert r.score == floor
    assert r.overrides and max(o.floor for o in r.overrides) == floor


def test_ofac_override_is_99():
    assert score_address(AddressFeatures(sanctions_direct_match=True)).score == 99


def test_threat_actor_adds_45_and_floor_80():
    r = score_address(AddressFeatures(threat_actor_cluster="Lazarus"))
    assert r.raw_score == 70 and r.score == 80 and r.band == "High"


def test_threat_actor_above_floor_keeps_math():
    r = score_address(AddressFeatures(threat_actor_cluster="Lazarus", mixer_direct=True))
    assert r.score == 99  # 25 + 45 + 35 = 105, capped


def test_stablecoin_freeze_adds_40_floor_70():
    r = score_address(AddressFeatures(stablecoin_frozen=True))
    assert r.raw_score == 65 and r.score == 70 and r.band == "High"


def test_honeypot_override_99():
    r = score_token(TokenFeatures(honeypot_sell_fails=True, regulated_issuer_with_attestations=True, audit="recognized_clean"))
    assert r.score == 99 and r.band == "High"


# Clamping
def test_clamp_at_zero():
    r = score_address(AddressFeatures(funded_only_by_regulated_custodian=True, institutional_multisig=True, history_days=1000))
    assert r.raw_score == -15 and r.score == 0 and r.band == "Low"


def test_clamp_at_99():
    r = score_address(AddressFeatures(mixer_direct=True, stolen_funds_direct=True, darknet_direct=True))
    assert r.raw_score == 135 and r.score == 99


def test_neutral_start():
    r = score_address(AddressFeatures())
    assert r.score == 25 and r.band == "Low" and r.flags == []


# Calibration rules
def test_mev_split():
    assert score_address(AddressFeatures(sandwich_or_frontrunning=True)).score == 60
    assert score_address(AddressFeatures(arbitrage_or_liquidation_bot=True)).score == 33


def test_address_poisoning_poisoner_vs_victim():
    poisoner = score_address(AddressFeatures(sends_address_poisoning=True))
    victim = score_address(AddressFeatures(received_address_poisoning=True))
    assert poisoner.score == 65
    assert victim.score == 25
    note = [f for f in victim.flags if f.factor_id == "address_poisoning_victim"][0]
    assert note.points == 0 and note.kind == "note"


def test_high_volume_low_balance_is_15_only():
    r = score_address(AddressFeatures(pass_through=True))
    assert r.score == 40 and r.band == "Medium"


def test_no_quantum_factor():
    with pytest.raises(ValueError):
        AddressFeatures.from_dict({"quantum_key_theft": True})


def test_bands():
    assert [band_for(s) for s in (0, 33, 34, 66, 67, 99)] == ["Low", "Low", "Medium", "Medium", "High", "High"]


def test_sanctions_exposure_scaling():
    assert [score_address(AddressFeatures(sanctions_exposure_hops=h)).score for h in (1, 2, 3)] == [55, 47, 40]
    assert score_address(AddressFeatures(sanctions_exposure_hops=4)).score == 25


def test_stolen_indirect_range():
    assert score_address(AddressFeatures(stolen_funds_indirect_hops=1)).score == 40
    assert score_address(AddressFeatures(stolen_funds_indirect_hops=3)).score == 35


def test_rug_cap_70():
    assert score_address(AddressFeatures(confirmed_rugs=5)).score == 95


def test_deployer_tiers():
    assert score_address(AddressFeatures(tokens_deployed_30d=4)).score == 25
    assert score_address(AddressFeatures(tokens_deployed_30d=5)).score == 40
    assert score_address(AddressFeatures(tokens_deployed_30d=21)).score == 50


def test_long_history_green_only_without_red():
    assert score_address(AddressFeatures(history_days=1000)).score == 15
    assert score_address(AddressFeatures(history_days=1000, gambling_exposure=True)).score == 35


def test_every_address_factor_fires():
    ids = {f.factor_id for f in score_address(AddressFeatures(
        sanctions_exposure_hops=1, stolen_funds_indirect_hops=2, darknet_indirect=True, verified_scam_report=True,
        law_enforcement_seizure_exposure=True, mixer_indirect=True, coinjoin=True, privacy_coin_swaps=True,
        bridge_chain_hops_24h=4, peel_chain=True, institutional_multisig=True, regulated_exchange_inflow_share=0.6,
        no_kyc_exchange_share=0.3, gambling_exposure=True, unlicensed_p2p_exposure=True, pass_through=True,
        address_age_days=5, tx_count=900, arbitrage_or_liquidation_bot=True, sends_address_poisoning=True,
        received_address_poisoning=True, first_received_year=2012, reactivated_after_dormant_years=6,
        reactivated_split_to_exchanges=True, tokens_deployed_30d=8, confirmed_rugs=1, wash_trading_linked=True,
        sniping_launches=True, memecoin_perp_trader="heavy")).flags}
    assert len(ids) == 28


def test_evidence_and_attribution_signals():
    r = score_address(AddressFeatures(mixer_direct=True, evidence={"mixer_direct": ["abc123"]},
                                      attribution_signals=[{"signal": "rbf_acceleration"}]))
    assert r.flags[0].evidence == ["abc123"]
    assert r.attribution_signals == [{"signal": "rbf_acceleration", "points": 0}]
    assert r.score == 60


def test_confidence():
    assert score_address(AddressFeatures(history_coverage=0.95)).confidence == "High"
    assert score_address(AddressFeatures(history_coverage=0.7)).confidence == "Medium"
    assert score_address(AddressFeatures(history_coverage=0.2)).confidence == "Low"
    assert score_address(AddressFeatures()).confidence == "Low"


def test_high_band_recommends_analyst_review():
    assert score_address(AddressFeatures(mixer_direct=True, bridge_chain_hops_24h=3)).analyst_review_recommended


# Token and contract factors (section 4.2)
def test_token_risky_launch():
    r = score_token(TokenFeatures(deployer_rug_history=True, mint_authority="active", freeze_authority_active=True,
                                  source_verified=False, audit="none", top10_clustered_share=0.6,
                                  deployer_linked_share=0.3, liquidity_lock="unlocked", liquidity_usd=20000,
                                  token_age_days=2))
    assert r.raw_score == 25 + 35 + 20 + 15 + 20 + 10 + 25 + 20 + 20 + 10 + 10 and r.score == 99


def test_token_regulated_stablecoin_low():
    r = score_token(TokenFeatures(mint_authority="renounced", audit="recognized_clean", source_verified=True,
                                  liquidity_lock="burned_or_locked_over_12m", regulated_issuer_with_attestations=True))
    assert r.score == 0 and r.band == "Low"


def test_token_tiers():
    assert score_token(TokenFeatures(upgradeable="single_wallet")).score == 45
    assert score_token(TokenFeatures(upgradeable="timelock_or_multisig")).score == 30
    assert score_token(TokenFeatures(blacklist_function=True)).score == 35
    assert score_token(TokenFeatures(owner_mutable_transfer_tax=True)).score == 40
    assert score_token(TokenFeatures(top10_clustered_share=0.3)).score == 37
    assert score_token(TokenFeatures(liquidity_lock="locked_under_6m")).score == 35


def test_direct_variants_fire():
    ids = {f.factor_id for f in score_address(AddressFeatures(
        stolen_funds_direct=True, darknet_direct=True, mixer_direct=True, funded_only_by_regulated_custodian=True,
        sandwich_or_frontrunning=True, tokens_deployed_30d=25, bundled_launch_buys=True, stablecoin_frozen=True,
        threat_actor_cluster="Lazarus")).flags}
    assert {"stolen_funds_direct", "darknet_direct", "mixer_direct", "funded_only_regulated", "mev_sandwich_frontrun",
            "serial_deployer_20plus", "bundled_launch", "stablecoin_frozen", "threat_actor_cluster"} == ids
