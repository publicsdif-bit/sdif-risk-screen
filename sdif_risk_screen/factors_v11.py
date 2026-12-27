"""SDIF Risk Screen factor list v1.1 additions (Threat Watcher proposals approved Dec 16, 2026).

Pure helpers used by scoring.py only when the active factor version is v1.1.
New factors: TW F1 to TW F6. Calibrations: TW C1, TW C2, TW C3 (TW C4 is label coverage only, see
the label intake process). Specs:
  Day 1 Threat Watcher playbook (TW F1 to F5, TW C1 to C3)
  Weekly threat watch report, Dec 14, 2026 (TW F6, TW C4)

Optional v1.1 inputs arrive in the subject's "features" dict under these keys:
  tw_f1_venue_exposures: list of dicts
      tier: "A" (institution under a government order or designation) or "B" (single vendor assessment)
      hops: 0 for direct, 1 to 3 for indirect
      flow_after_effective_date: bool (Tier A only; False or missing means noted only)
      venue, instrument, effective_date: optional plain text for the explanation
      venue_is_large_mainstream_service: bool (indirect only)
      share_of_funds: float 0 to 1 (indirect only)
      second_source_confirmed: bool (Tier B only)
      evidence: list of transaction hashes
      TW F1-E1 (approved Monday Dec 21, 2026), optional keys:
      measure: "eu_transaction_ban" (EU transaction ban on a named crypto or payment venue) or
          "eu_jurisdiction_transaction_ban" (country wide EU transaction ban on crypto providers established in a
          covered jurisdiction, currently Kyrgyzstan)
      listing_verified: bool (named ban only; True means Label Keeper confirmed the venue on the official EU listing
          annex)
      established_jurisdiction: text, the jurisdiction where the provider is established (jurisdiction ban only)
      established_jurisdiction_verified: bool (jurisdiction ban only)
      user_jurisdiction: text, where a user is located; never used to fire Tier A
      flow_date: "YYYY-MM-DD" of the flow, optional; when given it is checked against the measure effective date
  tw_f2_conversion_sprint: dict
      freezable_stablecoin_usd, minutes_to_convert, incident_hops (None if no confirmed hack, exploit or freeze link),
      whitehat_or_returned_funds: bool, incident: text, evidence: list
  tw_f3_recycling: dict
      cluster_size, min_activation_transfers: bool, forwarded_within_24h: bool, return_cases,
      excluded_label_addresses_removed: bool, exchange_batch_or_payment_processor: bool, evidence: list
  tw_f4_nested_laundering: list of dicts
      exposure: "direct_vendor", "indirect_vendor" or "marketplace"
      label_verified: bool, label_confidence: "high", "medium" or "low"
      reverified_after_migration: bool (False means the label is stale and ignored)
      label, evidence: optional
  tw_f5_freeze_resistant_stablecoin: dict (address) or keys on token features
      volume_share, verified_named_source: bool, corroborating_source: bool, issuer_attribution: bool, token, evidence
  tw_f6_token_pool_transfer: dict
      sold_new_token_into_pool: bool, token_age_days, pool_paying_side_risk_linked_share,
      funder_risk_hops (None if the funders carry no risk label), funder_risk_link_verified: bool,
      independent_lp_share, large_mainstream_pool: bool, evidence: list
  mixer_type (TW C1): "centralized", "nested", "decentralized_contract", "shielded_wallet", "compliant_privacy"
  same_owner_migration (TW C2): dict with to_fresh_addresses_same_cluster, exchange_exposure, mixer_exposure,
      risky_counterparty_exposure (all bool)
  incident_label_role (TW C3): "attacker", "laundering", "victim", "recovery" or "unknown"
  confirmed_hack_exploit_wallet keeps its v1.0 meaning when no role is given.
"""
from __future__ import annotations

from dataclasses import dataclass, field, fields
from typing import Dict, List, Optional

V11_ADDRESS_KEYS = (
    "tw_f1_venue_exposures",
    "tw_f2_conversion_sprint",
    "tw_f3_recycling",
    "tw_f4_nested_laundering",
    "tw_f5_freeze_resistant_stablecoin",
    "tw_f6_token_pool_transfer",
    "mixer_type",
    "same_owner_migration",
    "incident_label_role",
)
V11_TOKEN_KEYS = (
    "freeze_resistant_criminal_stablecoin",
    "freeze_resistant_verified_named_source",
    "freeze_resistant_corroborating_source",
)

# TW F5 shipped dormant on Dec 16, 2026 until Label Keeper recorded a verified named source label for a
# freeze resistant stablecoin tied to an issuer linked to criminal networks. The decision to activate
# TW F5 in the engine was approved on Monday, Dec 21, 2026. It still scores only with a
# verified named source, a corroborating source and issuer attribution.
TW_F5_ACTIVE = True

# Ablation support (evaluation only). Names listed here are switched off: "TW F1".."TW F6", "TW C1".."TW C3".
# Production leaves this empty.
DISABLED: set = set()


def on(name: str) -> bool:
    return name not in DISABLED

# TW F2 working figure from the Day 1 report.
TW_F2_MIN_USD = 1_000_000
TW_F2_MAX_MINUTES = 60
TW_F2_MAX_INCIDENT_HOPS = 3

# TW F3 working figures from the Day 1 report.
TW_F3_MIN_CLUSTER = 50
TW_F3_MIN_RETURNS = 3

TW_F5_MIN_SHARE = 0.05
TW_F6_MAX_TOKEN_AGE_DAYS = 30
TW_F6_MIN_RISK_LINKED_SHARE = 0.5
TW_F6_MAX_FUNDER_HOPS = 2

# Large mainstream service: indirect exposure counts only when the venue supplied at least this share.
# The reports give no figure; 20 percent mirrors the v1.0 "above 20 percent of volume" convention.
LARGE_SERVICE_MIN_SHARE = 0.20
SMALL_SHARE = 0.05  # at or below this share, scaled indirect points sit at the bottom of their range

HIGH_BAND_MIN = 67
BELOW_HIGH = 66

SECOND_SIGNAL_IDS = {"pass_through", "verified_scam_report"}  # plus fragmentation or consolidation, see below


@dataclass
class V11Inputs:
    tw_f1_venue_exposures: List[dict] = field(default_factory=list)
    tw_f2_conversion_sprint: Optional[dict] = None
    tw_f3_recycling: Optional[dict] = None
    tw_f4_nested_laundering: List[dict] = field(default_factory=list)
    tw_f5_freeze_resistant_stablecoin: Optional[dict] = None
    tw_f6_token_pool_transfer: Optional[dict] = None
    mixer_type: Optional[str] = None
    same_owner_migration: Optional[dict] = None
    incident_label_role: Optional[str] = None
    # token side TW F5
    freeze_resistant_criminal_stablecoin: bool = False
    freeze_resistant_verified_named_source: bool = False
    freeze_resistant_corroborating_source: bool = False

    @classmethod
    def split(cls, feats: dict, keys) -> "V11Inputs":
        return cls(**{k: feats[k] for k in keys if k in feats and feats[k] is not None})


def _ev(d: Optional[dict]) -> List[str]:
    return list((d or {}).get("evidence") or [])


def _note(b, fid, name, explanation, evidence=None):
    from .scoring import Flag
    b.flags.append(Flag(fid, name, 0, explanation, list(evidence or []), "note"))


def _share_scaled(points_hi: int, points_lo: int, share: Optional[float]) -> int:
    """Scale a range by share of funds: unknown share or share above SMALL_SHARE keeps the hop value."""
    if share is not None and share <= SMALL_SHARE:
        return points_lo
    return points_hi


# ---------------------------------------------------------------- TW C1
MIXER_TYPES = {"centralized", "nested", "decentralized_contract", "shielded_wallet", "compliant_privacy"}


def apply_c1(b, f, v: V11Inputs) -> None:
    mt = v.mixer_type
    if mt is None or mt not in MIXER_TYPES or not (f.mixer_direct or f.mixer_indirect):
        return
    idx = next((i for i, fl in enumerate(b.flags) if fl.factor_id in ("mixer_direct", "mixer_indirect")), None)
    if idx is None:
        return
    fl = b.flags[idx]
    direct = fl.factor_id == "mixer_direct"
    risk_link = bool(f.sanctions_direct_match or (f.sanctions_exposure_hops is not None and 1 <= f.sanctions_exposure_hops <= 3)
                     or f.confirmed_hack_exploit_wallet or f.stolen_funds_direct
                     or (f.stolen_funds_indirect_hops is not None and f.stolen_funds_indirect_hops >= 1)
                     or f.verified_scam_report or f.threat_actor_cluster or f.ransomware_link)
    Flag = type(fl)
    if mt in ("centralized", "nested"):
        return  # v1.0 values kept: direct +35, indirect +12
    if mt in ("decentralized_contract", "shielded_wallet"):
        if not direct:
            return  # report gives no indirect figure for these types; v1.0 indirect +12 kept
        pts = 35 if risk_link else 25
        why = ("rises to +35 because behavior also shows a hack, sanctions or scam link" if risk_link
               else "lower starting value for this mixer type; rises to +35 with a hack, sanctions or scam link")
        b.flags[idx] = Flag(fl.factor_id, fl.name + " (decentralized or shielded type)", pts,
                            f"Address used a {mt.replace('_', ' ')} mixer directly. {why}.", fl.evidence, "red")
        return
    if mt == "compliant_privacy":
        b.flags[idx] = Flag("mixer_compliant_privacy_tool", "Compliant privacy tool with screening", 0,
                            "Address used a compliant privacy tool with screening. Noted only.", fl.evidence, "note")


# ---------------------------------------------------------------- TW C2
def apply_c2(b, f, v: V11Inputs) -> bool:
    """Return True when the dormancy and legacy flags were turned into notes."""
    m = v.same_owner_migration
    if not m or not m.get("to_fresh_addresses_same_cluster"):
        return False
    second_signal = bool(m.get("exchange_exposure") or m.get("mixer_exposure") or m.get("risky_counterparty_exposure")
                         or f.mixer_direct or f.mixer_indirect or f.reactivated_split_to_exchanges
                         or any(fl.points > 0 and fl.factor_id not in ("legacy_coins", "dormant_reactivation")
                                for fl in b.flags)
                         or b.overrides)
    if second_signal:
        return False
    Flag = None
    changed = False
    for i, fl in enumerate(b.flags):
        if fl.factor_id in ("legacy_coins", "dormant_reactivation") and fl.points > 0:
            Flag = type(fl)
            b.flags[i] = Flag(fl.factor_id, fl.name, 0,
                              fl.explanation + " Noted only (0 points): the coins moved to fresh addresses of the same "
                              "owner cluster with no exchange, mixer or risky counterparty exposure, consistent with an "
                              "owner migration. Points return if a second signal appears.",
                              fl.evidence, "note")
            changed = True
    return changed


# ---------------------------------------------------------------- TW C3
ATTACKER_ROLES = {"attacker", "laundering"}
NON_ATTACKER_ROLES = {"victim", "recovery"}


def c3_suppresses_hack_override(v: V11Inputs) -> bool:
    role = (v.incident_label_role or "").strip().lower()
    return role in NON_ATTACKER_ROLES


def c3_note(b, v: V11Inputs) -> None:
    role = (v.incident_label_role or "").strip().lower()
    if role in NON_ATTACKER_ROLES:
        _note(b, "incident_role_" + role, f"Incident label role: {role}",
              f"This address is labeled as the {role} side of an incident, not the attacker. The 99 hack or exploit "
              "override is not applied to victim or recovery wallets.")


# ---------------------------------------------------------------- TW F1-E1
# Approved Monday Dec 21, 2026. EU transaction bans, including the country wide ban on
# crypto providers established in Kyrgyzstan, count as TW F1 Tier A. No new point values.
from datetime import date as _date

EU_TX_BAN = "eu_transaction_ban"
EU_JURISDICTION_TX_BAN = "eu_jurisdiction_transaction_ban"
EU_TX_BAN_EFFECTIVE = _date(2026, 12, 18)      # newly listed crypto and payment entities
# Jurisdictions covered by a country wide EU crypto transaction ban, with the date the ban applies from.
EU_JURISDICTION_BAN_EFFECTIVE = {"kyrgyzstan": _date(2027, 1, 7)}


def _parse_day(x) -> Optional[_date]:
    try:
        return _date.fromisoformat(str(x)[:10])
    except (TypeError, ValueError):
        return None


def _f1e1_after(e: dict, effective: _date) -> bool:
    """Timing gate. An explicit False always means before. A given flow_date must be on or after the effective date
    (and not contradict effective_date). Without a flow_date, flow_after_effective_date must be exactly True."""
    flag = e.get("flow_after_effective_date")
    if flag is False:
        return False
    if e.get("flow_date") is not None:
        d = _parse_day(e.get("flow_date"))
        if d is None or d < effective:
            return False
        ed = _parse_day(e.get("effective_date")) if e.get("effective_date") is not None else None
        if e.get("effective_date") is not None and (ed is None or d < ed):
            return False
        return True
    return flag is True


def _f1e1_resolve(b, e: dict):
    """Map a TW F1-E1 exposure onto the existing TW F1 tiers.

    Returns (entry, handled). handled True means the exposure was consumed here (noted only) and must be skipped.
    Entries without a "measure" key are returned unchanged, so existing TW F1 behavior is untouched.
    """
    measure = e.get("measure")
    if measure is None:
        return e, False
    measure = str(measure).strip().lower()
    tier = str(e.get("tier", "")).upper()
    venue = e.get("venue") or "a sanctions evasion venue"
    ev = _ev(e)
    e2 = dict(e)

    if measure == EU_TX_BAN:
        if e.get("listing_verified") is not True:
            if tier == "B":
                e2.pop("measure")
                _note(b, "tw_f1e1_eu_listing_unverified", "EU listing reported but not verified",
                      f"{venue} is reported under an EU transaction ban, but Label Keeper has not confirmed it on the "
                      "official EU listing annex. Scored under its existing tier only.", ev)
                return e2, False
            _note(b, "tw_f1e1_eu_listing_unverified", "EU listing reported but not verified",
                  f"{venue} is reported under an EU transaction ban, but Label Keeper has not confirmed it on the "
                  "official EU listing annex. Noted only; not Tier A.", ev)
            return e2, True
        eff = EU_TX_BAN_EFFECTIVE
        label = "EU transaction ban"
    elif measure == EU_JURISDICTION_TX_BAN:
        jur = str(e.get("established_jurisdiction") or "").strip().lower()
        eff = EU_JURISDICTION_BAN_EFFECTIVE.get(jur)
        if eff is None:
            _note(b, "tw_f1e1_jurisdiction_not_covered", "Jurisdiction ban not established for this provider",
                  f"{venue}: no verified establishment in a jurisdiction covered by a country wide EU crypto "
                  "transaction ban. A user location is not enough. Noted only.", ev)
            return e2, True
        if e.get("established_jurisdiction_verified") is not True:
            _note(b, "tw_f1e1_jurisdiction_unverified", "Establishment jurisdiction not verified",
                  f"{venue} is said to be established in {e.get('established_jurisdiction')}, but the establishment "
                  "jurisdiction label is not verified. Noted only; not Tier A.", ev)
            return e2, True
        label = f"country wide EU transaction ban on crypto providers established in {e.get('established_jurisdiction')}"
    else:
        if tier == "B":
            e2.pop("measure")
            return e2, False
        _note(b, "tw_f1e1_unknown_measure", "Unknown venue measure", f"{venue}: unrecognized measure type. Noted only.", ev)
        return e2, True

    e2["tier"] = "A"
    e2["effective_date"] = eff.isoformat()
    e2["flow_after_effective_date"] = _f1e1_after(e, eff)
    e2["_f1e1_label"] = label
    return e2, False


# ---------------------------------------------------------------- TW F1
def _f1_indirect_points(hops: int, share: Optional[float]) -> int:
    base = {1: 15, 2: 12, 3: 10}.get(hops, 10)
    return _share_scaled(base, 10, share)


def apply_f1(b, f, v: V11Inputs) -> None:
    best = None  # (points, fid, name, explanation, evidence)
    for e in v.tw_f1_venue_exposures or []:
        if isinstance(e, dict) and e.get("measure") is not None:
            e, handled = _f1e1_resolve(b, e)
            if handled:
                continue
        tier = str(e.get("tier", "")).upper()
        hops = e.get("hops", 0) or 0
        venue = e.get("venue") or "a sanctions evasion venue"
        ev = _ev(e)
        desc = (f"a venue under an {e['_f1e1_label']}" if e.get("_f1e1_label")
                else "an institution under a government order or designation")
        if tier == "A":
            if e.get("flow_after_effective_date") is not True:
                _note(b, "tw_f1_before_effective_date", "Venue exposure before the order effective date",
                      f"Funds touched {venue}, {desc}, but only before "
                      f"the effective date{(' (' + str(e.get('effective_date')) + ')') if e.get('effective_date') else ''}. "
                      "Noted only.", ev)
                continue
            if hops == 0:
                cand = (30, "tw_f1_venue_tier_a_direct", "Direct exposure to a venue under a government order or designation",
                        f"Funds came directly from {venue}, {desc}, after "
                        "its effective date. No floor; a venue match is not a sanctions list match.")
            elif 1 <= hops <= 3:
                if e.get("venue_is_large_mainstream_service") and (e.get("share_of_funds") is None
                                                                   or e.get("share_of_funds") <= LARGE_SERVICE_MIN_SHARE):
                    _note(b, "tw_f1_large_service_small_share", "Indirect venue exposure through a large mainstream service",
                          f"Indirect exposure to {venue} runs through a large mainstream service and the share of funds is "
                          "not above 20 percent or is unknown. Noted only.", ev)
                    continue
                pts = _f1_indirect_points(hops, e.get("share_of_funds"))
                cand = (pts, "tw_f1_venue_tier_a_indirect", "Indirect exposure to a venue under a government order or designation",
                        f"Funds connect to {venue}, {desc}, {hops} hop(s) "
                        "away, after its effective date. Scaled by hop count and share of funds.")
            else:
                continue
        elif tier == "B":
            if e.get("second_source_confirmed"):
                _note(b, "tw_f1_tier_b_second_source", "Vendor assessed evasion node, second source noted",
                      f"{venue} was assessed by one vendor and a second source is recorded. Scored as a +10 lead; "
                      "escalation beyond a lead needs a decision from an SDIF reviewer.", ev)
            cand = (10, "tw_f1_venue_tier_b_lead", "Vendor assessed sanctions evasion node (lead)",
                    f"Funds touch {venue}, which a single vendor assesses as a likely sanctions evasion node. "
                    "Lead only until a second source confirms; never reaches High alone.")
        else:
            continue
        if best is None or cand[0] > best[0]:
            best = cand + (ev,)
    if best is None:
        return
    pts, fid, name, expl, ev = best
    # No stacking with the v1.0 sanctions exposure factor: keep the higher of the two.
    idx = next((i for i, fl in enumerate(b.flags) if fl.factor_id == "sanctions_exposure"), None)
    if idx is not None:
        sfl = b.flags[idx]
        Flag = type(sfl)
        if sfl.points >= pts:
            b.flags.append(Flag(fid, name, 0, expl + f" Not added: the sanctions exposure factor (+{sfl.points}) is "
                                "equal or higher, and the two do not stack.", ev, "note"))
            return
        b.flags[idx] = Flag(sfl.factor_id, sfl.name, 0, sfl.explanation + f" Not added: the venue exposure factor "
                            f"(+{pts}) is higher, and the two do not stack.", sfl.evidence, "note")
    b.add(fid, name, pts, expl)
    b.flags[-1] = type(b.flags[-1])(fid, name, pts, expl, ev, "red")


# ---------------------------------------------------------------- TW F2
def apply_f2(b, f, v: V11Inputs) -> None:
    s = v.tw_f2_conversion_sprint
    if not s:
        return
    usd = s.get("freezable_stablecoin_usd") or 0
    mins = s.get("minutes_to_convert")
    if usd < TW_F2_MIN_USD or mins is None or mins > TW_F2_MAX_MINUTES:
        return
    ev = _ev(s)
    if s.get("whitehat_or_returned_funds"):
        _note(b, "tw_f2_conversion_sprint", "Rapid stablecoin conversion (whitehat or returned funds)",
              "Rapid conversion of freezable stablecoins, but the funds are whitehat recovery or returned funds. "
              "Excluded.", ev)
        return
    hops = s.get("incident_hops")
    desc = (f"Converted about {usd:,.0f} USD of freezable stablecoins into assets with no issuer freeze function "
            f"within {mins:g} minutes")
    if hops is None or hops > TW_F2_MAX_INCIDENT_HOPS:
        _note(b, "tw_f2_conversion_sprint", "Rapid stablecoin conversion without incident link",
              desc + ", but there is no link within 3 hops to a confirmed hack, exploit or freeze. Noted only.", ev)
        return
    inc = s.get("incident") or "a confirmed hack, exploit or freeze"
    pts, name = 20, "Rapid conversion of freezable stablecoins near an incident"
    expl = desc + f", {hops} hop(s) from {inc}."
    if f.arbitrage_or_liquidation_bot:
        idx = next((i for i, fl in enumerate(b.flags) if fl.factor_id == "mev_arbitrage_liquidation"), None)
        if idx is not None:
            afl = b.flags[idx]
            b.flags[idx] = type(afl)(afl.factor_id, afl.name, 0, afl.explanation + " Not added: the conversion sprint "
                                     "factor (+20) is higher, and the two are not double counted.", afl.evidence, "note")
    b.add("tw_f2_conversion_sprint", name, pts, expl)
    b.flags[-1] = type(b.flags[-1])("tw_f2_conversion_sprint", name, pts, expl, ev, "red")


# ---------------------------------------------------------------- TW F3
def apply_f3(b, f, v: V11Inputs) -> None:
    r = v.tw_f3_recycling
    if not r:
        return
    qualifies = ((r.get("cluster_size") or 0) >= TW_F3_MIN_CLUSTER and r.get("min_activation_transfers")
                 and r.get("forwarded_within_24h") and (r.get("return_cases") or 0) >= TW_F3_MIN_RETURNS)
    if not qualifies:
        return
    ev = _ev(r)
    if r.get("excluded_label_addresses_removed") is not True:
        _note(b, "tw_f3_programmatic_recycling", "Programmatic recycling pattern, exclusions not confirmed",
              "Recycling pattern present, but addresses labeled Energy Rental, address poisoning or dusting have not "
              "been confirmed removed. Noted only.", ev)
        return
    if r.get("exchange_batch_or_payment_processor"):
        _note(b, "tw_f3_programmatic_recycling", "Programmatic recycling pattern, exchange batch or processor",
              "Recycling pattern matches exchange batch payouts or a payment processor. Excluded.", ev)
        return
    expl = (f"Cluster of {r.get('cluster_size')} addresses, each first receiving a minimum activation style transfer, "
            f"then main funds, then forwarding within 24 hours, with {r.get('return_cases')} returns to earlier "
            "addresses. Lead until Label Keeper confirms benign explanations such as account activation or resource "
            "rental do not apply.")
    b.add("tw_f3_programmatic_recycling", "Programmatic recycling through dust activated wallets", 15, expl)
    b.flags[-1] = type(b.flags[-1])("tw_f3_programmatic_recycling", "Programmatic recycling through dust activated wallets",
                                    15, expl, ev, "red")


# ---------------------------------------------------------------- TW F4
def _label_ok(e: dict) -> bool:
    return bool(e.get("label_verified")) and str(e.get("label_confidence", "")).lower() in ("medium", "high") \
        and e.get("reverified_after_migration", True) is not False


def apply_f4(b, f, v: V11Inputs) -> None:
    best = None
    for e in v.tw_f4_nested_laundering or []:
        kind = e.get("exposure")
        ev = _ev(e)
        label = e.get("label") or "a nested laundering service"
        if kind not in ("direct_vendor", "indirect_vendor", "marketplace"):
            continue
        if not _label_ok(e):
            _note(b, "tw_f4_label_not_qualified", "Nested laundering label not qualified",
                  f"A label links this address to {label}, but it is not from a verified source with Medium or higher "
                  "confidence, or it was not re verified after a migration. Noted only.", ev)
            continue
        if kind == "direct_vendor":
            cand = (30, "tw_f4_nested_vendor_direct", "Direct exposure to an attributed laundering vendor",
                    f"Direct exposure to {label}, an attributed laundering vendor or nested laundering payout cluster.")
        elif kind == "indirect_vendor":
            pts = 12  # stated value; the report gives no scale steps for hops or share, so +12 is kept
            cand = (pts, "tw_f4_nested_vendor_indirect", "Indirect exposure to an attributed laundering vendor",
                    f"Indirect exposure to {label}, an attributed laundering vendor.")
        else:
            cand = (10, "tw_f4_guarantee_marketplace", "Exposure to a guarantee marketplace",
                    f"Exposure to {label}, a guarantee marketplace that aggregates vendors but does not control the "
                    "underlying activity.")
        if best is None or cand[0] > best[0]:
            best = cand + (ev,)
    if best is None:
        return
    pts, fid, name, expl, ev = best
    b.add(fid, name, pts, expl)
    b.flags[-1] = type(b.flags[-1])(fid, name, pts, expl, ev, "red")


def f4_high_guard(b, f, v: V11Inputs) -> Optional[int]:
    """F4 cannot take an address to High without a second signal. Returns a cap or None."""
    f4 = [fl for fl in b.flags if fl.factor_id.startswith("tw_f4_") and fl.points > 0]
    if not f4:
        return None
    second = any(fl.factor_id in SECOND_SIGNAL_IDS and (fl.points > 0 or fl.factor_id == "pass_through") for fl in b.flags) \
        or any(e.get("fragmentation_or_consolidation") for e in (v.tw_f4_nested_laundering or []))
    if second:
        return None
    without = NEUTRAL(b) - sum(fl.points for fl in f4)
    if without >= HIGH_BAND_MIN:
        return None  # already High without F4
    return BELOW_HIGH


def NEUTRAL(b) -> int:
    red = sum(fl.points for fl in b.flags if fl.points > 0)
    green = -sum(fl.points for fl in b.flags if fl.points < 0)
    return 25 + red - green


# ---------------------------------------------------------------- TW F5
def f5_sources_ok(d: dict) -> bool:
    return bool(d.get("verified_named_source")) and bool(d.get("corroborating_source")) and bool(d.get("issuer_attribution"))


def apply_f5_address(b, f, v: V11Inputs) -> None:
    s = v.tw_f5_freeze_resistant_stablecoin
    if not s:
        return
    share = s.get("volume_share") or 0
    if share < TW_F5_MIN_SHARE:
        return
    ev = _ev(s)
    tok = s.get("token") or "a freeze resistant stablecoin"
    if not TW_F5_ACTIVE:
        _note(b, "tw_f5_freeze_resistant_stablecoin", "Freeze resistant stablecoin exposure (factor dormant)",
              f"About {round(share * 100)} percent of volume involves {tok}. TW F5 is dormant until a verified named "
              "source label exists. Noted only.", ev)
        return
    if not f5_sources_ok(s):
        _note(b, "tw_f5_freeze_resistant_stablecoin", "Freeze resistant stablecoin exposure, source not verified",
              f"About {round(share * 100)} percent of volume involves {tok}, but there is no verified named regulator or "
              "vendor attribution with a corroborating source. Noted only.", ev)
        return
    expl = (f"About {round(share * 100)} percent of volume involves {tok}, which a regulator or recognised vendor "
            "attributes to an issuer linked to criminal networks and describes as designed to resist freezing.")
    b.add("tw_f5_freeze_resistant_stablecoin", "Freeze resistant stablecoin tied to criminal networks", 15, expl)
    b.flags[-1] = type(b.flags[-1])("tw_f5_freeze_resistant_stablecoin", "Freeze resistant stablecoin tied to criminal networks",
                                    15, expl, ev, "red")


def apply_f5_token(b, v: V11Inputs) -> None:
    if not v.freeze_resistant_criminal_stablecoin:
        return
    ok = v.freeze_resistant_verified_named_source and v.freeze_resistant_corroborating_source
    if not TW_F5_ACTIVE or not ok:
        _note(b, "tw_f5_freeze_resistant_token", "Freeze resistant stablecoin token (factor dormant or unverified)",
              "Token is reported as a freeze resistant stablecoin tied to an issuer linked to criminal networks, but "
              "TW F5 is dormant or lacks a verified named source with corroboration. Noted only.")
        return
    idx = next((i for i, fl in enumerate(b.flags) if fl.factor_id == "regulated_issuer"), None)
    if idx is not None:
        rfl = b.flags[idx]
        b.flags[idx] = type(rfl)(rfl.factor_id, rfl.name, 0, rfl.explanation + " Removed: the token is attributed as a "
                                 "freeze resistant stablecoin tied to criminal networks.", rfl.evidence, "note")
    b.add("tw_f5_freeze_resistant_token", "Freeze resistant stablecoin tied to criminal networks", 25,
          "Token is attributed by a regulator or recognised vendor to an issuer linked to criminal networks and "
          "described as designed to resist freezing or seizure.")


# ---------------------------------------------------------------- TW F6
def apply_f6(b, f, v: V11Inputs) -> None:
    p = v.tw_f6_token_pool_transfer
    if not p or not p.get("sold_new_token_into_pool"):
        return
    age = p.get("token_age_days")
    if age is None or age > TW_F6_MAX_TOKEN_AGE_DAYS:
        return
    ev = _ev(p)
    if p.get("large_mainstream_pool"):
        _note(b, "tw_f6_token_pool_transfer", "Token pool transfer in a large mainstream pool",
              "Large mainstream pools are out of scope. Noted only.", ev)
        return
    ind = p.get("independent_lp_share")
    if ind is not None and ind > 0.5:
        _note(b, "tw_f6_token_pool_transfer", "Token pool with independent liquidity providers",
              "Independent liquidity providers hold over half of the pool. Excluded.", ev)
        return
    hops = p.get("funder_risk_hops")
    share = p.get("pool_paying_side_risk_linked_share") or 0
    risk = (hops is not None and hops <= TW_F6_MAX_FUNDER_HOPS and share >= TW_F6_MIN_RISK_LINKED_SHARE
            and p.get("funder_risk_link_verified"))
    if hops is not None and hops <= TW_F6_MAX_FUNDER_HOPS and share >= TW_F6_MIN_RISK_LINKED_SHARE and not risk:
        pts, fid = 10, "tw_f6_token_pool_lead"
        name = "Value moved through a self created token and liquidity pool (lead)"
        expl = ("Sold a newly created token into a pool whose funders carry a risk link that is not verified. "
                "Lead only; never reaches High alone.")
    elif risk:
        pts, fid = 25, "tw_f6_token_pool_risk_linked"
        name = "Value moved through a self created token and liquidity pool funded by risk linked wallets"
        expl = (f"Sold a {age} day old token into a liquidity pool whose paying side was {round(share * 100)} percent "
                f"funded by wallets within {hops} hop(s) of stolen funds, a hack label, or a sanctioned or threat "
                "actor cluster.")
    else:
        pts, fid = 10, "tw_f6_token_pool_lead"
        name = "Value moved through a self created token and liquidity pool (lead)"
        expl = ("Sold a newly created token into a pool funded by fresh wallets, with no risk label on the funders yet. "
                "Lead only; never reaches High alone.")
    # Take the higher of F6 and v1.0 indirect stolen funds; do not stack.
    idx = next((i for i, fl in enumerate(b.flags) if fl.factor_id == "stolen_funds_indirect"), None)
    if idx is not None:
        sfl = b.flags[idx]
        Flag = type(sfl)
        if sfl.points >= pts:
            b.flags.append(Flag(fid, name, 0, expl + f" Not added: indirect stolen funds (+{sfl.points}) is equal or "
                                "higher, and the two do not stack.", ev, "note"))
            return
        b.flags[idx] = Flag(sfl.factor_id, sfl.name, 0, sfl.explanation + f" Not added: the token pool factor (+{pts}) "
                            "is higher, and the two do not stack.", sfl.evidence, "note")
    b.add(fid, name, pts, expl)
    b.flags[-1] = type(b.flags[-1])(fid, name, pts, expl, ev, "red")


LEAD_ONLY_IDS = {"tw_f1_venue_tier_b_lead", "tw_f6_token_pool_lead"}


def lead_guard(b) -> Optional[int]:
    """Lead tiers (+10) never reach High alone: if the score without them is below High, cap at 66."""
    leads = [fl for fl in b.flags if fl.factor_id in LEAD_ONLY_IDS and fl.points > 0]
    if not leads or b.overrides:
        return None
    without = NEUTRAL(b) - sum(fl.points for fl in leads)
    if without >= HIGH_BAND_MIN:
        return None
    return BELOW_HIGH
