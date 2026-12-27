"""SDIF Risk Screen deterministic scoring engine, factor list v1.1 (v1.0 plus approved Threat Watcher items).

Pure functions: features in, flags and score out. No I/O, no network, no randomness.

Score = min(99, max(0, 25 + red points - green points)), then override floors apply.
Bands: Low 0 to 33, Medium 34 to 66, High 67 to 99.
"""
from __future__ import annotations

from dataclasses import dataclass, field, asdict, replace
from typing import Dict, List, Optional

from . import factors_v11 as v11

FACTOR_VERSION = "v1.1"  # active version; pass factor_version="v1.0" to score() to reproduce v1.0
NEUTRAL_START = 25
SCORE_MIN = 0
SCORE_MAX = 99


@dataclass(frozen=True)
class Flag:
    factor_id: str
    name: str
    points: int
    explanation: str
    evidence: List[str] = field(default_factory=list)
    kind: str = "red"  # red, green, note

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass(frozen=True)
class Override:
    factor_id: str
    name: str
    floor: int
    explanation: str
    evidence: List[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass(frozen=True)
class ScoreResult:
    subject_type: str
    score: int
    band: str
    confidence: str
    raw_score: int
    red_points: int
    green_points: int
    flags: List[Flag]
    overrides: List[Override]
    attribution_signals: List[dict]
    notes: List[str]
    provenance_trace_required: bool
    analyst_review_recommended: bool
    factor_version: str = FACTOR_VERSION
    # Decision 3 (Gap 6), Dec 25, 2026. Defaults keep every earlier result unchanged.
    sanctions_flag: bool = False
    human_review_required: bool = False
    conflicting_labels: Optional[dict] = None
    threat_actor_status: Optional[str] = None

    def to_dict(self) -> dict:
        return asdict(self)


def band_for(score: int) -> str:
    if score <= 33:
        return "Low"
    if score <= 66:
        return "Medium"
    return "High"


def confidence_for(history_coverage: Optional[float]) -> str:
    """Confidence reflects how much of the subject's history the data covers."""
    if history_coverage is None:
        return "Low"
    if history_coverage >= 0.9:
        return "High"
    if history_coverage >= 0.6:
        return "Medium"
    return "Low"


def _clamp(x: int) -> int:
    return min(SCORE_MAX, max(SCORE_MIN, x))


@dataclass
class AddressFeatures:
    # Crime and sanctions
    sanctions_direct_match: bool = False
    sanctions_exposure_hops: Optional[int] = None
    threat_actor_cluster: Optional[str] = None
    confirmed_hack_exploit_wallet: bool = False
    stolen_funds_direct: bool = False
    stolen_funds_indirect_hops: Optional[int] = None
    darknet_direct: bool = False
    darknet_indirect: bool = False
    ransomware_link: bool = False
    verified_scam_report: bool = False
    stablecoin_frozen: bool = False
    law_enforcement_seizure_exposure: bool = False
    # Hiding funds
    mixer_direct: bool = False
    mixer_indirect: bool = False
    coinjoin: bool = False
    privacy_coin_swaps: bool = False
    bridge_chain_hops_24h: int = 0
    peel_chain: bool = False
    # Counterparties
    funded_only_by_regulated_custodian: bool = False
    regulated_exchange_inflow_share: float = 0.0
    institutional_multisig: bool = False
    no_kyc_exchange_share: float = 0.0
    gambling_exposure: bool = False
    unlicensed_p2p_exposure: bool = False
    # Behavior
    history_days: int = 0
    pass_through: bool = False
    address_age_days: Optional[int] = None
    tx_count: int = 0
    sandwich_or_frontrunning: bool = False
    arbitrage_or_liquidation_bot: bool = False
    sends_address_poisoning: bool = False
    received_address_poisoning: bool = False
    # Dormancy and legacy coins
    first_received_year: Optional[int] = None
    reactivated_after_dormant_years: float = 0.0
    reactivated_split_to_exchanges: bool = False
    # Memecoins and Solana
    tokens_deployed_30d: int = 0
    confirmed_rugs: int = 0
    bundled_launch_buys: bool = False
    wash_trading_linked: bool = False
    sniping_launches: bool = False
    memecoin_perp_trader: str = "none"  # none, active, heavy
    # Coverage, attribution, evidence
    history_coverage: Optional[float] = None
    attribution_signals: List[dict] = field(default_factory=list)
    evidence: Dict[str, List[str]] = field(default_factory=dict)

    @classmethod
    def from_dict(cls, d: dict) -> "AddressFeatures":
        unknown = sorted(set(d) - set(cls.__dataclass_fields__))
        if unknown:
            raise ValueError("Unknown address features: " + ", ".join(unknown))
        return cls(**d)


def sanctions_exposure_points(hops: int) -> int:
    """+15 to +30 scaled by hop count: 1 hop 30, 2 hops 22, 3 hops 15."""
    return {1: 30, 2: 22, 3: 15}[hops]


def stolen_indirect_points(hops: int) -> int:
    """+10 to +15: 1 hop 15, 2 or more hops 10."""
    return 15 if hops <= 1 else 10


def rug_points(rugs: int) -> int:
    """+35 per confirmed rug, max +70."""
    return min(70, 35 * rugs)


class _Builder:
    def __init__(self, evidence: Dict[str, List[str]]):
        self.evidence = evidence or {}
        self.flags: List[Flag] = []
        self.overrides: List[Override] = []
        self.notes: List[str] = []

    def ev(self, fid: str) -> List[str]:
        return list(self.evidence.get(fid, []))

    def add(self, fid, name, points, explanation, kind=None):
        if kind is None:
            kind = "red" if points > 0 else ("green" if points < 0 else "note")
        self.flags.append(Flag(fid, name, points, explanation, self.ev(fid), kind))

    def override(self, fid, name, floor, explanation):
        self.overrides.append(Override(fid, name, floor, explanation, self.ev(fid)))

    def finish(self, subject_type, coverage, attribution, provenance, cap=None) -> ScoreResult:
        red = sum(f.points for f in self.flags if f.points > 0)
        green = -sum(f.points for f in self.flags if f.points < 0)
        raw = NEUTRAL_START + red - green
        score = _clamp(raw)
        if cap is not None and not self.overrides and score > cap:
            score = cap
            self.notes.append(f"Score capped at {cap}: a lead only tier or a guarded factor cannot reach High on its own.")
        if self.overrides:
            score = _clamp(max(score, max(o.floor for o in self.overrides)))
        band = band_for(score)
        attrs = [dict(a, points=0) for a in (attribution or [])]
        return ScoreResult(
            subject_type=subject_type, score=score, band=band,
            confidence=confidence_for(coverage), raw_score=raw,
            red_points=red, green_points=green, flags=self.flags,
            overrides=self.overrides, attribution_signals=attrs, notes=self.notes,
            provenance_trace_required=provenance,
            analyst_review_recommended=(band == "High"),
        )


def score_address(f, v=None) -> ScoreResult:
    if isinstance(f, dict):
        f = AddressFeatures.from_dict(f)
    b = _Builder(f.evidence)

    # Crime and sanctions
    if f.sanctions_direct_match:
        b.override("sanctions_direct_match", "Direct sanctions list match", 99,
                   "Address appears on an OFAC, EU or UN sanctions list.")
    if f.sanctions_exposure_hops is not None and 1 <= f.sanctions_exposure_hops <= 3:
        b.add("sanctions_exposure", "Sanctions exposure within 1 to 3 hops",
              sanctions_exposure_points(f.sanctions_exposure_hops),
              f"Funds connect to a sanctioned address {f.sanctions_exposure_hops} hop(s) away.")
    if f.threat_actor_cluster:
        b.add("threat_actor_cluster", "Known threat actor cluster link", 45,
              f"Address links to the {f.threat_actor_cluster} threat actor cluster.")
        b.override("threat_actor_cluster", "Known threat actor cluster link", 80,
                   f"Link to {f.threat_actor_cluster} sets a floor of 80.")
    if f.confirmed_hack_exploit_wallet and not (v is not None and v11.on("TW C3") and v11.c3_suppresses_hack_override(v)):
        b.override("confirmed_hack_exploit_wallet", "Confirmed hack or exploit wallet", 99,
                   "Address is a confirmed hack or exploit wallet.")
    if f.stolen_funds_direct:
        b.add("stolen_funds_direct", "Received reported stolen or hacked funds, direct", 40,
              "Address received funds directly from a reported hack or theft.")
    elif f.stolen_funds_indirect_hops is not None and f.stolen_funds_indirect_hops >= 1:
        b.add("stolen_funds_indirect", "Received reported stolen or hacked funds, indirect",
              stolen_indirect_points(f.stolen_funds_indirect_hops),
              f"Stolen funds reached this address through {f.stolen_funds_indirect_hops} hop(s).")
    if f.darknet_direct:
        b.add("darknet_direct", "Darknet market exposure, direct", 35,
              "Address transacted directly with a darknet market such as Silk Road or Hydra.")
    elif f.darknet_indirect:
        b.add("darknet_indirect", "Darknet market exposure, indirect", 10,
              "Funds connect to a darknet market through intermediate addresses.")
    if f.ransomware_link:
        b.override("ransomware_link", "Ransomware wallet link", 99, "Address is linked to a ransomware wallet.")
    if f.verified_scam_report:
        b.add("verified_scam_report", "Verified scam or fraud report", 30,
              "A verified scam or fraud report is tied to this address.")
    if f.stablecoin_frozen:
        b.add("stablecoin_frozen", "Frozen or blacklisted by a stablecoin issuer", 40,
              "A stablecoin issuer has frozen or blacklisted this address.")
        b.override("stablecoin_frozen", "Frozen or blacklisted by a stablecoin issuer", 70,
                   "Issuer freeze sets a floor of 70.")
    if f.law_enforcement_seizure_exposure:
        b.add("law_enforcement_seizure_exposure", "Law enforcement seizure exposure", 20,
              "Funds connect to a law enforcement seizure.")

    # Hiding funds
    if f.mixer_direct:
        b.add("mixer_direct", "Mixer use, direct", 35, "Address sent or received funds directly through a mixer.")
    elif f.mixer_indirect:
        b.add("mixer_indirect", "Mixer exposure, indirect", 12, "Funds connect to a mixer through intermediate addresses.")
    if f.coinjoin:
        b.add("coinjoin", "CoinJoin participation", 15, "Address took part in CoinJoin transactions.")
    if f.privacy_coin_swaps:
        b.add("privacy_coin_swaps", "Privacy coin swaps through instant exchanges", 20,
              "Funds swapped into or out of privacy coins such as XMR through instant exchanges.")
    if f.bridge_chain_hops_24h >= 3:
        b.add("bridge_hops_24h", "Three or more chain hops through bridges within 24 hours", 15,
              f"Funds crossed {f.bridge_chain_hops_24h} chains through bridges within 24 hours.")
    if f.peel_chain:
        b.add("peel_chain", "Peel chain pattern", 15, "Funds move in a peel chain pattern.")

    # Counterparties. The two regulated funding greens are exclusive; the stronger one wins.
    if f.funded_only_by_regulated_custodian:
        b.add("funded_only_regulated", "Funded only by regulated exchange or qualified custodian", -20,
              "All funding came from regulated exchange or qualified custodian withdrawals, with few transactions.")
    elif f.regulated_exchange_inflow_share > 0.5:
        b.add("majority_regulated_inflow", "Majority of inflow from regulated exchanges", -15,
              f"{round(f.regulated_exchange_inflow_share * 100)}% of inflow came from regulated exchanges.")
    if f.institutional_multisig:
        b.add("institutional_multisig", "Institutional multisig or known custody setup", -10,
              "Address is an institutional multisig or known custody setup.")
    if f.no_kyc_exchange_share > 0.20:
        b.add("no_kyc_exchange", "No KYC exchange exposure above 20% of volume", 15,
              f"{round(f.no_kyc_exchange_share * 100)}% of volume touched no KYC exchanges.")
    if f.gambling_exposure:
        b.add("gambling_exposure", "Gambling exposure", 10, "Address transacted with gambling services.")
    if f.unlicensed_p2p_exposure:
        b.add("unlicensed_p2p", "Unlicensed P2P exposure", 10, "Address transacted with unlicensed P2P services.")

    # Behavior
    if f.pass_through:
        b.add("pass_through", "Pass through pattern", 15,
              "Outflow is 95% or more of inflow with a low balance and high velocity. "
              "This alone is not proof of MEV; it can be a market maker or airdrop farmer.")
    if f.address_age_days is not None and f.address_age_days < 30 and f.tx_count > 500:
        b.add("new_high_activity", "New address with over 500 transactions", 10,
              f"Address is {f.address_age_days} days old with {f.tx_count} transactions.")
    if f.sandwich_or_frontrunning:
        b.add("mev_sandwich_frontrun", "Sandwich attacks or front running", 35,
              "Address runs sandwich attacks or front running, which ESMA names as possible market abuse.")
    if f.arbitrage_or_liquidation_bot:
        b.add("mev_arbitrage_liquidation", "Arbitrage or liquidation bot pattern", 8,
              "Address behaves like an arbitrage or liquidation bot.")
    if f.sends_address_poisoning:
        b.add("address_poisoning_sender", "Sends address poisoning transactions", 40,
              "Address sends address poisoning transactions (the poisoner).")
    if f.received_address_poisoning:
        b.add("address_poisoning_victim", "Received dust or poisoning transactions", 0,
              "Address received dust or poisoning transactions. Noted only; the victim is never penalized.",
              kind="note")

    # Dormancy and legacy coins
    provenance = False
    if f.first_received_year is not None and 2009 <= f.first_received_year <= 2013:
        provenance = True
        b.add("legacy_coins", "Coins first received 2009 to 2013", 10,
              f"Coins first received in {f.first_received_year}. Full provenance trace required; "
              "Satoshi era coins score Medium with a trace, not automatic High.")
        b.notes.append("Full provenance trace triggered by 2009 to 2013 coins.")
    if f.reactivated_after_dormant_years >= 5:
        b.add("dormant_reactivation", "Reactivated after 5 or more years dormant", 10,
              f"Address reactivated after {f.reactivated_after_dormant_years:g} years dormant.")
    if f.reactivated_split_to_exchanges:
        b.add("reactivated_split", "Reactivated coins split quickly and sent to exchanges", 10,
              "Reactivated coins were split across new addresses and sent to exchanges.")

    # Memecoins and Solana
    if f.tokens_deployed_30d > 20:
        b.add("serial_deployer_20plus", "Deployed more than 20 tokens in 30 days", 25,
              f"Deployed {f.tokens_deployed_30d} tokens in 30 days.")
    elif 5 <= f.tokens_deployed_30d <= 20:
        b.add("serial_deployer_5_20", "Deployed 5 to 20 tokens in 30 days", 15,
              f"Deployed {f.tokens_deployed_30d} tokens in 30 days.")
    if f.confirmed_rugs > 0:
        b.add("confirmed_rug", "Confirmed rug pattern", rug_points(f.confirmed_rugs),
              f"{f.confirmed_rugs} confirmed rug(s): launch, early volume spike, then deployer or linked "
              "wallets sold over 50% of supply. +35 each, max +70.")
    if f.bundled_launch_buys:
        b.add("bundled_launch", "Bundled buys at launch from linked funding wallets", 20,
              "Linked funding wallets bought in the same launch bundle.")
    if f.wash_trading_linked:
        b.add("wash_trading", "Wash trading between linked wallets", 20, "Linked wallets traded with each other.")
    if f.sniping_launches:
        b.add("sniping", "Sniping new launches", 10, "Address snipes new token launches.")
    if f.memecoin_perp_trader in ("active", "heavy"):
        b.add("memecoin_perp_trader", "Heavy memecoin or perp DEX trading as a trader",
              5 if f.memecoin_perp_trader == "heavy" else 0,
              "Trader activity on memecoins or perp DEXs such as Hyperliquid. Noted only.", kind="note")

    cap = None
    if v is not None:
        if v11.on("TW C1"):
            v11.apply_c1(b, f, v)
        if f.confirmed_hack_exploit_wallet and v11.on("TW C3"):
            v11.c3_note(b, v)
        if v11.on("TW F1"):
            v11.apply_f1(b, f, v)
        if v11.on("TW F2"):
            v11.apply_f2(b, f, v)
        if v11.on("TW F3"):
            v11.apply_f3(b, f, v)
        if v11.on("TW F4"):
            v11.apply_f4(b, f, v)
        if v11.on("TW F5"):
            v11.apply_f5_address(b, f, v)
        if v11.on("TW F6"):
            v11.apply_f6(b, f, v)
        if v11.on("TW C2"):
            v11.apply_c2(b, f, v)
        caps = [c for c in (v11.lead_guard(b), v11.f4_high_guard(b, f, v) if v11.on("TW F4") else None) if c is not None]
        cap = min(caps) if caps else None

    # Long clean history green applies only when no red flag or override exists
    has_red = any(fl.points > 0 for fl in b.flags) or bool(b.overrides)
    if f.history_days > 730 and not has_red:
        b.add("long_clean_history", "Long consistent history with no red flags", -10,
              f"{f.history_days} days of consistent history with no red flags.")

    return b.finish("address", f.history_coverage, f.attribution_signals, provenance, cap)


@dataclass
class TokenFeatures:
    honeypot_sell_fails: bool = False
    sanctions_direct_match: bool = False
    deployer_rug_history: bool = False
    mint_authority: Optional[str] = None       # active, renounced
    freeze_authority_active: bool = False
    upgradeable: Optional[str] = None          # single_wallet, timelock_or_multisig
    blacklist_function: bool = False
    owner_mutable_transfer_tax: bool = False
    source_verified: Optional[bool] = None
    audit: Optional[str] = None                # none, recognized_clean
    top10_clustered_share: Optional[float] = None
    deployer_linked_share: Optional[float] = None
    liquidity_lock: Optional[str] = None       # unlocked, locked_under_6m, burned_or_locked_over_12m
    liquidity_usd: Optional[float] = None
    token_age_days: Optional[int] = None
    regulated_issuer_with_attestations: bool = False
    history_coverage: Optional[float] = None
    attribution_signals: List[dict] = field(default_factory=list)
    evidence: Dict[str, List[str]] = field(default_factory=dict)

    @classmethod
    def from_dict(cls, d: dict) -> "TokenFeatures":
        unknown = sorted(set(d) - set(cls.__dataclass_fields__))
        if unknown:
            raise ValueError("Unknown token features: " + ", ".join(unknown))
        return cls(**d)


def score_token(f, v=None) -> ScoreResult:
    if isinstance(f, dict):
        f = TokenFeatures.from_dict(f)
    b = _Builder(f.evidence)
    if f.honeypot_sell_fails:
        b.override("honeypot", "Honeypot: sells fail in simulation", 99, "Sell transactions fail in simulation.")
    if f.sanctions_direct_match:
        b.override("sanctions_direct_match", "Direct sanctions list match", 99,
                   "Contract address appears on an OFAC, EU or UN sanctions list.")
    if f.deployer_rug_history:
        b.add("deployer_rug_history", "Deployer has a confirmed rug history", 35, "The deployer has rugged before.")
    if f.mint_authority == "active":
        b.add("mint_active", "Mint authority active", 20, "New supply can still be minted.")
    elif f.mint_authority == "renounced":
        b.add("mint_renounced", "Mint authority renounced", -5, "Mint authority has been renounced.")
    if f.freeze_authority_active:
        b.add("freeze_active", "Freeze authority active", 15, "Holder balances can be frozen.")
    if f.upgradeable == "single_wallet":
        b.add("upgradeable_single", "Upgradeable contract controlled by one wallet", 20,
              "One wallet can change the contract code.")
    elif f.upgradeable == "timelock_or_multisig":
        b.add("upgradeable_timelock", "Upgradeable contract behind a timelock or multisig", 5,
              "Upgrades go through a timelock or multisig.")
    if f.blacklist_function:
        b.add("blacklist_function", "Blacklist function present", 10, "The contract can blacklist holders.")
    if f.owner_mutable_transfer_tax:
        b.add("mutable_tax", "Transfer tax or fees the owner can change", 15, "The owner can change transfer fees.")
    if f.source_verified is False:
        b.add("unverified_source", "Source code not verified", 20, "Contract source is not verified.")
    if f.audit == "none":
        b.add("no_audit", "No audit", 10, "No audit found.")
    elif f.audit == "recognized_clean":
        b.add("recognized_audit", "Audit by a recognized firm, no open criticals", -10,
              "Audited by a recognized firm with no open critical findings.")
    if f.top10_clustered_share is not None:
        if f.top10_clustered_share > 0.50:
            b.add("top10_over_50", "Top 10 holders own over 50% after clustering", 25,
                  f"Top 10 clustered holders own {round(f.top10_clustered_share * 100)}%.")
        elif f.top10_clustered_share >= 0.25:
            b.add("top10_25_50", "Top 10 holders own 25% to 50% after clustering", 12,
                  f"Top 10 clustered holders own {round(f.top10_clustered_share * 100)}%.")
    if f.deployer_linked_share is not None and f.deployer_linked_share > 0.20:
        b.add("deployer_holds_20", "Deployer and linked wallets hold over 20%", 20,
              f"Deployer and linked wallets hold {round(f.deployer_linked_share * 100)}%.")
    if f.liquidity_lock == "unlocked":
        b.add("liquidity_unlocked", "Liquidity not locked", 20, "Liquidity can be pulled at any time.")
    elif f.liquidity_lock == "locked_under_6m":
        b.add("liquidity_short_lock", "Liquidity locked under 6 months", 10, "Liquidity lock ends within 6 months.")
    elif f.liquidity_lock == "burned_or_locked_over_12m":
        b.add("liquidity_burned_long", "Liquidity burned or locked over 12 months", -5,
              "Liquidity is burned or locked for over 12 months.")
    if f.liquidity_usd is not None and f.liquidity_usd < 50_000:
        b.add("low_liquidity", "Liquidity under 50,000 USD", 10, f"Liquidity is about {f.liquidity_usd:,.0f} USD.")
    if f.token_age_days is not None and f.token_age_days < 7:
        b.add("new_token", "Token under 7 days old", 10, f"Token is {f.token_age_days} days old.")
    if f.regulated_issuer_with_attestations:
        b.add("regulated_issuer", "Regulated issuer with published reserve attestations", -15,
              "Issued by a regulated issuer that publishes reserve attestations.")
    if v is not None and v11.on("TW F5"):
        v11.apply_f5_token(b, v)
    return b.finish("token", f.history_coverage, f.attribution_signals, False)



# ---------------------------------------------------------------------------------------------------------------
# Decision 3 (Gap 6), approved on Dec 25, 2026.
#   Sanctioned deployer tokens score High with floor 80 and a sanctions flag.
#   Conflicting equal quality labels surface Medium or High (floor 34) for human review, never Low.
# Decision 6: a threat actor label stays "not evaluated until clustering" until linked wallet clustering exists.
# Inputs may sit in subject["gap6_input"] (Evaluator staged cases) or inside features.
# ---------------------------------------------------------------------------------------------------------------
FLOOR_SANCTIONED_DEPLOYER = 80
POINTS_SANCTIONED_DEPLOYER = 55
FLOOR_CONFLICTING_LABELS = 34
THREAT_ACTOR_CLUSTERING_ENABLED = False
THREAT_ACTOR_NOT_EVALUATED = "not evaluated until clustering"

GAP6_KEYS = (
    "deployer_sanctions_direct_match",
    "deployer_sanctioned",
    "deployer_lists",
    "deployer_labels",
    "deployer_address",
    "labels",
)

_RISKY_CATEGORIES = {
    "sanctions", "sanctioned_deployer", "token_sanctioned_deployer", "theft", "hack_theft",
    "mixer", "scam", "phishing", "scam_phishing", "issuer_freeze", "threat_actor",
    "ransomware", "darknet",
}
_BENIGN_CATEGORIES = {"exchange", "entity"}


def _label_text(row: dict) -> str:
    return " ".join(str(row.get(k) or "") for k in ("category", "label", "entity")).lower()


def _label_is_risky(row: dict) -> bool:
    cat = str(row.get("category") or "").strip().lower()
    txt = _label_text(row)
    if cat in _RISKY_CATEGORIES:
        return True
    return any(term in txt for term in (
        "sanction", "ransom", "honeypot", "threat_actor", "threat actor", "lazarus", "scam", "mixer",
    ))


def _label_is_benign(row: dict) -> bool:
    if _label_is_risky(row):
        return False
    cat = str(row.get("category") or "").strip().lower()
    return cat in _BENIGN_CATEGORIES


def _label_names_threat_actor(row: dict) -> bool:
    cat = str(row.get("category") or "").strip().lower()
    txt = _label_text(row)
    return cat == "threat_actor" or "threat_actor" in txt or "threat actor" in txt or "lazarus" in txt


def _deployer_label_is_sanctions(row: dict) -> bool:
    cat = str(row.get("category") or "").strip().lower()
    if cat in ("sanctions_delisted_or_unverified",):
        return False
    if cat in ("sanctions", "sanctioned_deployer", "token_sanctioned_deployer"):
        return True
    txt = _label_text(row)
    return "sanctioned deployer" in txt or "sanctioned_deployer" in txt


def deployer_is_sanctioned(gap6: dict) -> bool:
    if gap6.get("deployer_sanctions_direct_match") is True or gap6.get("deployer_sanctioned") is True:
        return True
    for row in gap6.get("deployer_labels") or []:
        if isinstance(row, dict) and _deployer_label_is_sanctions(row):
            return True
    return False


def detect_conflicting_labels(labels) -> Optional[dict]:
    """Equal quality conflict: a risky label and a benign attribution at the same confidence, from distinct sources."""
    by_conf = {}
    for row in labels or []:
        if not isinstance(row, dict):
            continue
        conf = str(row.get("confidence") or "medium").strip().lower()
        if conf not in ("high", "medium", "low"):
            conf = "medium"
        risky = _label_is_risky(row)
        benign = _label_is_benign(row)
        if not (risky or benign):
            continue
        bucket = by_conf.setdefault(conf, {"risky": [], "benign": []})
        bucket["risky" if risky else "benign"].append(row)
    for conf in ("high", "medium", "low"):
        bucket = by_conf.get(conf)
        if not bucket or not bucket["risky"] or not bucket["benign"]:
            continue
        risky_srcs = {str(r.get("source") or r.get("label") or "") for r in bucket["risky"]}
        benign_srcs = {str(r.get("source") or r.get("label") or "") for r in bucket["benign"]}
        if len(risky_srcs | benign_srcs) >= 2:
            return {
                "confidence": conf,
                "risky_categories": sorted({str(r.get("category") or "") for r in bucket["risky"]}),
                "benign_categories": sorted({str(r.get("category") or "") for r in bucket["benign"]}),
                "sources": sorted(risky_srcs | benign_srcs),
            }
    return None


def _collect_gap6(subject: dict, feats: dict) -> dict:
    gap6 = {}
    raw = subject.get("gap6_input")
    if isinstance(raw, dict):
        gap6.update(raw)
    for key in GAP6_KEYS:
        if key in feats and key not in gap6:
            gap6[key] = feats[key]
    return gap6


def apply_gap6(result: ScoreResult, gap6: dict, is_token: bool) -> ScoreResult:
    """Apply Decision 3 floors after the base score. Does not change unrelated weights."""
    if not gap6:
        return result
    flags = list(result.flags)
    overrides = list(result.overrides)
    notes = list(result.notes)
    score = result.score
    sanctions_flag = result.sanctions_flag
    human_review = result.human_review_required
    conflict = result.conflicting_labels
    threat_status = result.threat_actor_status

    if is_token and deployer_is_sanctioned(gap6):
        lists = gap6.get("deployer_lists") or []
        list_txt = ", ".join(str(x) for x in lists) if isinstance(lists, list) else str(lists)
        detail = "Token deployer carries a sanctions match. Scored High with floor 80 and a sanctions flag."
        if list_txt:
            detail += " Lists: " + list_txt + "."
        dep = gap6.get("deployer_address")
        evidence = [str(dep)] if dep else []
        if not any(fl.factor_id == "sanctioned_deployer" for fl in flags):
            flags.append(Flag("sanctioned_deployer", "Sanctioned token deployer", POINTS_SANCTIONED_DEPLOYER,
                              detail, evidence, "red"))
        if not any(o.factor_id == "sanctioned_deployer" for o in overrides):
            overrides.append(Override("sanctioned_deployer", "Sanctioned token deployer", FLOOR_SANCTIONED_DEPLOYER,
                                      "Sanctioned token deployer sets a floor of 80.", evidence))
        sanctions_flag = True

    labels = gap6.get("labels") if isinstance(gap6.get("labels"), list) else []
    found = detect_conflicting_labels(labels)
    if found:
        conflict = found
        human_review = True
        if not any(fl.factor_id == "conflicting_equal_quality_labels" for fl in flags):
            flags.append(Flag(
                "conflicting_equal_quality_labels",
                "Conflicting equal quality labels, human review required",
                0,
                "Conflicting %s confidence labels (%s versus %s). Surfaced as Medium or High for human review." % (
                    found["confidence"], ", ".join(found["risky_categories"]), ", ".join(found["benign_categories"])),
                list(found["sources"]),
                "note",
            ))
        if not any(o.factor_id == "conflicting_equal_quality_labels" for o in overrides):
            overrides.append(Override(
                "conflicting_equal_quality_labels",
                "Conflicting equal quality labels require human review",
                FLOOR_CONFLICTING_LABELS,
                "Conflicting equal quality labels set a floor of 34, so the band is Medium or High.",
            ))

    if any(isinstance(r, dict) and _label_names_threat_actor(r) for r in labels) and not THREAT_ACTOR_CLUSTERING_ENABLED:
        threat_status = THREAT_ACTOR_NOT_EVALUATED
        if THREAT_ACTOR_NOT_EVALUATED not in notes:
            notes.append("Threat actor label: " + THREAT_ACTOR_NOT_EVALUATED + ".")

    if overrides:
        score = _clamp(max(score, max(o.floor for o in overrides)))
    band = band_for(score)
    return replace(
        result,
        score=score,
        band=band,
        flags=flags,
        overrides=overrides,
        notes=notes,
        analyst_review_recommended=result.analyst_review_recommended or human_review or band == "High",
        sanctions_flag=sanctions_flag,
        human_review_required=human_review,
        conflicting_labels=conflict,
        threat_actor_status=threat_status,
    )


def score(subject: dict, factor_version: Optional[str] = None) -> ScoreResult:
    """Dispatch on {"type": "address" or "token", "features": {...}}.

    factor_version None uses the active FACTOR_VERSION. Pass "v1.0" to reproduce v1.0 exactly; v1.0 rejects
    the v1.1 input keys as unknown features.
    """
    version = factor_version or FACTOR_VERSION
    if version not in ("v1.0", "v1.1"):
        raise ValueError(f"Unknown factor version: {version}")
    feats = dict(subject.get("features", {}))
    gap6 = _collect_gap6(subject, feats)
    feats = {k: val for k, val in feats.items() if k not in GAP6_KEYS}
    is_token = subject.get("type", "address") == "token"
    v = None
    if version == "v1.1":
        keys = v11.V11_TOKEN_KEYS if is_token else v11.V11_ADDRESS_KEYS
        v = v11.V11Inputs.split(feats, keys)
        feats = {k: val for k, val in feats.items() if k not in keys}
    if is_token:
        r = score_token(TokenFeatures.from_dict(feats), v)
    else:
        r = score_address(AddressFeatures.from_dict(feats), v)
    r = replace(r, factor_version=version)
    r = apply_gap6(r, gap6, is_token)
    return r
