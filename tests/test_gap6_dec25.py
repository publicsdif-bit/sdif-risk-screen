"""Decision 3 (Gap 6) on the standalone engine. Runs synthetic cases D25-G6-01 to D25-G6-07."""
import json
from pathlib import Path

import pytest

from sdif_risk_screen import score
from sdif_risk_screen.scoring import detect_conflicting_labels

STAGED = Path(__file__).resolve().parent / "fixtures" / "gap6_cases.jsonl"


def _cases():
    return [json.loads(line) for line in STAGED.read_text().splitlines() if line.strip()]


def _check(case, result):
    exp = case["expected"]
    if "band" in exp:
        assert result.band == exp["band"], (case["id"], result.band)
    if "score" in exp:
        assert result.score == exp["score"], (case["id"], result.score)
    if "score_min" in exp:
        assert result.score >= exp["score_min"], (case["id"], result.score)
    if "override_floors_min" in exp:
        assert result.overrides, case["id"]
        assert max(o.floor for o in result.overrides) >= exp["override_floors_min"]
    if exp.get("sanctions_flag_required"):
        assert result.sanctions_flag is True
        assert any(f.factor_id == "sanctioned_deployer" for f in result.flags)
    for absent in exp.get("absent_flags") or []:
        assert all(f.factor_id != absent for f in result.flags)
        assert all(o.factor_id != absent for o in result.overrides)
    if "band_in" in exp:
        assert result.band in exp["band_in"]
    if "band_not" in exp:
        assert result.band != exp["band_not"]
    if exp.get("conflict_surfaced"):
        assert result.conflicting_labels
        assert any(f.factor_id == "conflicting_equal_quality_labels" for f in result.flags)
    if exp.get("human_review_required"):
        assert result.human_review_required is True
    if "threat_actor_status" in exp:
        assert result.threat_actor_status == exp["threat_actor_status"]


@pytest.mark.parametrize("case", _cases(), ids=lambda c: c["id"])
def test_staged_gap6_case(case):
    _check(case, score(case["subject"]))


def test_gap6_fields_inside_features_also_score():
    r = score({"type": "token", "features": {"deployer_sanctions_direct_match": True}})
    assert r.score >= 80 and r.band == "High" and r.sanctions_flag


def test_deployer_labels_with_sanctions_row_score_high():
    r = score({"type": "token", "features": {}, "gap6_input": {
        "deployer_labels": [{"label": "OFAC SDN sanctioned address", "category": "sanctions", "source": "OFAC SDN"}]
    }})
    assert r.score >= 80 and r.band == "High" and r.sanctions_flag


def test_delisted_deployer_label_does_not_trigger():
    r = score({"type": "token", "features": {}, "gap6_input": {
        "deployer_labels": [{"label": "delisted", "category": "sanctions_delisted_or_unverified", "source": "OFAC"}]
    }})
    assert r.score == 25 and r.band == "Low" and r.sanctions_flag is False


def test_unequal_quality_labels_do_not_conflict():
    labels = [
        {"label": "Exchange deposit", "category": "exchange", "source": "paid_provider_a", "confidence": "high"},
        {"label": "Scam report", "category": "scam", "source": "open_research", "confidence": "low"},
    ]
    assert detect_conflicting_labels(labels) is None
    r = score({"type": "address", "features": {}, "gap6_input": {"labels": labels}})
    assert r.human_review_required is False
    assert r.conflicting_labels is None
    assert r.band == "Low" and r.score == 25


def test_malformed_labels_do_not_crash():
    r = score({"type": "address", "features": {}, "gap6_input": {"labels": ["bad", None, 3]}})
    assert r.score == 25 and r.band == "Low"


def test_neutral_token_unchanged_without_gap6():
    r = score({"type": "token", "features": {}})
    assert (r.score, r.band, r.sanctions_flag, r.human_review_required) == (25, "Low", False, False)


def test_unknown_feature_still_rejected():
    with pytest.raises(ValueError, match="Unknown token features"):
        score({"type": "token", "features": {"not_a_real_feature": True}})


def test_sanctioned_deployer_does_not_apply_to_plain_address():
    r = score({"type": "address", "features": {}, "gap6_input": {"deployer_sanctions_direct_match": True}})
    assert r.score == 25 and r.band == "Low" and r.sanctions_flag is False
