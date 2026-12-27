# SDIF Risk Screen

`sdif-risk-screen` is the open core of SDIF Risk Screen: a deterministic scoring engine, versioned factor rules and weights, and a command line tool that scores wallets, tokens and smart contracts from 0 to 99.

> **Powered by SDIF. Request a certified report at sdifund.com**

Each flag shows its points, a plain explanation and any supporting evidence supplied with the input. Every report identifies the factor list version used, so a compliance team can review how the score was calculated.

## What it does

* Scores structured features supplied as JSON for an address or a token.
* Applies a published, versioned factor list. The active version is v1.1; v1.0 remains available through the Python API.
* Produces a plain text report or a full JSON result with the score, band, confidence, flags, overrides and notes.
* Runs locally without network access, API keys or third-party runtime dependencies.

## What it does not do

* It does not query blockchains or external datasets, and it does not accept a raw wallet address as input. The caller supplies the features to be scored.
* It never names the person behind a wallet. Identity stays with your own KYC.
* It is a point in time risk assessment, never a guarantee that funds are clean.
* The plain report is not an SDIF Certified report and carries no certificate.

## Quickstart

Python 3.9 or later is required. From the root of a local copy of this repository, install the package and score the included example:

```bash
python3 -m venv .venv && source .venv/bin/activate
python -m pip install -e .
sdif-risk-screen examples/new_kraken_wallet.json
```

The commands above are for Linux and macOS.

To score your own data, prepare a JSON file named `features.json` and pass it to the same command:

```bash
cp examples/new_kraken_wallet.json features.json
sdif-risk-screen features.json
```

Run the tests, including every worked example from the scoring model:

```bash
python -m pip install pytest
python -m pytest
```

## Command line usage

```bash
sdif-risk-screen --help
sdif-risk-screen examples/new_kraken_wallet.json --json
sdif-risk-screen examples/new_kraken_wallet.json > report.txt
python -m sdif_risk_screen examples/new_kraken_wallet.json
```

The command line tool always uses the active factor list, v1.1. Add `--json` to print the complete result as JSON.

## Input format

The input is a JSON object with three fields:

* `type`: `address` or `token`. Defaults to `address`.
* `subject`: an optional label for the report. Defaults to `unnamed`.
* `features`: an object containing the features to score. Omitted features use their defaults, and unknown feature names are rejected.

The included address example, `examples/new_kraken_wallet.json`, contains:

```json
{
  "type": "address",
  "subject": "example wallet",
  "features": {
    "funded_only_by_regulated_custodian": true,
    "regulated_exchange_inflow_share": 1,
    "tx_count": 2,
    "address_age_days": 12,
    "history_coverage": 1,
    "evidence": {
      "funded_only_regulated": [
        "examplehash1",
        "examplehash2"
      ]
    }
  }
}
```

The optional `evidence` object maps factor identifiers to lists of supporting strings, such as transaction hashes. The hashes in the included example are illustrative.

Base address and token features are defined by `AddressFeatures` and `TokenFeatures` in `sdif_risk_screen/scoring.py`. Additional v1.1 inputs are documented in the module docstring of `sdif_risk_screen/factors_v11.py`.

Create and score a token example:

```bash
cat > token.json <<'EOF'
{
  "type": "token",
  "subject": "example token",
  "features": {
    "mint_authority": "active",
    "source_verified": false,
    "history_coverage": 1
  },
  "gap6_input": {
    "deployer_sanctions_direct_match": true,
    "deployer_lists": ["OFAC SDN"]
  }
}
EOF
sdif-risk-screen token.json
```

The optional top-level `gap6_input` object accepts deployer sanctions information and labels. These fields may also be placed inside `features`. See `sdif_risk_screen/scoring.py` and the synthetic cases in `tests/fixtures/gap6_cases.jsonl`.

## Example output

`sdif-risk-screen examples/new_kraken_wallet.json` prints:

```text
SDIF Risk Screen | factor list v1.1
Subject: example wallet (address)
Score: 5  Band: Low  Confidence: High

  [ -20] Funded only by regulated exchange or qualified custodian. All funding came from regulated exchange or qualified custodian withdrawals, with few transactions.
         evidence tx examplehash1
         evidence tx examplehash2

Point in time risk assessment. Not a guarantee that funds are clean.
Powered by SDIF. Request a certified report at sdifund.com
```

## Python API

```bash
python - <<'PY'
import json

from sdif_risk_screen import score

with open("examples/new_kraken_wallet.json") as fh:
    subject = json.load(fh)

result = score(subject)
print(result.factor_version, result.score, result.band, result.confidence)

previous = score(subject, factor_version="v1.0")
print(previous.factor_version, previous.score, previous.band)

print(json.dumps(result.to_dict(), indent=2))
PY
```

Both calls above return a score of 5, band Low and confidence High. The package also exports `score_address`, `score_token`, `AddressFeatures`, `TokenFeatures`, `ScoreResult`, `Flag`, `Override`, `band_for`, `confidence_for` and `FACTOR_VERSION`. Version v1.0 rejects v1.1-specific input keys as unknown features.

## Scoring model

Every address and token starts at a neutral 25. Red flags add points, green flags take points off, and the result is capped at 0 and 99.

```text
score = min(99, max(0, 25 + red_points - green_points))
```

| Band | Score | Meaning |
|---|---|---|
| Low | 0 to 33 | Low assessed risk |
| Medium | 34 to 66 | Medium assessed risk |
| High | 67 to 99 | High assessed risk; analyst review recommended |

After the base calculation, certain lead-only or guarded factors in v1.1 can cap the score. Overrides then set a floor the score cannot go below.

| Finding | Floor |
|---|---|
| Direct match on an OFAC, EU or UN sanctions list | 99 |
| Confirmed hack or exploit wallet, ransomware wallet, or honeypot token | 99 |
| Link to a known threat actor cluster | 80 |
| Token whose deployer has a sanctions match | 80 |
| Frozen or blacklisted by a stablecoin issuer | 70 |
| Conflicting equal-quality labels from distinct sources | 34 |

In v1.1, the confirmed hack or exploit override does not apply when the supplied incident role identifies the address as a victim or relates to recovery. Conflicting equal-quality labels also mark the result as requiring human review.

Indirect exposure is scaled by hop count and, for some factors, by the share of funds involved. Confidence reflects `history_coverage`: High at 0.9 or above, Medium at 0.6 or above, and Low below 0.6 or when coverage is not supplied.

Factor groups in v1.0: crime and sanctions, hiding funds, counterparties, behavior, dormancy and legacy coins, memecoins and Solana. Token and contract factors use the same scale and bands. Version v1.1 adds further factors and calibrations, described in `sdif_risk_screen/factors_v11.py` and `CHANGELOG.md`. The factor rules and weights are defined in Python, and the version is printed on every report.

Calibration calls built into v1.0:

* Address poisoning counts against the poisoner, never the victim.
* Satoshi era coins score Medium with a full provenance trace, not an automatic High.
* High volume with a low balance is not proof of MEV. It scores as pass through and other signals decide the band.
* Sandwich and front running patterns score far higher than arbitrage or liquidation bots.

Worked examples ship as unit tests in `tests/test_worked_examples.py`:

| Case | Math | Score | Band |
|---|---|---|---|
| New wallet, 2 withdrawals from a regulated exchange only | 25 minus 20 | 5 | Low |
| Coins from 2011, dormant 9 years, clean trace | 25 + 10 + 10 | 45 | Medium |
| Same, trace finds indirect darknet exposure | 25 + 10 + 10 + 10 | 55 | Medium |
| Direct mixer user who bridged across 3 chains in a day | 25 + 35 + 15 | 75 | High |
| New Solana wallet running sandwich attacks | 25 + 35 + 10 + 15 | 85 | High |
| Solana deployer, 30 tokens in a month, 2 rugs, bundled launches | 25 + 25 + 70 + 20, capped | 99 | High |
| Mostly regulated exchange funded, indirect mixer 2 hops, gambling, no KYC exchange above 20% | 25 minus 15 + 12 + 10 + 15 | 47 | Medium |

## Architecture

```text
features JSON file or Python dictionary
                 |
          scoring engine
                 |
      plain text or JSON report
```

```text
sdif-risk-screen/
  sdif_risk_screen/
    __init__.py       public Python API
    __main__.py       entry point for python -m sdif_risk_screen
    cli.py            command line tool and plain text report renderer
    scoring.py        base features, scoring rules and result types
    factors_v11.py    additional v1.1 factors and calibrations
  examples/
    new_kraken_wallet.json
  tests/
    fixtures/
      gap6_cases.jsonl
    test_*.py
  CHANGELOG.md
  LICENSE
  pyproject.toml
  README.md
```

## Open core and certified reports

This repository contains the scoring engine, factor rules and weights. The hosted SDIF Risk Screen service at sdifund.com offers certified reports. Plain reports generated by this package do not carry a certificate.

## Verification

Plain reports from this tool can be reproduced by scoring the same input features with the same factor list version. The command line tool uses v1.1; use the Python API to select v1.0.

## Contributing

Issues and pull requests are welcome. New factors and weight changes need evidence: test cases, the false positives or false negatives they fix, and a source for any new label. Scoring changes ship with a factor list version bump and a changelog entry, because they change scores people rely on.

## Security

Report vulnerabilities privately to partners@sdifund.com. Do not open a public issue for a security report.

## License

Apache License 2.0. See [LICENSE](LICENSE).

SDIF, SDIF Risk Screen, SDIF Analyst, SDIF Certified and the SDIF logos are trademarks of Strategic Digital Infrastructure Fund LLC. The Apache 2.0 license does not grant rights to use them. Plain reports must keep the line "Powered by SDIF. Request a certified report at sdifund.com" and must not be presented as SDIF Certified reports.

## Disclaimer

SDIF Risk Screen produces point in time risk assessments of addresses and contracts. It does not identify owners and is not a guarantee that funds are clean. Results depend on the accuracy and coverage of the supplied features. Your compliance decisions remain yours.

Strategic Digital Infrastructure Fund LLC | Education only. Not legal, tax, accounting or investment advice.
