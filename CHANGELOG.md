# SDIF Risk Screen changelog

## v1.1, Wednesday Dec 16, 2026

Approved Dec 16, 2026.

Factor list v1.1 adds the Threat Watcher proposals below to v1.0. No v1.0 weight changed beyond what these approved items specify. All 7 Section 4.3 worked examples keep their exact scores and bands. v1.0 stays reproducible with score(subject, factor_version="v1.0").

### New factors

* TW F1, exposure to a sanctions evasion venue. Tier A (institution under a government order or designation), flows after the effective date: direct +30, indirect +15 at 1 hop, +12 at 2 hops, +10 at 3 hops, dropping to +10 when the share of funds is 5 percent or less. Tier B (single vendor assessment): +10, lead only, never reaches High alone. No floor. Does not stack with the v1.0 sanctions exposure factor; the higher of the two counts. Flows before the effective date, or with unknown timing, are noted only. For MEXC Global the effective date is Jan 9, 2027.
* TW F2, freezable to unfreezable conversion sprint. +20 when at least 1,000,000 USD of freezable stablecoins is converted within 60 minutes and the address is within 3 hops of a confirmed hack, exploit or freeze. Without that link it is noted only. Whitehat recovery and returned funds are excluded. Not double counted with arbitrage and liquidation bot +8; the higher counts.
* TW F3, programmatic recycling dispersion. +15 for a cluster of at least 50 addresses with activation style first transfers, forwarding within 24 hours and at least 3 returns to earlier addresses. Scores only when addresses labeled Energy Rental, address poisoning or dusting are confirmed removed. Exchange batch payouts and payment processors are excluded.
* TW F4, nested laundering service and guarantee marketplace exposure. Direct attributed vendor +30, indirect +12, guarantee marketplace +10; the highest tier counts. Requires a verified source label with Medium or higher confidence that was reverified after any migration. Cannot take an address to High without a second signal (pass through, verified scam report, or fragmentation or consolidation).
* TW F5, freeze resistant stablecoin exposure. Address +15 at 5 percent or more of volume; Token Screen +25, which removes the regulated issuer minus 15. Shipped dormant: the code is present but inactive, and the factor emits a note with 0 points, until Label Keeper records a verified named source label. Even once switched on, it scores only with a verified named source, a corroborating source and issuer attribution.
* TW F6, value transfer through a self created token and liquidity pool. +25 when the token is at most 30 days old and at least half of the pool's paying side came from wallets within 2 hops of stolen funds, a hack label, or a sanctioned or threat actor cluster, with the risk link verified. +10 lead only otherwise; the lead never reaches High alone. Takes the higher of TW F6 and v1.0 indirect stolen funds; they do not stack. Pools with independent liquidity providers above half, and large mainstream pools, are excluded.

### Calibrations

* TW C1, mixer exposure by type. Centralized and nested services keep v1.0 (+35 direct, +12 indirect). Decentralized smart contract mixers and shielded wallet services score +25 direct, rising to +35 with a hack, sanctions or scam link. Compliant privacy tools with screening are noted only. Unknown or missing mixer type keeps v1.0 values.
* TW C2, owner migration guardrail. When coins from a dormant address or the 2009 to 2013 cohort move to fresh addresses of the same owner cluster with no exchange, mixer or risky counterparty exposure, the legacy coins and dormancy flags are noted only (0 points). Any second signal restores the points. Provenance trace still triggers. Section 4.3 worked examples 2 and 3 still score 45 and 55.
* TW C3, incident role. The 99 hack or exploit override applies to attacker and laundering roles and when no role is recorded. Victim and recovery roles never receive it.
* TW C4, small exploit label coverage. No weight change. A coverage index of all hack incidents, including small exploits, with last verified dates, is written to a local label database by label_intake_c4.py. The label database was read only and no label was deleted.

### Sources

* Day 1 Threat Watcher playbook (TW F1 to TW F5, TW C1 to TW C3)
* Day 1 threat watch report, Dec 12, 2026
* Weekly threat watch report, Dec 14, 2026 (TW F6, TW C4)
* Chainalysis Binance exploit findings, https://www.chainalysis.com/blog/binance-exploit-latest-findings-and-response/
* TRM Labs Binance theft report, https://www.trmlabs.com/resources/blog/north-korea-steals-usd-6-36-billion-from-binance-in-the-largest-hack-in-history
* TRM Labs 2026 hack review, https://www.trmlabs.com/resources/blog/a-record-year-for-crypto-hacks-with-nearly-usd-9-billion-stolen
* TRM Labs Asterium assessment, https://www.trmlabs.com/resources/blog/russias-global-sanctions-evasion-expands-into-uzbekistan-via-asterium-exchange
* Chainalysis crypto sanctions 2026, https://www.chainalysis.com/blog/crypto-sanctions-2026/
* Chainalysis Chinese language laundering ecosystem, https://www.chainalysis.com/blog/2026-crypto-money-laundering/
* Elliptic six types of crypto mixers, https://www.elliptic.co/insights/types-of-crypto-mixers/
* FATF seventh Targeted Update, https://www.fatf-gafi.org/en/news/targeted-updated-va-vasps-2026.html
* Chainalysis quantum vulnerable bitcoin, https://www.chainalysis.com/blog/quantum-vulnerable-bitcoin-addresses-december-2026/
* FinCEN MEXC Global order extension, https://www.fincen.gov/news/news-releases/fincen-extends-effective-date-order-prohibiting-certain-transmittals-funds-involving-mexc-global

## TW F5 activated, Monday Dec 21, 2026

Approved Monday Dec 21, 2026: activate TW F5 in the engine now, and update the 2 Dec 16 dormant eval cases (TW11-F5-01, TW11-F5-02) to expect active scoring. TW_F5_ACTIVE is now True. TW F5 still scores only with a verified named source, a corroborating source and issuer attribution (address +15 at 5 percent or more of volume; token +25, which removes the regulated issuer minus 15).

## TW F1-E1 implemented, Monday Dec 21, 2026

Approved Monday Dec 21, 2026: approve TW F1-E1. TW F1-E1 is live in factor list v1.1. It adds no new point values; the existing TW F1 Tier A points apply.

* EU transaction bans on named crypto or payment venues count as TW F1 Tier A, even when the measure is a transaction ban rather than an asset freeze and lists no wallet addresses. This applies to flows on or after the effective date, Dec 18, 2026 for newly listed entities. Earlier flows, or flows with unknown timing, are noted only with 0 points.
* The country wide EU transaction ban on crypto providers established in Kyrgyzstan counts as TW F1 Tier A from Jan 7, 2027, even when the provider is not individually named, but only when a verified establishment jurisdiction label is present. A user located in Kyrgyzstan is not enough. An unverified establishment jurisdiction label is noted only with 0 points.
* Tier A points: direct +30; indirect +15 at 1 hop, +12 at 2 hops, +10 at 3 hops, dropping to +10 when the share of funds is 5 percent or less. No floor. Does not stack with the v1.0 sanctions exposure factor; the higher of the two counts.
* The large mainstream service rule is unchanged: indirect exposure through a large mainstream service such as KuCoin counts only when the share of funds is above 20 percent; otherwise it is noted only.
* Conservative choices: a named EU venue counts as Tier A only when Label Keeper has verified it on the official EU listing annex (listing_verified true). A vendor reported EU listing that is not verified is noted only, or keeps its existing Tier B lead of +10 if the entry already carries tier B. Vendor reported EU entity names, including Asterium, still need Label Keeper verification against the official EU listing annex before any tier change. A jurisdiction ban entry without a verified establishment in a covered jurisdiction is noted only, even if it carries tier B.
* New optional keys on tw_f1_venue_exposures entries: measure (eu_transaction_ban or eu_jurisdiction_transaction_ban), listing_verified, established_jurisdiction, established_jurisdiction_verified, user_jurisdiction (recorded only, never fires Tier A) and flow_date (YYYY-MM-DD, optional). Entries without measure behave exactly as before. v1.0 stays reproducible with score(subject, factor_version="v1.0").
* Tests: 98 new unit and adversarial tests in tests/test_tw_f1_e1.py; engine tests went from 229 to 327, all passing. All 7 Section 4.3 worked examples keep their exact scores and bands.
* Evals: 20 new cases, TW11-F1E1-01 to TW11-F1E1-20, appended to the main evaluation suite and to the Threat Watcher evaluation suite. The Evaluator suite went from 251 to 271 cases and passes 271 of 271 with 0 false positives and 0 false negatives. The main suite went from 54 to 74 cases; all 20 new cases pass. It still reports 2 failures, TW11-F5-01 and TW11-F5-02, which were already failing before this change because that file still expects the dormant TW F5 scores of 25, while active TW F5 scoring was approved on Dec 21, 2026. Those two cases were not edited, because the suite is append only and the change belongs to the Evaluator.

## v1.0

Initial factor list from brief Sections 4.1 to 4.3.
