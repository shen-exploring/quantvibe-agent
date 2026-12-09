use crate::symbols::{canonicalize_symbol, split_cited_metric_key, symbol_aliases};
use crate::wire::{
    AutoTradeReviewedInvestmentProto, GroundTruthPackProto, HydratedOptionContract,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// Maximum permitted relative error percentage for local Dexter numerical grounding.
pub const DEXTER_MAX_REL_ERROR_PCT: f64 = 1.0;

const ZERO_EPSILON: f64 = 1e-12;
const BOUNDARY_TOLERANCE: f64 = 1e-9;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MetricMismatch {
    pub key: String,
    pub cited: f64,
    pub truth: Option<f64>,
    pub rel_error_pct: f64,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DexterReport {
    pub passed: bool,
    pub grounding_score: f64,
    pub max_rel_error_pct: f64,
    pub checked_count: usize,
    pub matched_count: usize,
    pub passed_count: usize,
    pub mismatches: Vec<MetricMismatch>,
    pub missing_keys: Vec<String>,
}

/// Computes percentage relative error between `cited` and `truth`.
/// If `|truth| < 1e-12`, returns `0.0` iff `|cited| < 1e-12`, else `100.0`.
pub fn relative_error_pct(cited: f64, truth: f64) -> f64 {
    if !cited.is_finite() || !truth.is_finite() {
        return 100.0;
    }
    if truth.abs() < ZERO_EPSILON {
        if cited.abs() < ZERO_EPSILON {
            0.0
        } else {
            100.0
        }
    } else {
        ((cited - truth).abs() / truth.abs()) * 100.0
    }
}

/// Verifies `cited_metrics` against a single `GroundTruthPackProto`.
pub fn verify_grounding_single(
    cited_metrics: &BTreeMap<String, f64>,
    pack: &GroundTruthPackProto,
) -> DexterReport {
    verify_grounding(cited_metrics, std::slice::from_ref(pack))
}

fn insert_hydrated_option_metrics(
    truth_map: &mut BTreeMap<String, f64>,
    underlying_aliases: &[String],
    opt: &HydratedOptionContract,
) {
    let occ = canonicalize_symbol(&opt.occ_symbol);
    if occ.is_empty() {
        return;
    }

    let mut pairs: Vec<(&'static str, f64)> = Vec::with_capacity(14);
    if opt.mark.is_finite() && opt.mark > 0.0 {
        pairs.push(("mark", opt.mark));
        pairs.push(("mark_price", opt.mark));
        pairs.push(("spot_price", opt.mark));
        pairs.push(("price", opt.mark));
        pairs.push(("last_price", opt.mark));
    }
    if opt.strike.is_finite() && opt.strike > 0.0 {
        pairs.push(("strike", opt.strike));
    }
    if let Some(bid) = opt.bid {
        if bid.is_finite() && bid >= 0.0 {
            pairs.push(("bid", bid));
            pairs.push(("bid_price", bid));
        }
    }
    if let Some(ask) = opt.ask {
        if ask.is_finite() && ask > 0.0 {
            pairs.push(("ask", ask));
            pairs.push(("ask_price", ask));
        }
    }
    if let Some(delta) = opt.delta {
        if delta.is_finite() {
            pairs.push(("delta", delta));
        }
    }
    if let Some(iv) = opt.iv {
        if iv.is_finite() && iv >= 0.0 {
            pairs.push(("iv", iv));
            pairs.push(("implied_volatility", iv));
        }
    }
    if opt.dte >= 1 {
        pairs.push(("dte", opt.dte as f64));
    }
    if let Some(vol) = opt.volume {
        pairs.push(("volume", vol as f64));
    }
    if let Some(oi) = opt.open_interest {
        pairs.push(("open_interest", oi as f64));
    }

    for (field, val) in pairs {
        truth_map.entry(format!("{occ}.{field}")).or_insert(val);
        for alias in underlying_aliases {
            truth_map
                .entry(format!("{alias}.{occ}.{field}"))
                .or_insert(val);
        }
    }
}

fn lookup_truth_entry(truth_map: &BTreeMap<String, f64>, key: &str) -> Option<(String, f64)> {
    if let Some(&v) = truth_map.get(key) {
        return Some((key.to_string(), v));
    }
    if let Some((canon_sym, metric)) = split_cited_metric_key(key) {
        let exact = format!("{canon_sym}.{metric}");
        if let Some(&v) = truth_map.get(&exact) {
            return Some((exact, v));
        }
        let lower_metric = format!("{canon_sym}.{}", metric.to_ascii_lowercase());
        if let Some(&v) = truth_map.get(&lower_metric) {
            return Some((lower_metric, v));
        }
        // Handle `{UNDERLYING}.{OCC}.{metric}` with arbitrary casing on OCC or metric.
        if let Some((sub_sym, sub_metric)) = metric.split_once('.') {
            let sub_canon = canonicalize_symbol(sub_sym);
            let nested = format!("{canon_sym}.{sub_canon}.{}", sub_metric.to_ascii_lowercase());
            if let Some(&v) = truth_map.get(&nested) {
                return Some((nested, v));
            }
        }
    } else {
        let lower = key.trim().to_ascii_lowercase();
        if let Some(&v) = truth_map.get(&lower) {
            return Some((lower, v));
        }
    }
    None
}

/// Builds the canonical Dexter ground-truth lookup map from one or more `GroundTruthPackProto`
/// snapshots. Emits `{SYM}.{k}` for EVERY share-class alias (e.g. BOTH `BRK.B.{k}` and
/// `BRK-B.{k}`), indexes every pre-hydrated `>= 1 DTE` option contract's verified metrics under
/// `{OCC}.{field}` (and `{SYM}.{OCC}.{field}`), plus bare keys (taking the primary/first pack
/// when multiple packs share a bare key).
pub fn build_ground_truth_map(packs: &[GroundTruthPackProto]) -> BTreeMap<String, f64> {
    let mut truth_map: BTreeMap<String, f64> = BTreeMap::new();

    for pack in packs {
        let aliases = symbol_aliases(&pack.symbol);
        let spot = pack.spot_f64();

        for (k, &v) in &pack.numeric_ground_truth {
            // Strip any embedded symbol prefix from `k` (supporting `BRK.B.metric` and `BRK-B.metric`)
            let bare_metric = split_cited_metric_key(k)
                .filter(|(ksym, _)| aliases.iter().any(|a| canonicalize_symbol(a) == *ksym))
                .map(|(_, m)| m)
                .unwrap_or_else(|| k.clone());

            for alias in &aliases {
                truth_map.insert(format!("{alias}.{bare_metric}"), v);
            }
            truth_map.entry(bare_metric).or_insert(v);
        }

        for spot_alias in ["spot_price", "price", "last_price"] {
            for alias in &aliases {
                truth_map
                    .entry(format!("{alias}.{spot_alias}"))
                    .or_insert(spot);
            }
            truth_map.entry(spot_alias.to_string()).or_insert(spot);
        }

        for opt in &pack.hydrated_options {
            insert_hydrated_option_metrics(&mut truth_map, &aliases, opt);
        }
    }

    truth_map
}

/// Filters `cited_metrics` to finite keys that exist in `build_ground_truth_map(packs)`
/// (normalizing `{sym}.{metric}`, `BRK.B.{metric}`, `BRK-B.{metric}`, and hydrated option keys
/// `{OCC}.{field}` to canonical keys), stripping portfolio accounting fields such as `account.*`
/// or `*.average_cost`.
pub fn filter_cited_metrics(
    cited_metrics: &BTreeMap<String, f64>,
    packs: &[GroundTruthPackProto],
) -> BTreeMap<String, f64> {
    let truth_map = build_ground_truth_map(packs);
    let mut filtered = BTreeMap::new();

    for (key, &val) in cited_metrics {
        if !val.is_finite() {
            continue;
        }
        if let Some((canonical_key, _)) = lookup_truth_entry(&truth_map, key) {
            // Preserve exact caller key if it is already indexed in truth_map (e.g. `BRK-B.spot_price`
            // or `BRK.B.spot_price`), otherwise emit canonical matched key.
            let out_key = if truth_map.contains_key(key) {
                key.clone()
            } else {
                canonical_key
            };
            filtered.insert(out_key, val);
        }
    }

    filtered
}

/// Verifies `cited_metrics` against one or more `GroundTruthPackProto` snapshots.
/// Supports bare keys (e.g. `spot_price`, `roic_5y_median`) as well as symbol-prefixed
/// keys (e.g. `NVDA.spot_price`, `NVDA.roic_5y_median`).
pub fn verify_grounding(
    cited_metrics: &BTreeMap<String, f64>,
    packs: &[GroundTruthPackProto],
) -> DexterReport {
    let truth_map = build_ground_truth_map(packs);

    let mut checked_count: usize = 0;
    let mut matched_count: usize = 0;
    let mut passed_count: usize = 0;
    let mut max_rel_error_pct: f64 = 0.0;
    let mut mismatches = Vec::new();
    let mut missing_keys = Vec::new();

    for (key, &cited) in cited_metrics {
        if !cited.is_finite() {
            checked_count += 1;
            max_rel_error_pct = max_rel_error_pct.max(100.0);
            mismatches.push(MetricMismatch {
                key: key.clone(),
                cited,
                truth: truth_map.get(key).copied(),
                rel_error_pct: 100.0,
                reason: "cited metric is non-finite (NaN or Inf)".to_string(),
            });
            continue;
        }

        let truth_opt = lookup_truth_entry(&truth_map, key).map(|(_, v)| v);
        let Some(truth) = truth_opt else {
            missing_keys.push(key.clone());
            continue;
        };

        checked_count += 1;
        matched_count += 1;

        if !truth.is_finite() {
            max_rel_error_pct = max_rel_error_pct.max(100.0);
            mismatches.push(MetricMismatch {
                key: key.clone(),
                cited,
                truth: Some(truth),
                rel_error_pct: 100.0,
                reason: "ground-truth metric is non-finite".to_string(),
            });
            continue;
        }

        let err = relative_error_pct(cited, truth);
        max_rel_error_pct = max_rel_error_pct.max(err);

        if err <= DEXTER_MAX_REL_ERROR_PCT + BOUNDARY_TOLERANCE {
            passed_count += 1;
        } else {
            mismatches.push(MetricMismatch {
                key: key.clone(),
                cited,
                truth: Some(truth),
                rel_error_pct: err,
                reason: format!(
                    "relative error {err:.4}% exceeds Dexter <= {DEXTER_MAX_REL_ERROR_PCT:.1}% limit"
                ),
            });
        }
    }

    let grounding_score = if checked_count == 0 {
        1.0
    } else {
        (passed_count as f64) / (checked_count as f64)
    };

    DexterReport {
        passed: mismatches.is_empty(),
        grounding_score,
        max_rel_error_pct,
        checked_count,
        matched_count,
        passed_count,
        mismatches,
        missing_keys,
    }
}

/// Strict pre-execution Dexter grounding gate (P0-6) enforced whenever `!approved_orders.is_empty()`:
/// 1. Every traded symbol MUST have a non-expired (`expires_at_utc > now_utc`) `GroundTruthPack`
///    with strictly positive `spot_price`.
/// 2. `cited_metrics` MUST produce `checked_count > 0`, zero NaN/Inf values, and at least one
///    verified metric (`<= 1.0%` rel error) for EVERY traded symbol (`{SYM}.*` or single-symbol bare key).
/// 3. Any `reviewed_investments[*].spot_price` present for a symbol with a `GroundTruthPack`
///    MUST also match within `<= 1.0%`.
pub fn verify_execution_grounding(
    cited_metrics: &BTreeMap<String, f64>,
    packs: &[GroundTruthPackProto],
    traded_symbols: &[String],
    reviewed_investments: &[AutoTradeReviewedInvestmentProto],
    now_utc: DateTime<Utc>,
) -> DexterReport {
    let mut report = verify_grounding(cited_metrics, packs);
    if traded_symbols.is_empty() {
        return report;
    }

    let mut pack_by_sym: BTreeMap<String, &GroundTruthPackProto> = BTreeMap::new();
    let mut hydrated_opt_by_occ: BTreeMap<
        String,
        (&GroundTruthPackProto, &HydratedOptionContract),
    > = BTreeMap::new();
    for p in packs {
        let sym = canonicalize_symbol(&p.symbol);
        if !sym.is_empty() {
            pack_by_sym.entry(sym).or_insert(p);
        }
        for opt in &p.hydrated_options {
            let occ = canonicalize_symbol(&opt.occ_symbol);
            if !occ.is_empty() {
                hydrated_opt_by_occ.entry(occ).or_insert((p, opt));
            }
        }
    }

    // Track which symbols had at least one verified passing cited metric.
    let single_pack_sym = if pack_by_sym.len() == 1 {
        pack_by_sym.keys().next().cloned()
    } else {
        None
    };
    let mut failed_keys: BTreeSet<String> = report
        .mismatches
        .iter()
        .map(|m| m.key.to_ascii_uppercase())
        .collect();
    let truth_map = build_ground_truth_map(packs);
    let mut verified_symbols: BTreeSet<String> = BTreeSet::new();

    for (key, &val) in cited_metrics {
        if !val.is_finite() || failed_keys.contains(&key.to_ascii_uppercase()) {
            continue;
        }
        if lookup_truth_entry(&truth_map, key).is_none() {
            continue;
        }
        if let Some((canon_sym, metric)) = split_cited_metric_key(key) {
            verified_symbols.insert(canon_sym);
            if let Some((sub_sym, _)) = metric.split_once('.') {
                let sub_canon = canonicalize_symbol(sub_sym);
                if hydrated_opt_by_occ.contains_key(&sub_canon) {
                    verified_symbols.insert(sub_canon);
                }
            }
        } else if let Some(ref sym) = single_pack_sym {
            verified_symbols.insert(sym.clone());
        } else if let Some(first_pack) = packs.first() {
            let first_sym = canonicalize_symbol(&first_pack.symbol);
            if !first_sym.is_empty() {
                verified_symbols.insert(first_sym);
            }
        }
    }

    // 1. Validate non-expired, positive-spot GroundTruthPack (or pre-hydrated option contract)
    //    & verified citation for EVERY traded symbol
    let unique_traded: BTreeSet<String> = traded_symbols
        .iter()
        .map(|s| canonicalize_symbol(s))
        .filter(|s| !s.is_empty())
        .collect();

    for sym in &unique_traded {
        if let Some(pack) = pack_by_sym.get(sym) {
            let spot_ok = pack.spot_fixed().is_some();
            if !spot_ok {
                report.mismatches.push(MetricMismatch {
                    key: format!("{sym}.spot_price"),
                    cited: 0.0,
                    truth: Some(pack.spot_f64()),
                    rel_error_pct: 100.0,
                    reason: format!(
                        "GroundTruthPack for traded symbol {sym} lacks positive spot_price"
                    ),
                });
                report.max_rel_error_pct = report.max_rel_error_pct.max(100.0);
            }

            let exp_valid = DateTime::parse_from_rfc3339(pack.expires_at_utc.trim())
                .ok()
                .is_some_and(|exp| exp.with_timezone(&Utc) > now_utc);
            if !exp_valid {
                report.mismatches.push(MetricMismatch {
                    key: format!("{sym}.expires_at_utc"),
                    cited: 0.0,
                    truth: None,
                    rel_error_pct: 100.0,
                    reason: format!(
                        "GroundTruthPack for traded symbol {sym} is expired or missing valid expires_at_utc (`{}`)",
                        pack.expires_at_utc
                    ),
                });
                report.max_rel_error_pct = report.max_rel_error_pct.max(100.0);
            }

            if !verified_symbols.contains(sym) {
                report.mismatches.push(MetricMismatch {
                    key: format!("{sym}.spot_price"),
                    cited: 0.0,
                    truth: Some(pack.spot_f64()),
                    rel_error_pct: 100.0,
                    reason: format!(
                        "no verified cited_metrics entry matching GroundTruthPack for traded symbol {sym}"
                    ),
                });
                report.max_rel_error_pct = report.max_rel_error_pct.max(100.0);
            }
        } else if let Some((parent_pack, opt)) = hydrated_opt_by_occ.get(sym) {
            if !opt.mark.is_finite() || opt.mark <= 0.0 {
                report.mismatches.push(MetricMismatch {
                    key: format!("{sym}.mark"),
                    cited: 0.0,
                    truth: Some(opt.mark),
                    rel_error_pct: 100.0,
                    reason: format!(
                        "hydrated option contract {sym} lacks positive mark price"
                    ),
                });
                report.max_rel_error_pct = report.max_rel_error_pct.max(100.0);
            }

            let exp_valid = DateTime::parse_from_rfc3339(parent_pack.expires_at_utc.trim())
                .ok()
                .is_some_and(|exp| exp.with_timezone(&Utc) > now_utc);
            if !exp_valid {
                report.mismatches.push(MetricMismatch {
                    key: format!("{sym}.expires_at_utc"),
                    cited: 0.0,
                    truth: None,
                    rel_error_pct: 100.0,
                    reason: format!(
                        "GroundTruthPack for hydrated option {sym} (underlying {}) is expired or missing valid expires_at_utc (`{}`)",
                        parent_pack.symbol, parent_pack.expires_at_utc
                    ),
                });
                report.max_rel_error_pct = report.max_rel_error_pct.max(100.0);
            }

            if !verified_symbols.contains(sym) {
                report.mismatches.push(MetricMismatch {
                    key: format!("{sym}.mark"),
                    cited: 0.0,
                    truth: Some(opt.mark),
                    rel_error_pct: 100.0,
                    reason: format!(
                        "no verified cited_metrics entry matching hydrated option contract {sym}"
                    ),
                });
                report.max_rel_error_pct = report.max_rel_error_pct.max(100.0);
            }
        } else {
            report.mismatches.push(MetricMismatch {
                key: format!("{sym}.ground_truth_pack"),
                cited: 0.0,
                truth: None,
                rel_error_pct: 100.0,
                reason: format!("missing GroundTruthPack for traded symbol {sym}"),
            });
            report.max_rel_error_pct = report.max_rel_error_pct.max(100.0);
        }
    }

    // 2. Require checked_count > 0 when trading
    if report.checked_count == 0 {
        report.mismatches.push(MetricMismatch {
            key: "cited_metrics".to_string(),
            cited: 0.0,
            truth: None,
            rel_error_pct: 100.0,
            reason: "cited_metrics contained 0 verifiable ground-truth metrics while proposing live orders".to_string(),
        });
        report.max_rel_error_pct = report.max_rel_error_pct.max(100.0);
    }

    // 3. Verify reviewed_investments[*].spot_price against GroundTruthPack (or hydrated option
    //    mark / underlying spot) when present
    for inv in reviewed_investments {
        let Some(rev_spot) = inv.spot_price else {
            continue;
        };
        let sym = canonicalize_symbol(&inv.symbol);
        if sym.is_empty() {
            continue;
        }
        let mut candidate_truths: Vec<f64> = Vec::new();
        if let Some(pack) = pack_by_sym.get(&sym) {
            let gt_spot = pack.spot_f64();
            if gt_spot > 0.0 && gt_spot.is_finite() {
                candidate_truths.push(gt_spot);
            }
        }
        if let Some((parent_pack, opt)) = hydrated_opt_by_occ.get(&sym) {
            if opt.mark > 0.0 && opt.mark.is_finite() {
                candidate_truths.push(opt.mark);
            }
            let parent_spot = parent_pack.spot_f64();
            if parent_spot > 0.0 && parent_spot.is_finite() {
                candidate_truths.push(parent_spot);
            }
        }
        if candidate_truths.is_empty() {
            continue;
        }
        let (gt_spot, err) = candidate_truths
            .into_iter()
            .map(|gt| (gt, relative_error_pct(rev_spot, gt)))
            .min_by(|a, b| a.1.total_cmp(&b.1))
            .unwrap();
        report.checked_count += 1;
        report.matched_count += 1;
        report.max_rel_error_pct = report.max_rel_error_pct.max(err);
        if err <= DEXTER_MAX_REL_ERROR_PCT + BOUNDARY_TOLERANCE {
            report.passed_count += 1;
        } else {
            let k = format!("reviewed_investments.{sym}.spot_price");
            failed_keys.insert(k.to_ascii_uppercase());
            report.mismatches.push(MetricMismatch {
                key: k,
                cited: rev_spot,
                truth: Some(gt_spot),
                rel_error_pct: err,
                reason: format!(
                    "reviewed_investments spot_price {rev_spot} for {sym} deviates {err:.4}% from ground truth {gt_spot}"
                ),
            });
        }
    }

    report.passed = report.mismatches.is_empty() && report.checked_count > 0;
    report.grounding_score = if !report.passed && report.checked_count == 0 {
        0.0
    } else if report.checked_count == 0 {
        1.0
    } else {
        (report.passed_count as f64) / ((report.checked_count + report.mismatches.len().saturating_sub(report.checked_count.saturating_sub(report.passed_count))) as f64)
    };
    report
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::decimal::DecimalValue;

    fn sample_pack() -> GroundTruthPackProto {
        let mut gt = BTreeMap::new();
        gt.insert("roic_5y_median".to_string(), 20.0);
        gt.insert("zero_metric".to_string(), 0.0);
        GroundTruthPackProto {
            snapshot_id: "snap-1".to_string(),
            symbol: "NVDA".to_string(),
            as_of_utc: "2026-01-01T15:00:00Z".to_string(),
            snapshot_sha256: "abc".to_string(),
            spot_price: Some(DecimalValue::from_str_exact("100.00").unwrap()),
            numeric_ground_truth: gt,
            decision_card_json: String::new(),
            expires_at_utc: "2026-01-01T16:00:00Z".to_string(),
            hydrated_options: Vec::new(),
        }
    }

    #[test]
    fn passes_at_zero_099_and_exact_100_percent_error() {
        let pack = sample_pack();

        let mut cited = BTreeMap::new();
        cited.insert("spot_price".to_string(), 100.0);
        cited.insert("price".to_string(), 100.99);
        cited.insert("last_price".to_string(), 101.00);
        cited.insert("roic_5y_median".to_string(), 19.8); // 1.00%
        cited.insert("zero_metric".to_string(), 0.0);

        let report = verify_grounding_single(&cited, &pack);
        assert!(report.passed, "expected pass, got {:?}", report.mismatches);
        assert_eq!(report.checked_count, 5);
        assert_eq!(report.passed_count, 5);
        assert!((report.grounding_score - 1.0).abs() < 1e-9);
        assert!((report.max_rel_error_pct - 1.0).abs() < 1e-6);
    }

    #[test]
    fn fails_at_101_percent_zero_mismatch_and_nan() {
        let pack = sample_pack();

        // 1.01% error fails
        let mut cited = BTreeMap::new();
        cited.insert("spot_price".to_string(), 101.01);
        let r1 = verify_grounding_single(&cited, &pack);
        assert!(!r1.passed);
        assert!(r1.max_rel_error_pct > 1.0);
        assert_eq!(r1.mismatches.len(), 1);

        // Zero ground truth with non-zero cited fails with 100% error
        let mut cited_zero = BTreeMap::new();
        cited_zero.insert("zero_metric".to_string(), 0.01);
        let r2 = verify_grounding_single(&cited_zero, &pack);
        assert!(!r2.passed);
        assert!((r2.max_rel_error_pct - 100.0).abs() < 1e-9);

        // NaN fails
        let mut cited_nan = BTreeMap::new();
        cited_nan.insert("spot_price".to_string(), f64::NAN);
        let r3 = verify_grounding_single(&cited_nan, &pack);
        assert!(!r3.passed);
        assert_eq!(r3.grounding_score, 0.0);

        // Lowercase symbol prefix cannot evade grounding check
        let mut cited_lower = BTreeMap::new();
        cited_lower.insert("nvda.spot_price".to_string(), 150.0);
        let r4 = verify_grounding_single(&cited_lower, &pack);
        assert!(!r4.passed);
        assert_eq!(r4.matched_count, 1);
        assert_eq!(r4.mismatches.len(), 1);
    }

    #[test]
    fn filter_cited_metrics_strips_accounting_fields_and_preserves_valid_ground_truth() {
        let mut spy_gt = BTreeMap::new();
        spy_gt.insert("sma_200".to_string(), 580.0);
        let spy_pack = GroundTruthPackProto {
            snapshot_id: "gt-spy-01".to_string(),
            symbol: "SPY".to_string(),
            as_of_utc: "2026-12-05T12:00:00Z".to_string(),
            snapshot_sha256: "abc".to_string(),
            spot_price: Some(DecimalValue::from_str_exact("600.00").unwrap()),
            numeric_ground_truth: spy_gt,
            decision_card_json: String::new(),
            expires_at_utc: "2026-12-05T13:00:00Z".to_string(),
            hydrated_options: Vec::new(),
        };

        let mut soxl_gt = BTreeMap::new();
        soxl_gt.insert("sma_200".to_string(), 29.0);
        let soxl_pack = GroundTruthPackProto {
            snapshot_id: "gt-soxl-01".to_string(),
            symbol: "SOXL".to_string(),
            as_of_utc: "2026-12-05T12:00:00Z".to_string(),
            snapshot_sha256: "def".to_string(),
            spot_price: Some(DecimalValue::from_str_exact("32.50").unwrap()),
            numeric_ground_truth: soxl_gt,
            decision_card_json: String::new(),
            expires_at_utc: "2026-12-05T13:00:00Z".to_string(),
            hydrated_options: Vec::new(),
        };

        let mut raw_cited = BTreeMap::new();
        raw_cited.insert("SPY.spot_price".to_string(), 600.0);
        raw_cited.insert("SOXL.spot_price".to_string(), 32.5);
        raw_cited.insert("soxl.sma_200".to_string(), 29.0);
        raw_cited.insert("spot_price".to_string(), 600.0);
        raw_cited.insert("account.cash".to_string(), 100_000.0);
        raw_cited.insert("account.equity_nav".to_string(), 102_053.99);
        raw_cited.insert("SOXL.average_cost".to_string(), 31.25);

        let packs = vec![spy_pack, soxl_pack];
        let filtered = filter_cited_metrics(&raw_cited, &packs);
        assert_eq!(filtered.len(), 4);
        assert_eq!(filtered.get("SPY.spot_price"), Some(&600.0));
        assert_eq!(filtered.get("SOXL.spot_price"), Some(&32.5));
        assert_eq!(filtered.get("SOXL.sma_200"), Some(&29.0));
        assert_eq!(filtered.get("spot_price"), Some(&600.0));
        assert!(!filtered.contains_key("account.cash"));
        assert!(!filtered.contains_key("account.equity_nav"));
        assert!(!filtered.contains_key("SOXL.average_cost"));

        let report = verify_grounding(&filtered, &packs);
        assert!(report.passed, "expected pass, got {:?}", report.mismatches);
        assert_eq!(report.checked_count, 4);
        assert_eq!(report.matched_count, 4);
        assert!(report.missing_keys.is_empty());
        assert!((report.grounding_score - 1.0).abs() < 1e-9);
    }

    #[test]
    fn p0_6_strict_execution_grounding_blocks_empty_unknown_missing_expired_and_reviewed_mismatch() {
        use chrono::TimeZone;

        let now = Utc.with_ymd_and_hms(2026, 1, 1, 15, 30, 0).unwrap();
        let pack = sample_pack(); // NVDA spot=100, expires 2026-01-01T16:00:00Z

        // 1. Empty cited_metrics fails when trading
        let r_empty = verify_execution_grounding(&BTreeMap::new(), std::slice::from_ref(&pack), &["NVDA".into()], &[], now);
        assert!(!r_empty.passed);

        // 2. Unknown-only keys fail when trading
        let mut fake = BTreeMap::new();
        fake.insert("fake_metric".into(), 999.0);
        let r_fake = verify_execution_grounding(&fake, std::slice::from_ref(&pack), &["NVDA".into()], &[], now);
        assert!(!r_fake.passed);

        // 3. Missing GroundTruthPack for traded symbol fails
        let mut valid_nvda = BTreeMap::new();
        valid_nvda.insert("NVDA.spot_price".into(), 100.0);
        let r_missing_gt = verify_execution_grounding(&valid_nvda, std::slice::from_ref(&pack), &["MSFT".into()], &[], now);
        assert!(!r_missing_gt.passed);

        // 4. Expired GroundTruthPack fails (now = 16:05 > expires 16:00)
        let after_exp = Utc.with_ymd_and_hms(2026, 1, 1, 16, 5, 0).unwrap();
        let r_exp = verify_execution_grounding(&valid_nvda, std::slice::from_ref(&pack), &["NVDA".into()], &[], after_exp);
        assert!(!r_exp.passed);

        // 5. reviewed_investments spot_price mismatch (> 1.0%) fails
        let bad_review = vec![AutoTradeReviewedInvestmentProto {
            symbol: "NVDA".into(),
            spot_price: Some(115.0),
            ..Default::default()
        }];
        let r_rev = verify_execution_grounding(&valid_nvda, std::slice::from_ref(&pack), &["NVDA".into()], &bad_review, now);
        assert!(!r_rev.passed);

        // 6. Valid non-expired pack + verified metric + matching reviewed_investments passes!
        let good_review = vec![AutoTradeReviewedInvestmentProto {
            symbol: "NVDA".into(),
            spot_price: Some(100.5),
            ..Default::default()
        }];
        let r_ok = verify_execution_grounding(&valid_nvda, &[pack], &["NVDA".into()], &good_review, now);
        assert!(r_ok.passed, "expected pass, got {:?}", r_ok.mismatches);
    }

    #[test]
    fn hydrated_options_dexter_grounding_validates_strikes_marks_bid_ask_delta_iv_and_rejects_fabrications() {
        use chrono::TimeZone;

        let now = Utc.with_ymd_and_hms(2026, 6, 1, 15, 0, 0).unwrap();
        let mut pack = sample_pack();
        pack.spot_price = Some(DecimalValue::from_str_exact("148.50").unwrap());
        pack.expires_at_utc = "2026-06-01T16:00:00Z".to_string();
        pack.hydrated_options = vec![
            HydratedOptionContract {
                occ_symbol: "NVDA260619C00150000".to_string(),
                option_type: "CALL".to_string(),
                strike: 150.0,
                expiration: "2026-06-19".to_string(),
                dte: 18,
                bid: Some(5.10),
                ask: Some(5.30),
                mark: 5.20,
                delta: Some(0.49),
                iv: Some(0.54),
                volume: Some(1200),
                open_interest: Some(4500),
            },
            HydratedOptionContract {
                occ_symbol: "NVDA260619P00145000".to_string(),
                option_type: "PUT".to_string(),
                strike: 145.0,
                expiration: "2026-06-19".to_string(),
                dte: 18,
                bid: Some(3.90),
                ask: Some(4.10),
                mark: 4.00,
                delta: Some(-0.42),
                iv: Some(0.56),
                volume: Some(900),
                open_interest: Some(3100),
            },
        ];

        // 1. Exact & within-1% hydrated option metrics pass both verify_grounding and verify_execution_grounding
        let mut cited = BTreeMap::new();
        cited.insert("NVDA.spot_price".into(), 148.50);
        cited.insert("NVDA260619C00150000.strike".into(), 150.0);
        cited.insert("NVDA260619C00150000.mark".into(), 5.24); // +0.77% <= 1.0%
        cited.insert("NVDA260619C00150000.bid".into(), 5.10);
        cited.insert("NVDA260619C00150000.ask".into(), 5.30);
        cited.insert("NVDA260619C00150000.delta".into(), 0.49);
        cited.insert("NVDA260619C00150000.IV".into(), 0.54); // case-insensitive field lookup
        cited.insert("NVDA260619P00145000.delta".into(), -0.42); // negative PUT delta

        let filtered = filter_cited_metrics(&cited, std::slice::from_ref(&pack));
        assert_eq!(filtered.len(), 8);

        let rev_mark = vec![AutoTradeReviewedInvestmentProto {
            symbol: "NVDA260619C00150000".into(),
            asset_type: "option".into(),
            spot_price: Some(5.20),
            ..Default::default()
        }];
        let r_ok = verify_execution_grounding(
            &cited,
            std::slice::from_ref(&pack),
            &["NVDA260619C00150000".into()],
            &rev_mark,
            now,
        );
        assert!(r_ok.passed, "expected option grounding pass, got {:?}", r_ok.mismatches);
        assert_eq!(r_ok.checked_count, 9);

        // Reviewed investment citing underlying spot for an OCC symbol also passes cleanly
        let rev_underlying = vec![AutoTradeReviewedInvestmentProto {
            symbol: "NVDA260619C00150000".into(),
            asset_type: "option".into(),
            spot_price: Some(148.50),
            ..Default::default()
        }];
        let r_rev_under = verify_execution_grounding(
            &cited,
            std::slice::from_ref(&pack),
            &["NVDA260619C00150000".into()],
            &rev_underlying,
            now,
        );
        assert!(r_rev_under.passed, "expected underlying spot review pass, got {:?}", r_rev_under.mismatches);

        // Underlying-prefixed nested key `NVDA.NVDA260619P00145000.mark` also verifies traded OCC symbol
        let mut nested_cited = BTreeMap::new();
        nested_cited.insert("NVDA.NVDA260619P00145000.mark".into(), 4.00);
        let r_nested = verify_execution_grounding(
            &nested_cited,
            std::slice::from_ref(&pack),
            &["NVDA260619P00145000".into()],
            &[],
            now,
        );
        assert!(r_nested.passed, "expected nested option key pass, got {:?}", r_nested.mismatches);

        // 2. Fabricated option mark (> 1.0% error) fails closed
        let mut bad_mark = BTreeMap::new();
        bad_mark.insert("NVDA260619C00150000.mark".into(), 6.00);
        let r_bad = verify_execution_grounding(
            &bad_mark,
            std::slice::from_ref(&pack),
            &["NVDA260619C00150000".into()],
            &[],
            now,
        );
        assert!(!r_bad.passed);
        assert_eq!(r_bad.mismatches[0].key, "NVDA260619C00150000.mark");

        // 3. Wrong sign on PUT delta fails closed
        let mut bad_delta = BTreeMap::new();
        bad_delta.insert("NVDA260619P00145000.delta".into(), 0.42);
        let r_bad_delta = verify_grounding_single(&bad_delta, &pack);
        assert!(!r_bad_delta.passed);

        // 4. Unhydrated OCC contract fails closed with missing GroundTruthPack
        let r_unhydrated = verify_execution_grounding(
            &cited,
            std::slice::from_ref(&pack),
            &["NVDA260619C00200000".into()],
            &[],
            now,
        );
        assert!(!r_unhydrated.passed);

        // 5. Expired parent pack blocks option execution fail-closed
        let after_exp = Utc.with_ymd_and_hms(2026, 6, 1, 16, 5, 0).unwrap();
        let r_expired = verify_execution_grounding(
            &cited,
            &[pack],
            &["NVDA260619C00150000".into()],
            &[],
            after_exp,
        );
        assert!(!r_expired.passed);
    }
}
