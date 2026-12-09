use crate::adapters::{
    build_capital_deployment, AdapterDecision, AdapterError, CycleContext, DecisionAdapter,
};
use crate::decimal::FixedDecimal;
use crate::permission::MarketSession;
use crate::risk::{
    round_limit_price_passive, AssetType, OrderClass, OrderIntent, OrderSide, OrderType,
    PositionIntentKind,
};
use crate::symbols::{canonicalize_symbol, to_dash_alias};
use crate::wire::{
    parse_conviction_label, AutoTradeInvestmentMetricProto, AutoTradeReviewedInvestmentProto,
    AutoTradeRunAnalysisProto, AutoTradeThinkingStepProto,
};
use async_trait::async_trait;
use chrono::Utc;
use serde_json::Value;
use std::collections::BTreeMap;

/// Pure `$0`-LLM deterministic adapter for VOS-1 (`system-value-core-quant`) and
/// TOS-1 (`system-tactical-core`) read-only desk decision cards.
#[derive(Debug, Default)]
pub struct DeterministicAdapter;

impl DeterministicAdapter {
    pub fn new() -> Self {
        Self
    }
}

#[derive(Debug)]
struct ParsedDeskCard {
    model: String,
    action: String,
    target_weight_ratio: Option<FixedDecimal>,
    limit_price: Option<FixedDecimal>,
    target_price: f64,
    stop_price: f64,
    conviction: String,
    sentiment: String,
    rationale: String,
    bull_case: String,
    bear_case: String,
    extra_metrics: Vec<AutoTradeInvestmentMetricProto>,
}

fn unwrap_desk_card<'a>(card: &'a Value, default_model: &str) -> &'a Value {
    let model_keys: &[&str] = if default_model.eq_ignore_ascii_case("TOS-1") {
        &["tos1", "tos_1", "tactical", "tos_card"]
    } else {
        &["vos1", "vos_1", "value", "vos_card"]
    };
    for &k in model_keys {
        if let Some(sub) = card.get(k).filter(|v| v.is_object()) {
            return sub;
        }
    }
    if string_field(card, &["action", "decision", "verdict", "signal"]).is_some() {
        return card;
    }
    for &wrap in &["decision_card", "card", "data", "result"] {
        if let Some(sub) = card.get(wrap).filter(|v| v.is_object()) {
            return unwrap_desk_card(sub, default_model);
        }
    }
    card
}

fn parse_card(raw_card: &Value, default_model: &str) -> ParsedDeskCard {
    let card = unwrap_desk_card(raw_card, default_model);
    let model = string_field(card, &["model", "strategy", "engine"])
        .or_else(|| string_field(raw_card, &["model", "strategy", "engine"]))
        .unwrap_or_else(|| default_model.to_string());
    let action = string_field(card, &["action", "decision", "verdict", "signal"])
        .unwrap_or_else(|| "HOLD".to_string())
        .to_ascii_uppercase();

    let plan_obj = card.get("plan").filter(|v| v.is_object());
    // P1-6: Disambiguate `*_pct` percentage keys (`1.0` == 1% == `0.01`, `15.0` == 15% == `0.15`,
    // while sub-1 decimals like `0.06` remain 6% fractional weights) vs `target_weight` fraction (`0.0..=1.0`).
    let target_weight_ratio = parse_target_weight_ratio(card)
        .or_else(|| plan_obj.and_then(parse_target_weight_ratio));

    let limit_price = f64_field(card, &["limit_price", "entry_price", "entry_limit"])
        .or_else(|| {
            plan_obj.and_then(|p| f64_field(p, &["entry_limit", "limit_price", "entry_price"]))
        })
        .and_then(|v| FixedDecimal::from_f64_checked(v).ok())
        .filter(|d| d.is_positive());

    let target_price = f64_field(card, &["target_price", "fair_value", "intrinsic_value"])
        .or_else(|| {
            plan_obj.and_then(|p| f64_field(p, &["first_target", "target_price", "backstop_target"]))
        })
        .unwrap_or(0.0);
    let stop_price = f64_field(card, &["stop_price", "stop_loss"])
        .or_else(|| plan_obj.and_then(|p| f64_field(p, &["stop", "stop_price", "stop_loss"])))
        .unwrap_or(0.0);
    let conviction = string_field(card, &["conviction", "grade", "tier"])
        .unwrap_or_else(|| "MEDIUM".to_string());
    let sentiment = string_field(card, &["sentiment"]).unwrap_or_else(|| match action.as_str() {
        "BUY" | "ADD" | "ENTER" | "LONG" | "CORE" => "BULLISH".to_string(),
        "SELL" | "TRIM" | "EXIT" | "REDUCE" => "BEARISH".to_string(),
        _ => "NEUTRAL".to_string(),
    });
    let rationale = string_field(
        card,
        &["rationale", "summary", "reason", "decision_reason", "headline", "verdict_label"],
    )
    .unwrap_or_else(|| format!("{model} deterministic evaluation returned {action}."));
    let bull_case = string_field(card, &["bull_case", "thesis"])
        .unwrap_or_else(|| format!("{model} quantitative screening checks."));
    let bear_case = string_field(card, &["bear_case", "risks"])
        .unwrap_or_else(|| "Position subject to deterministic stop and drawdown limits.".to_string());

    let mut extra_metrics = Vec::new();
    if let Some(obj) = card.get("metrics").and_then(Value::as_object) {
        for (k, v) in obj {
            let val_str = match v {
                Value::Number(n) => n.to_string(),
                Value::String(s) => s.clone(),
                Value::Bool(b) => b.to_string(),
                _ => continue,
            };
            extra_metrics.push(AutoTradeInvestmentMetricProto {
                label: k.clone(),
                value: val_str,
            });
        }
    }

    ParsedDeskCard {
        model,
        action,
        target_weight_ratio,
        limit_price,
        target_price,
        stop_price,
        conviction,
        sentiment,
        rationale,
        bull_case,
        bear_case,
        extra_metrics,
    }
}

fn parse_target_weight_ratio(card: &Value) -> Option<FixedDecimal> {
    for &key in &[
        "target_weight_pct",
        "recommended_weight_pct",
        "allocation_pct",
        "position_weight_pct",
    ] {
        if let Some(raw) = f64_field(card, &[key]) {
            if !raw.is_finite() || raw < 0.0 {
                return None;
            }
            // For `*_pct` keys: values >= 1.0 (including `1.0` = 1%!) are percentage points -> divide by 100.
            // Values in (0.0, 1.0) are already fractional weights (e.g. 0.06 -> 6%).
            let ratio = if raw >= 1.0 { raw / 100.0 } else { raw };
            return FixedDecimal::from_f64_checked(ratio.min(1.0)).ok();
        }
    }
    if let Some(raw) = f64_field(card, &["target_weight"]) {
        if !raw.is_finite() || raw < 0.0 {
            return None;
        }
        let ratio = if raw > 1.0 { raw / 100.0 } else { raw };
        return FixedDecimal::from_f64_checked(ratio.min(1.0)).ok();
    }
    None
}

fn string_field(v: &Value, keys: &[&str]) -> Option<String> {
    for &k in keys {
        if let Some(val) = v.get(k) {
            if let Some(s) = val.as_str() {
                let trimmed = s.trim();
                if !trimmed.is_empty() {
                    return Some(trimmed.to_string());
                }
            } else if let Some(n) = val.as_f64() {
                return Some(format!("{n}"));
            }
        }
    }
    None
}

fn f64_field(v: &Value, keys: &[&str]) -> Option<f64> {
    for &k in keys {
        if let Some(val) = v.get(k) {
            if let Some(n) = val.as_f64() {
                return Some(n);
            }
            if let Some(s) = val.as_str() {
                if let Ok(n) = s.trim().parse::<f64>() {
                    return Some(n);
                }
            }
        }
    }
    None
}

#[async_trait]
impl DecisionAdapter for DeterministicAdapter {
    async fn decide(&self, ctx: &CycleContext) -> Result<AdapterDecision, AdapterError> {
        let spots = ctx.spot_prices_map();
        let default_model = if ctx.template.slug.contains("tactical") {
            "TOS-1"
        } else {
            "VOS-1"
        };

        let mut held_qty_by_symbol: BTreeMap<String, FixedDecimal> = BTreeMap::new();
        for pos in &ctx.account.positions {
            let sym = canonicalize_symbol(&pos.symbol);
            let cur = held_qty_by_symbol
                .get(&sym)
                .copied()
                .unwrap_or(FixedDecimal::ZERO);
            if let Ok(sum) = cur.checked_add(pos.quantity) {
                held_qty_by_symbol.insert(sym, sum);
            }
        }

        let equity_nav = ctx.account.equity_nav;
        let mut remaining_cash = ctx
            .effective_buy_funds_summary()
            .effective_available_buy_funds;
        let min_trade_notional = FixedDecimal::ONE;

        let mut symbols_to_review: Vec<String> = Vec::new();
        for sym in ctx
            .symbols
            .iter()
            .chain(ctx.desk_cards.keys())
            .chain(ctx.ground_truth.keys())
        {
            let up = canonicalize_symbol(sym);
            if !up.is_empty() && !symbols_to_review.contains(&up) {
                symbols_to_review.push(up);
            }
        }

        let mut orders = Vec::new();
        let mut reviewed_investments = Vec::new();
        let mut cited_metrics: BTreeMap<String, f64> = BTreeMap::new();
        let single_symbol = ctx.ground_truth.len() == 1;

        let active_session = ctx.market_session.as_ref().map(|m| m.session);
        let session_blocks_orders = match active_session {
            Some(MarketSession::MaintenanceBreak | MarketSession::Closed) => true,
            Some(s) if s.is_extended_hours() => !ctx.risk_policy.allow_extended_hours,
            _ => false,
        };
        let use_extended_hours = active_session.is_some_and(MarketSession::is_extended_hours)
            && ctx.risk_policy.allow_extended_hours;
        let is_overnight = active_session == Some(MarketSession::Overnight);

        for sym in &symbols_to_review {
            let dash_alias = to_dash_alias(sym);
            let gt_pack = ctx.ground_truth.get(sym).or_else(|| {
                dash_alias
                    .as_deref()
                    .and_then(|d| ctx.ground_truth.get(d))
            });
            let card_val = ctx
                .desk_cards
                .get(sym)
                .or_else(|| {
                    dash_alias
                        .as_deref()
                        .and_then(|d| ctx.desk_cards.get(d))
                })
                .cloned()
                .or_else(|| {
                    gt_pack
                        .filter(|p| !p.decision_card_json.trim().is_empty())
                        .and_then(|p| serde_json::from_str::<Value>(&p.decision_card_json).ok())
                });

            // Cite ground-truth metrics verbatim (0.0% Dexter grounding error)
            let mut key_metrics = Vec::new();
            if let Some(pack) = gt_pack {
                // Only cite a spot the platform actually verified (`spot_price: null` -> none).
                if let Some(spot_f64) = pack.spot_fixed().map(FixedDecimal::to_f64) {
                    if single_symbol {
                        cited_metrics.insert("spot_price".to_string(), spot_f64);
                    } else {
                        cited_metrics.insert(format!("{sym}.spot_price"), spot_f64);
                    }
                    key_metrics.push(AutoTradeInvestmentMetricProto {
                        label: "spot_price".to_string(),
                        value: format!("{spot_f64:.4}"),
                    });
                }
                for (mk, &mv) in &pack.numeric_ground_truth {
                    if mv.is_finite() {
                        if single_symbol {
                            cited_metrics.insert(mk.clone(), mv);
                        } else {
                            cited_metrics.insert(format!("{sym}.{mk}"), mv);
                        }
                        key_metrics.push(AutoTradeInvestmentMetricProto {
                            label: mk.clone(),
                            value: format!("{mv:.4}"),
                        });
                    }
                }
            }
            if ctx.risk_policy.allow_options {
                if let Some(chain) = ctx.option_chains.get(sym) {
                    if !chain.is_empty() {
                        let count = chain.calls.len() + chain.puts.len();
                        key_metrics.push(AutoTradeInvestmentMetricProto {
                            label: "hydrated_options_count".to_string(),
                            value: count.to_string(),
                        });
                        if let Some(call) = chain.calls.first() {
                            key_metrics.push(AutoTradeInvestmentMetricProto {
                                label: "hydrated_call".to_string(),
                                value: format!(
                                    "{} K={:.2} exp={} ({}d) mark=${:.2}",
                                    call.occ_symbol,
                                    call.strike,
                                    call.expiration,
                                    call.dte,
                                    call.mark
                                ),
                            });
                            if call.mark.is_finite() && call.mark > 0.0 {
                                cited_metrics.insert(format!("{}.mark", call.occ_symbol), call.mark);
                            }
                        }
                        if let Some(put) = chain.puts.first() {
                            key_metrics.push(AutoTradeInvestmentMetricProto {
                                label: "hydrated_put".to_string(),
                                value: format!(
                                    "{} K={:.2} exp={} ({}d) mark=${:.2}",
                                    put.occ_symbol,
                                    put.strike,
                                    put.expiration,
                                    put.dte,
                                    put.mark
                                ),
                            });
                            if put.mark.is_finite() && put.mark > 0.0 {
                                cited_metrics.insert(format!("{}.mark", put.occ_symbol), put.mark);
                            }
                        }
                    }
                }
            }

            let spot_opt = spots.get(sym).copied();
            let held_qty = held_qty_by_symbol
                .get(sym)
                .copied()
                .unwrap_or(FixedDecimal::ZERO);

            let Some(raw_card) = card_val else {
                reviewed_investments.push(AutoTradeReviewedInvestmentProto {
                    symbol: sym.clone(),
                    asset_type: "equity".to_string(),
                    instrument_label: sym.clone(),
                    outcome: "STAND_PAT".to_string(),
                    review_source: default_model.to_string(),
                    why_picked_to_review: "Configured symbol watchlist".to_string(),
                    verdict: "HOLD".to_string(),
                    sentiment: "neutral".to_string(),
                    conviction: 35,
                    spot_price: spot_opt.map(FixedDecimal::to_f64),
                    opinion_summary: "No deterministic desk decision card returned; standing pat."
                        .to_string(),
                    decision_reason: "Missing desk card -> no action.".to_string(),
                    key_metrics,
                    ..Default::default()
                });
                continue;
            };

            let card = parse_card(&raw_card, default_model);
            for em in card.extra_metrics {
                if !key_metrics.iter().any(|m| m.label == em.label) {
                    key_metrics.push(em);
                }
            }

            let limit_price = card.limit_price.or(spot_opt);
            let spot_f64 = spot_opt
                .or(limit_price)
                .map_or(0.0, FixedDecimal::to_f64);

            let mut outcome = "STAND_PAT".to_string();
            let mut decision_reason = card.rationale.clone();

            let symbol_blocked_overnight = is_overnight
                && ctx
                    .market_session
                    .as_ref()
                    .and_then(|m| {
                        m.overnight_tradable_by_symbol
                            .get(sym)
                            .or_else(|| {
                                dash_alias
                                    .as_deref()
                                    .and_then(|d| m.overnight_tradable_by_symbol.get(d))
                            })
                            .copied()
                    })
                    == Some(false);

            if session_blocks_orders {
                let sess_label = active_session.map_or("CLOSED", MarketSession::as_str);
                decision_reason = format!(
                    "Market session is {sess_label} (allow_extended_hours={}); standing pat.",
                    ctx.risk_policy.allow_extended_hours
                );
            } else if symbol_blocked_overnight {
                decision_reason = format!(
                    "Symbol {sym} is not overnight_tradable during 23/5 OVERNIGHT session; standing pat."
                );
            } else {
                match card.action.as_str() {
                    "BUY" | "ADD" | "ENTER" | "LONG" | "CORE" => {
                        if ctx.risk_policy.require_bracket_on_entry && use_extended_hours {
                            decision_reason = format!(
                                "Extended-hours opening equity entries are blocked while require_bracket_on_entry=true (native brackets require Regular hours); standing pat on {sym}."
                            );
                        } else {
                            // P1-9: passively round the limit to a valid tick (BUY rounds down).
                            let buy_px = limit_price.filter(|p| p.is_positive()).and_then(|p| {
                                round_limit_price_passive(AssetType::Equity, sym, OrderSide::Buy, p)
                                    .ok()
                                    .filter(|r| r.is_positive())
                            });
                            if let Some(px) = buy_px {
                                // Derive broker-native bracket TP/SL legs from verified desk card prices.
                                let bracket_legs = if ctx.risk_policy.require_bracket_on_entry {
                                    let tp_opt = (card.target_price.is_finite()
                                        && card.target_price > 0.0)
                                        .then(|| {
                                            FixedDecimal::from_f64_checked(card.target_price).ok()
                                        })
                                        .flatten()
                                        .and_then(|d| {
                                            round_limit_price_passive(
                                                AssetType::Equity,
                                                sym,
                                                OrderSide::Sell,
                                                d,
                                            )
                                            .ok()
                                        });
                                    let sl_opt = (card.stop_price.is_finite()
                                        && card.stop_price > 0.0)
                                        .then(|| {
                                            FixedDecimal::from_f64_checked(card.stop_price).ok()
                                        })
                                        .flatten()
                                        .and_then(|d| {
                                            round_limit_price_passive(
                                                AssetType::Equity,
                                                sym,
                                                OrderSide::Buy,
                                                d,
                                            )
                                            .ok()
                                        });
                                    match (tp_opt, sl_opt) {
                                        (Some(tp), Some(sl)) if sl < px && px < tp => {
                                            Some((tp, sl))
                                        }
                                        _ => None,
                                    }
                                } else {
                                    None
                                };

                                if ctx.risk_policy.require_bracket_on_entry
                                    && bracket_legs.is_none()
                                {
                                    decision_reason = format!(
                                        "Desk card for {sym} lacks valid target_price ({:.2}) / stop_price ({:.2}) around entry {px} required for mandatory broker-native bracket; standing pat.",
                                        card.target_price, card.stop_price
                                    );
                                } else {
                                    let desired_ratio = card
                                        .target_weight_ratio
                                        .unwrap_or(ctx.risk_policy.max_single_position_pct)
                                        .min(ctx.risk_policy.max_single_position_pct);

                                    let target_value = equity_nav
                                        .checked_mul(desired_ratio)
                                        .unwrap_or(FixedDecimal::ZERO);
                                    let current_value = held_qty
                                        .checked_mul(spot_opt.unwrap_or(px))
                                        .unwrap_or(FixedDecimal::ZERO);
                                    let delta_value = target_value
                                        .checked_sub(current_value)
                                        .unwrap_or(FixedDecimal::ZERO)
                                        .min(remaining_cash);

                                    if delta_value >= min_trade_notional {
                                        let raw_shares = delta_value
                                            .checked_div(px)
                                            .unwrap_or(FixedDecimal::ZERO);
                                        let shares = raw_shares
                                            .floor_units_non_negative()
                                            .unwrap_or(FixedDecimal::ZERO);

                                        if shares >= FixedDecimal::ONE {
                                            let est_notional =
                                                shares.checked_mul(px).unwrap_or(delta_value);
                                            remaining_cash = remaining_cash
                                                .checked_sub(est_notional)
                                                .unwrap_or(FixedDecimal::ZERO);
                                            outcome = "ORDER_PROPOSED".to_string();
                                            let (order_class, tp_px, sl_px, tif, tag) =
                                                if let Some((tp, sl)) = bracket_legs {
                                                    (
                                                        Some(OrderClass::Bracket),
                                                        Some(tp),
                                                        Some(sl),
                                                        Some("gtc".to_string()),
                                                        format!(
                                                            " [BRACKET GTC TP={tp} SL={sl}]"
                                                        ),
                                                    )
                                                } else if use_extended_hours {
                                                    (
                                                        None,
                                                        None,
                                                        None,
                                                        Some("day".to_string()),
                                                        " [EXTENDED_HOURS DAY]".to_string(),
                                                    )
                                                } else {
                                                    (None, None, None, None, String::new())
                                                };
                                            decision_reason = format!(
                                                "{} BUY {} share(s) of {} @ limit {}{} (target weight {}). {}",
                                                card.model,
                                                shares,
                                                sym,
                                                px,
                                                tag,
                                                desired_ratio,
                                                card.rationale
                                            );
                                            orders.push(OrderIntent {
                                                client_order_id: String::new(),
                                                symbol: sym.clone(),
                                                asset_type: AssetType::Equity,
                                                side: OrderSide::Buy,
                                                order_type: OrderType::Limit,
                                                quantity: shares,
                                                limit_price: Some(px),
                                                stop_price: None,
                                                option_type: None,
                                                strike: None,
                                                expiration: None,
                                                position_intent: Some(
                                                    PositionIntentKind::BuyToOpen,
                                                ),
                                                extended_hours: use_extended_hours
                                                    && bracket_legs.is_none(),
                                                time_in_force: tif,
                                                order_class,
                                                take_profit_price: tp_px,
                                                stop_loss_price: sl_px,
                                                stop_loss_limit_price: None,
                                                rationale: decision_reason.clone(),
                                            });
                                        } else {
                                            decision_reason = format!(
                                                "Target delta {delta_value} below 1 share at limit {px}; standing pat."
                                            );
                                        }
                                    } else {
                                        decision_reason = format!(
                                            "Position already at/above target weight {desired_ratio} or insufficient cash; standing pat."
                                        );
                                    }
                                }
                            } else {
                                decision_reason =
                                    "No valid positive spot/limit price available; standing pat."
                                        .to_string();
                            }
                        }
                    }
                    "SELL" | "TRIM" | "EXIT" | "REDUCE" => {
                        if held_qty.is_positive() {
                            // P1-9: passively round the limit to a valid tick (SELL rounds up).
                            let sell_px = limit_price.filter(|p| p.is_positive()).and_then(|p| {
                                round_limit_price_passive(
                                    AssetType::Equity,
                                    sym,
                                    OrderSide::Sell,
                                    p,
                                )
                                .ok()
                            });
                            if let Some(px) = sell_px {
                                let target_qty = if card.action == "EXIT" {
                                    FixedDecimal::ZERO
                                } else if let Some(ratio) = card.target_weight_ratio {
                                    let target_val = equity_nav
                                        .checked_mul(ratio)
                                        .unwrap_or(FixedDecimal::ZERO);
                                    target_val
                                        .checked_div(px)
                                        .and_then(FixedDecimal::floor_units_non_negative)
                                        .unwrap_or(FixedDecimal::ZERO)
                                } else {
                                    FixedDecimal::ZERO
                                };

                                let raw_sell = held_qty
                                    .checked_sub(target_qty)
                                    .unwrap_or(FixedDecimal::ZERO);
                                let sell_shares = raw_sell
                                    .floor_units_non_negative()
                                    .unwrap_or(FixedDecimal::ZERO)
                                    .min(held_qty);

                                if sell_shares >= FixedDecimal::ONE {
                                    outcome = "ORDER_PROPOSED".to_string();
                                    let ext_tag = if use_extended_hours {
                                        " [EXTENDED_HOURS DAY]"
                                    } else {
                                        ""
                                    };
                                    decision_reason = format!(
                                        "{} {} {} share(s) of {} @ limit {}{}. {}",
                                        card.model,
                                        card.action,
                                        sell_shares,
                                        sym,
                                        px,
                                        ext_tag,
                                        card.rationale
                                    );
                                    orders.push(OrderIntent {
                                        client_order_id: String::new(),
                                        symbol: sym.clone(),
                                        asset_type: AssetType::Equity,
                                        side: OrderSide::Sell,
                                        order_type: OrderType::Limit,
                                        quantity: sell_shares,
                                        limit_price: Some(px),
                                        stop_price: None,
                                        option_type: None,
                                        strike: None,
                                        expiration: None,
                                        position_intent: Some(PositionIntentKind::SellToClose),
                                        extended_hours: use_extended_hours,
                                        time_in_force: use_extended_hours
                                            .then(|| "day".to_string()),
                                        order_class: None,
                                        take_profit_price: None,
                                        stop_loss_price: None,
                                        stop_loss_limit_price: None,
                                        rationale: decision_reason.clone(),
                                    });
                                } else {
                                    decision_reason =
                                        "Sell delta below 1 share; standing pat.".to_string();
                                }
                            }
                        } else {
                            decision_reason = format!(
                                "Card action {} ignored because held quantity is 0 (long-only).",
                                card.action
                            );
                        }
                    }
                    _ => {
                        // HOLD / STAND_PAT / WATCH / PASS -> first-class stand-pat
                        outcome = "STAND_PAT".to_string();
                    }
                }
            }

            reviewed_investments.push(AutoTradeReviewedInvestmentProto {
                symbol: sym.clone(),
                asset_type: "equity".to_string(),
                instrument_label: sym.clone(),
                option_type: String::new(),
                strike: None,
                expiration: String::new(),
                outcome,
                review_source: card.model.clone(),
                why_picked_to_review: format!("{} deterministic policy review", card.model),
                verdict: card.action.clone(),
                sentiment: card.sentiment.to_ascii_lowercase(),
                conviction: parse_conviction_label(&card.conviction),
                spot_price: (spot_f64 > 0.0).then_some(spot_f64),
                target_price: (card.target_price > 0.0).then_some(card.target_price),
                stop_price: (card.stop_price > 0.0).then_some(card.stop_price),
                opinion_summary: card.rationale,
                bull_case: card.bull_case,
                bear_case: card.bear_case,
                decision_reason,
                key_metrics,
            });
        }

        let capital_deployment = Some(build_capital_deployment(&ctx.account, &orders));
        let thinking_process = vec![
            AutoTradeThinkingStepProto {
                step: 1,
                phase: "GROUND_TRUTH".to_string(),
                title: "Ingest Read-Only GroundTruthPacks & Desk Cards".to_string(),
                reasoning: format!(
                    "Loaded {} symbol(s) under deterministic template `{}` with zero LLM calls.",
                    reviewed_investments.len(),
                    ctx.template.slug
                ),
                conclusion: format!(
                    "Cited {} ground-truth metric(s) verbatim (0.0% numerical drift).",
                    cited_metrics.len()
                ),
            },
            AutoTradeThinkingStepProto {
                step: 2,
                phase: "SIZING_AND_EXECUTION".to_string(),
                title: "Compute Fixed-Point Target Deltas & Limit Orders".to_string(),
                reasoning: format!(
                    "Evaluated portfolio equity NAV {} and cash {} against max single-position cap {}.",
                    ctx.account.equity_nav,
                    ctx.account.cash,
                    ctx.risk_policy.max_single_position_pct
                ),
                conclusion: if orders.is_empty() {
                    "Standing pat with 0 orders proposed.".to_string()
                } else {
                    format!("Proposed {} strictly LIMIT order(s).", orders.len())
                },
            },
        ];

        let run_analysis = AutoTradeRunAnalysisProto {
            schema_version: 1,
            run_id: ctx.run_id.clone(),
            portfolio_id: ctx.agent_id.clone(),
            decision_mode: "deterministic_desk".to_string(),
            capital_deployment,
            reviewed_investments,
            thinking_process,
            generated_at_utc: Utc::now().to_rfc3339(),
        };

        Ok(AdapterDecision {
            orders,
            order_adjustments: Vec::new(),
            run_analysis,
            cited_metrics,
            ground_truth_snapshot_id: ctx.primary_ground_truth_snapshot_id(),
        })
    }

    fn name(&self) -> &'static str {
        "deterministic"
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::decimal::DecimalValue;
    use crate::risk::{AccountSnapshot, PositionSnapshot, RiskPolicy};
    use crate::templates::get_bundled_template;
    use crate::wire::GroundTruthPackProto;
    use serde_json::json;

    fn fd(s: &str) -> FixedDecimal {
        FixedDecimal::from_str_exact(s).unwrap()
    }

    fn make_ctx(slug: &str, card: Value, held_qty: Option<&str>) -> CycleContext {
        let template = get_bundled_template(slug).unwrap();
        let risk_policy =
            RiskPolicy::from_template_and_overrides(&template.risk_profile, &Default::default())
                .unwrap();

        let mut gt_metrics = BTreeMap::new();
        gt_metrics.insert("roic_5y_median".to_string(), 24.5);
        gt_metrics.insert("margin_of_safety_pct".to_string(), 32.0);

        let mut gt = BTreeMap::new();
        gt.insert(
            "NVDA".to_string(),
            GroundTruthPackProto {
                snapshot_id: "gt-nvda-01".to_string(),
                symbol: "NVDA".to_string(),
                as_of_utc: "2026-01-01T15:00:00Z".to_string(),
                snapshot_sha256: "deadbeef".to_string(),
                spot_price: Some(DecimalValue::from_str_exact("100.00").unwrap()),
                numeric_ground_truth: gt_metrics,
                decision_card_json: String::new(),
                expires_at_utc: "2026-01-01T16:00:00Z".to_string(),
                hydrated_options: Vec::new(),
            },
        );

        let mut desk_cards = BTreeMap::new();
        desk_cards.insert("NVDA".to_string(), card);

        let positions = held_qty
            .map(|q| {
                let qty = fd(q);
                vec![PositionSnapshot {
                    symbol: "NVDA".to_string(),
                    asset_type: AssetType::Equity,
                    quantity: qty,
                    avg_cost: fd("95"),
                    mark_price: fd("100"),
                    market_value: qty.checked_mul(fd("100")).unwrap(),
                    unrealized_pnl: qty.checked_mul(fd("5")).unwrap(),
                    option_type: None,
                    strike: None,
                    expiration: None,
                }]
            })
            .unwrap_or_default();

        CycleContext {
            run_id: "run-test-1".to_string(),
            agent_id: "agent-det-1".to_string(),
            template,
            account: AccountSnapshot {
                as_of_utc: "2026-01-01T15:00:00Z".to_string(),
                equity_nav: fd("10000"),
                cash: fd("10000"),
                buying_power: fd("10000"),
                last_equity: fd("10000"),
                positions,
                ..Default::default()
            },
            open_orders: Vec::new(),
            quotes: BTreeMap::new(),
            ground_truth: gt,
            desk_cards,
            symbols: vec!["NVDA".to_string()],
            benchmark_symbol: "SPY".to_string(),
            risk_policy,
            market_session: None,
            permission_summary: None,
            permission_feedback: Vec::new(),
            unprotected_holdings: Vec::new(),
            wash_sale_cooldowns: Vec::new(),
            watched_symbols: Vec::new(),
            option_chains: BTreeMap::new(),
        }
    }

    #[tokio::test]
    async fn vos1_buy_emits_exact_limit_order_and_grounded_analysis() {
        let card = json!({
            "model": "VOS-1",
            "action": "BUY",
            "target_weight_pct": 0.06,
            "limit_price": 100.0,
            "target_price": 145.0,
            "stop_price": 88.0,
            "conviction": "GRADE_A",
            "rationale": "Quality Grade A with 32% margin of safety."
        });
        let ctx = make_ctx("value-core-quant", card, None);
        let decision = DeterministicAdapter::new().decide(&ctx).await.unwrap();

        assert_eq!(decision.orders.len(), 1);
        let o = &decision.orders[0];
        assert_eq!(o.symbol, "NVDA");
        assert_eq!(o.side, OrderSide::Buy);
        assert_eq!(o.order_type, OrderType::Limit);
        // 6% of $10,000 = $600 / $100 = 6 shares
        assert_eq!(o.quantity, fd("6"));
        assert_eq!(o.limit_price, Some(fd("100")));
        assert_eq!(decision.run_analysis.decision_mode, "deterministic_desk");
        assert_eq!(decision.ground_truth_snapshot_id, "gt-nvda-01");
        assert_eq!(decision.cited_metrics.get("spot_price"), Some(&100.0));
        assert_eq!(decision.cited_metrics.get("roic_5y_median"), Some(&24.5));
    }

    #[tokio::test]
    async fn tos1_buy_and_stand_pat_hold_work_cleanly() {
        // TOS-1 breakout BUY (15% target weight -> 15 shares at $100)
        let buy_card = json!({
            "model": "TOS-1",
            "action": "BUY",
            "target_weight_pct": 15.0,
            "entry_price": 100.0,
            "stop_price": 93.0,
            "target_price": 120.0,
            "rationale": "8-point trend template + 1.6x volume breakout."
        });
        let ctx_buy = make_ctx("tactical-core", buy_card, None);
        let d_buy = DeterministicAdapter::new().decide(&ctx_buy).await.unwrap();
        assert_eq!(d_buy.orders.len(), 1);
        assert_eq!(d_buy.orders[0].quantity, fd("15"));
        assert_eq!(d_buy.orders[0].order_type, OrderType::Limit);

        // Stand-pat HOLD -> zero orders
        let hold_card = json!({
            "model": "TOS-1",
            "action": "HOLD",
            "rationale": "Base still forming; stand pat."
        });
        let ctx_hold = make_ctx("tactical-core", hold_card, None);
        let d_hold = DeterministicAdapter::new().decide(&ctx_hold).await.unwrap();
        assert!(d_hold.orders.is_empty());
        assert_eq!(
            d_hold
                .run_analysis
                .capital_deployment
                .as_ref()
                .unwrap()
                .posture,
            "STAND_PAT"
        );
    }

    #[tokio::test]
    async fn target_weight_pct_one_point_zero_scales_to_one_percent_not_hundred_percent() {
        let one_pct_card = json!({
            "model": "VOS-1",
            "action": "BUY",
            "target_weight_pct": 1.0,
            "limit_price": 100.0,
            "target_price": 120.0,
            "stop_price": 90.0,
            "rationale": "1% starter sizing."
        });
        let ctx = make_ctx("value-core-quant", one_pct_card, None);
        let d = DeterministicAdapter::new().decide(&ctx).await.unwrap();
        assert_eq!(d.orders.len(), 1);
        // 1% of $10,000 = $100 -> 1 share at $100 (NEVER 100% / 100 shares!)
        assert_eq!(d.orders[0].quantity, fd("1"));
        assert_eq!(d.orders[0].order_class, Some(OrderClass::Bracket));
        assert_eq!(d.orders[0].time_in_force.as_deref(), Some("gtc"));
        assert_eq!(d.orders[0].take_profit_price, Some(fd("120.00")));
        assert_eq!(d.orders[0].stop_loss_price, Some(fd("90.00")));
    }

    #[tokio::test]
    async fn p1_9_deterministic_adapter_rounds_raw_float_spots_to_valid_market_ticks() {
        let buy_card = json!({
            "model": "VOS-1",
            "action": "BUY",
            "target_weight_pct": 0.10,
            "target_price": 150.4567,
            "stop_price": 112.1234,
            "rationale": "Raw float spot test."
        });
        let mut ctx = make_ctx("value-core-quant", buy_card, None);
        ctx.ground_truth.insert(
            "NVDA".to_string(),
            GroundTruthPackProto {
                snapshot_id: "gt-nvda-raw".to_string(),
                symbol: "NVDA".to_string(),
                as_of_utc: Utc::now().to_rfc3339(),
                snapshot_sha256: "abc".to_string(),
                spot_price: Some(DecimalValue::from_str_exact("125.4567").unwrap()),
                numeric_ground_truth: BTreeMap::new(),
                decision_card_json: String::new(),
                expires_at_utc: (Utc::now() + chrono::Duration::hours(1)).to_rfc3339(),
                hydrated_options: Vec::new(),
            },
        );
        let d_buy = DeterministicAdapter::new().decide(&ctx).await.unwrap();
        assert_eq!(d_buy.orders.len(), 1);
        assert_eq!(d_buy.orders[0].limit_price, Some(fd("125.45")));
        assert!(d_buy.orders[0].limit_price.unwrap().is_tick_aligned(fd("0.01")));

        // Verify Stage A accepts it (never INVALID_PRICE_TICK!)
        let eval_buy = crate::risk::evaluate_order_batch(
            &RiskPolicy::default(),
            &ctx.account,
            &ctx.spot_prices_map(),
            d_buy.orders,
        );
        assert_eq!(eval_buy.approved.len(), 1, "{:?}", eval_buy.rejected);

        // SELL rounds UP passively
        ctx.account.positions.push(PositionSnapshot {
            symbol: "NVDA".into(),
            asset_type: AssetType::Equity,
            quantity: fd("5"),
            avg_cost: fd("100"),
            mark_price: fd("125.4512"),
            market_value: fd("627.25"),
            unrealized_pnl: fd("127.25"),
            option_type: None,
            strike: None,
            expiration: None,
        });
        ctx.desk_cards.insert(
            "NVDA".into(),
            json!({
                "model": "TOS-1",
                "action": "EXIT",
                "rationale": "Exit at raw spot."
            }),
        );
        ctx.ground_truth.get_mut("NVDA").unwrap().spot_price =
            Some(DecimalValue::from_str_exact("125.4512").unwrap());
        let d_sell = DeterministicAdapter::new().decide(&ctx).await.unwrap();
        assert_eq!(d_sell.orders.len(), 1);
        assert_eq!(d_sell.orders[0].limit_price, Some(fd("125.46")));
    }

    #[tokio::test]
    async fn deterministic_adapter_respects_overnight_extended_hours_and_maintenance_break() {
        let buy_card = json!({
            "model": "VOS-1",
            "action": "BUY",
            "target_weight_pct": 0.10,
            "limit_price": 100.0,
            "rationale": "Strong compounder setup."
        });

        // 1. Default require_bracket_on_entry=true stands pat on Overnight opening BUY!
        let mut ctx = make_ctx("value-core-quant", buy_card.clone(), None);
        let mut ov_map = BTreeMap::new();
        ov_map.insert("NVDA".to_string(), true);
        ctx.market_session = Some(crate::adapters::MarketSessionContext {
            session_phase: "overnight".to_string(),
            session: MarketSession::Overnight,
            can_trade_equities: true,
            can_trade_options: false,
            is_extended_hours: true,
            schedule_mode: "23_5".to_string(),
            overnight_tradable_by_symbol: ov_map,
        });
        let d_ov_blocked = DeterministicAdapter::new().decide(&ctx).await.unwrap();
        assert!(d_ov_blocked.orders.is_empty());

        // 1b. Explicit opt-out require_bracket_on_entry=false -> LIMIT + DAY + extended_hours=true + whole share
        ctx.risk_policy.require_bracket_on_entry = false;
        let d_ov = DeterministicAdapter::new().decide(&ctx).await.unwrap();
        assert_eq!(d_ov.orders.len(), 1);
        assert_eq!(d_ov.orders[0].order_type, OrderType::Limit);
        assert!(d_ov.orders[0].extended_hours);
        assert_eq!(d_ov.orders[0].time_in_force.as_deref(), Some("day"));
        assert!(d_ov.orders[0].quantity.is_whole_integer());

        // 2. Overnight with NVDA overnight_tradable=false -> filtered out (stands pat)
        ctx.market_session
            .as_mut()
            .unwrap()
            .overnight_tradable_by_symbol
            .insert("NVDA".to_string(), false);
        let d_not_ov = DeterministicAdapter::new().decide(&ctx).await.unwrap();
        assert!(d_not_ov.orders.is_empty());

        // 3. MaintenanceBreak -> stands pat cleanly
        ctx.market_session = Some(crate::adapters::MarketSessionContext {
            session_phase: "maintenance_break".to_string(),
            session: MarketSession::MaintenanceBreak,
            can_trade_equities: false,
            can_trade_options: false,
            is_extended_hours: false,
            schedule_mode: "23_5".to_string(),
            overnight_tradable_by_symbol: BTreeMap::new(),
        });
        let d_mb = DeterministicAdapter::new().decide(&ctx).await.unwrap();
        assert!(d_mb.orders.is_empty());

        // 4. Closed -> stands pat cleanly
        ctx.market_session.as_mut().unwrap().session = MarketSession::Closed;
        ctx.market_session.as_mut().unwrap().session_phase = "closed".to_string();
        let d_closed = DeterministicAdapter::new().decide(&ctx).await.unwrap();
        assert!(d_closed.orders.is_empty());
    }

    #[tokio::test]
    async fn deterministic_adapter_supports_vos1_core_and_tos1_nested_plan_cards() {
        // 1. TOS-1 raw TacticalCard shape with nested plan.{entry_limit, stop, first_target, position_weight_pct}
        let tos_card = json!({
            "kind": "tactical",
            "verdict": "ENTER",
            "headline": "Enter NVDA breakout above pivot.",
            "plan": {
                "entry_limit": 100.0,
                "stop": 93.0,
                "first_target": 114.0,
                "position_weight_pct": 12.0
            }
        });
        let ctx_tos = make_ctx("system-tactical-core", tos_card, None);
        let dec_tos = DeterministicAdapter::new().decide(&ctx_tos).await.unwrap();
        assert_eq!(dec_tos.orders.len(), 1);
        assert_eq!(dec_tos.orders[0].order_class, Some(OrderClass::Bracket));
        assert_eq!(
            dec_tos.orders[0].take_profit_price,
            Some(FixedDecimal::from_str_exact("114.00").unwrap())
        );
        assert_eq!(
            dec_tos.orders[0].stop_loss_price,
            Some(FixedDecimal::from_str_exact("93.00").unwrap())
        );

        // 2. VOS-1 CORE verdict (benchmark allocation when require_bracket_on_entry=false)
        let vos_core = json!({
            "model": "VOS-1",
            "verdict": "CORE",
            "target_weight_pct": 15.0,
            "limit_price": 100.0,
            "rationale": "Benchmark core allocation."
        });
        let mut ctx_core = make_ctx("system-value-core-quant", vos_core, None);
        ctx_core.risk_policy.require_bracket_on_entry = false;
        let dec_core = DeterministicAdapter::new().decide(&ctx_core).await.unwrap();
        assert_eq!(dec_core.orders.len(), 1);
        assert_eq!(dec_core.orders[0].side, OrderSide::Buy);
    }
}
