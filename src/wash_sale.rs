//! Deterministic opposite-side wash-trade cross guard (always-ON) and IRS 30-day wash-sale
//! realized-loss protection (`block` default | `warn` | `off`).

use crate::broker::alpaca::parse_occ_option_symbol_full;
use crate::broker::{BrokerFill, OpenOrder};
use crate::decimal::FixedDecimal;
use crate::risk::{AssetType, OrderIntent, OrderSide, OrderType};
use crate::symbols::{canonicalize_symbol, symbols_equal};
use chrono::{DateTime, Days, NaiveDate, Utc};
use chrono_tz::America::New_York;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, VecDeque};

/// IRS Section 1091 wash-sale window in calendar days after the losing closing sale date.
/// Day 0 = loss sale date; Days 1..=30 = wash-sale window; Day 31 = first safe re-entry date.
pub const IRS_WASH_SALE_WINDOW_DAYS: i64 = 30;

/// Configurable IRS 30-day wash-sale protection mode.
///
/// Defaults to [`WashSalePolicy::Block`] fail-closed so taxable accounts never trigger accidental
/// wash-sale disallowances unless explicitly changed to `warn` in UI/config (or `off` in tests).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum WashSalePolicy {
    /// Reject opening `BUY` / `BUY_TO_OPEN` orders for 30 calendar days after a realized loss.
    #[default]
    Block,
    /// Allow orders while surfacing active cooldowns prominently in `CycleContext` / AI prompt.
    Warn,
    /// Disabled (opt-out / unit tests only).
    Off,
}

impl WashSalePolicy {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Block => "block",
            Self::Warn => "warn",
            Self::Off => "off",
        }
    }

    pub fn parse_str(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "block" => Ok(Self::Block),
            "warn" => Ok(Self::Warn),
            "off" => Ok(Self::Off),
            other => Err(format!(
                "invalid wash_sale_policy {other:?}; expected \"block\", \"warn\", or \"off\""
            )),
        }
    }

    #[inline]
    pub fn strictness_rank(self) -> u8 {
        match self {
            Self::Off => 0,
            Self::Warn => 1,
            Self::Block => 2,
        }
    }

    /// Return the stricter of two wash-sale policies (`Block > Warn > Off`).
    /// Used so gateway-enforced `block` always overrides a looser agent `warn` setting.
    #[inline]
    pub fn stricter(self, other: Self) -> Self {
        if self.strictness_rank() >= other.strictness_rank() {
            self
        } else {
            other
        }
    }
}

/// Durable realized-loss close record persisted in `AgentRuntimeState` and merged with live broker
/// fill history on every cycle (survives restarts, DB wipes, and corrupt state quarantine).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WashSaleLossRecord {
    pub symbol: String,
    pub underlying: String,
    #[serde(default)]
    pub is_call_option: bool,
    #[serde(default)]
    pub is_put_option: bool,
    pub fill_id: String,
    pub loss_executed_at_utc: String,
    pub realized_pnl: FixedDecimal,
}

/// Active IRS 30-day wash-sale cooldown surfaced to Stage A risk checks and AI prompts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WashSaleCooldown {
    pub symbol: String,
    pub underlying: String,
    pub is_call_option: bool,
    pub is_put_option: bool,
    pub last_loss_date_utc: String,
    /// US Eastern (`America/New_York`) calendar date of the losing close (`YYYY-MM-DD`).
    pub loss_date_et: String,
    /// First US Eastern calendar date safe for re-entry (`loss_date_et + 31 days`, `YYYY-MM-DD`).
    pub safe_reentry_date: String,
    pub realized_loss: FixedDecimal,
}

fn classify_symbol(raw_symbol: &str, asset_type_hint: Option<AssetType>) -> (String, String, bool, bool) {
    let canonical = canonicalize_symbol(raw_symbol);
    if let Some((root, opt_type, _, _)) = parse_occ_option_symbol_full(&canonical) {
        let underlying = canonicalize_symbol(&root);
        let is_call = opt_type.eq_ignore_ascii_case("CALL");
        let is_put = opt_type.eq_ignore_ascii_case("PUT");
        return (canonical, underlying, is_call, is_put);
    }
    if asset_type_hint == Some(AssetType::Option) {
        return (canonical.clone(), canonical, false, false);
    }
    (canonical.clone(), canonical, false, false)
}

fn parse_utc_timestamp(raw: &str) -> Option<DateTime<Utc>> {
    let clean = raw.trim();
    if clean.is_empty() {
        return None;
    }
    if let Ok(dt) = DateTime::parse_from_rfc3339(clean) {
        return Some(dt.with_timezone(&Utc));
    }
    if let Ok(d) = NaiveDate::parse_from_str(clean, "%Y-%m-%d") {
        return d
            .and_hms_opt(16, 0, 0)
            .map(|ndt| DateTime::<Utc>::from_naive_utc_and_offset(ndt, Utc));
    }
    None
}

/// Reconstruct realized-loss closing sells from chronological [`BrokerFill`] history via FIFO lot
/// matching (falling back to explicit negative `fill.realized_pnl` when the opening buy lot fell
/// outside the fetched broker fill window).
pub fn extract_realized_loss_records_from_fills(fills: &[BrokerFill]) -> Vec<WashSaleLossRecord> {
    #[derive(Clone)]
    struct TimedFill<'a> {
        ts: DateTime<Utc>,
        side_rank: u8,
        fill: &'a BrokerFill,
    }

    let mut ordered: Vec<TimedFill<'_>> = fills
        .iter()
        .filter_map(|f| {
            let ts = parse_utc_timestamp(&f.executed_at_utc)?;
            if !f.quantity.is_positive() || !f.fill_price.is_positive() {
                return None;
            }
            let side_rank = match f.side {
                OrderSide::Buy => 0,
                OrderSide::Sell => 1,
            };
            Some(TimedFill {
                ts,
                side_rank,
                fill: f,
            })
        })
        .collect();

    ordered.sort_by(|a, b| {
        a.ts.cmp(&b.ts)
            .then_with(|| a.side_rank.cmp(&b.side_rank))
            .then_with(|| a.fill.client_fill_id.cmp(&b.fill.client_fill_id))
    });

    let mut long_lots: BTreeMap<String, VecDeque<(FixedDecimal, FixedDecimal)>> = BTreeMap::new();
    let mut losses = Vec::new();

    for item in ordered {
        let f = item.fill;
        let (canonical, underlying, is_call, is_put) = classify_symbol(&f.symbol, Some(f.asset_type));
        if canonical.is_empty() {
            continue;
        }
        let mult = if f.asset_type == AssetType::Option || is_call || is_put {
            FixedDecimal::HUNDRED
        } else {
            FixedDecimal::ONE
        };

        match f.side {
            OrderSide::Buy => {
                long_lots
                    .entry(canonical)
                    .or_default()
                    .push_back((f.quantity, f.fill_price));
            }
            OrderSide::Sell => {
                let mut matched_any = false;
                let mut realized = FixedDecimal::ZERO;

                if let Some(queue) = long_lots.get_mut(&canonical) {
                    let mut rem = f.quantity;
                    while rem.is_positive() {
                        let Some((mut lot_qty, lot_px)) = queue.pop_front() else {
                            break;
                        };
                        let matched = rem.min(lot_qty);
                        matched_any = true;
                        if let Ok(diff) = f.fill_price.checked_sub(lot_px) {
                            if let Ok(pnl_unit) = diff.checked_mul(matched) {
                                if let Ok(pnl_usd) = pnl_unit.checked_mul(mult) {
                                    realized = realized.checked_add(pnl_usd).unwrap_or(realized);
                                }
                            }
                        }
                        rem = rem.checked_sub(matched).unwrap_or(FixedDecimal::ZERO);
                        lot_qty = lot_qty.checked_sub(matched).unwrap_or(FixedDecimal::ZERO);
                        if lot_qty.is_positive() {
                            queue.push_front((lot_qty, lot_px));
                        }
                    }
                }

                // If opening lot was outside the fetched window, honor explicit negative broker realized_pnl.
                let effective_pnl = if matched_any {
                    realized
                } else {
                    f.realized_pnl
                };
                if effective_pnl.is_negative() {
                    losses.push(WashSaleLossRecord {
                        symbol: canonical,
                        underlying,
                        is_call_option: is_call,
                        is_put_option: is_put,
                        fill_id: if f.client_fill_id.trim().is_empty() {
                            f.broker_order_ref.clone()
                        } else {
                            f.client_fill_id.clone()
                        },
                        loss_executed_at_utc: item.ts.to_rfc3339(),
                        realized_pnl: effective_pnl,
                    });
                }
            }
        }
    }

    losses
}

/// Reconstruct active IRS 30-day wash-sale cooldowns from live broker fill history + local ledger
/// as of `now_utc`.
pub fn reconstruct_wash_sale_cooldowns(
    fills: &[BrokerFill],
    persisted_losses: &[WashSaleLossRecord],
    now_utc: DateTime<Utc>,
) -> Vec<WashSaleCooldown> {
    let mut combined = extract_realized_loss_records_from_fills(fills);
    combined.extend(persisted_losses.iter().cloned());

    type CooldownKey = (String, String, bool, bool);
    let today_et = now_utc.with_timezone(&New_York).date_naive();
    let mut latest_by_key: BTreeMap<CooldownKey, (DateTime<Utc>, WashSaleCooldown)> =
        BTreeMap::new();

    for ev in combined {
        if !ev.realized_pnl.is_negative() {
            continue;
        }
        let Some(loss_dt) = parse_utc_timestamp(&ev.loss_executed_at_utc) else {
            continue;
        };
        if loss_dt > now_utc {
            continue;
        }
        let sale_date_et = loss_dt.with_timezone(&New_York).date_naive();
        let days_elapsed = (today_et - sale_date_et).num_days();
        if !(0..=IRS_WASH_SALE_WINDOW_DAYS).contains(&days_elapsed) {
            continue;
        }
        let safe_reentry = sale_date_et
            .checked_add_days(Days::new((IRS_WASH_SALE_WINDOW_DAYS + 1) as u64))
            .unwrap_or(sale_date_et);

        let (sym, underlying, is_call, is_put) = classify_symbol(&ev.symbol, None);
        if sym.is_empty() {
            continue;
        }
        let key = (sym.clone(), underlying.clone(), is_call, is_put);
        let cooldown = WashSaleCooldown {
            symbol: sym,
            underlying,
            is_call_option: is_call,
            is_put_option: is_put,
            last_loss_date_utc: loss_dt.to_rfc3339(),
            loss_date_et: sale_date_et.format("%Y-%m-%d").to_string(),
            safe_reentry_date: safe_reentry.format("%Y-%m-%d").to_string(),
            realized_loss: ev.realized_pnl,
        };
        match latest_by_key.get(&key) {
            Some((prev_dt, _)) if *prev_dt >= loss_dt => {}
            _ => {
                latest_by_key.insert(key, (loss_dt, cooldown));
            }
        }
    }

    latest_by_key.into_values().map(|(_, c)| c).collect()
}

/// Returns `true` when an opening `BUY` / `BUY_TO_OPEN` on `(order_symbol, order_asset_type)`
/// triggers an IRS 30-day wash sale against `cooldown` (exact symbol OR underlying <-> CALL option).
pub fn wash_sale_matches_order(
    order_symbol: &str,
    order_asset_type: AssetType,
    cooldown: &WashSaleCooldown,
) -> bool {
    if symbols_equal(order_symbol, &cooldown.symbol) {
        return true;
    }

    let (_, ord_underlying, ord_is_call, ord_is_put) =
        classify_symbol(order_symbol, Some(order_asset_type));
    let order_is_equity = order_asset_type != AssetType::Option && !ord_is_call && !ord_is_put;
    let loss_is_equity = !cooldown.is_call_option && !cooldown.is_put_option;

    if (order_is_equity || ord_is_call) && (loss_is_equity || cooldown.is_call_option) {
        if symbols_equal(&ord_underlying, &cooldown.underlying) {
            return true;
        }
        // Handle compact OCC share-class roots like `BRKB` vs `BRK-B`
        let compact_ord = ord_underlying.replace(['-', '.'], "");
        let compact_loss = cooldown.underlying.replace(['-', '.'], "");
        if !compact_ord.is_empty() && compact_ord.eq_ignore_ascii_case(&compact_loss) {
            return true;
        }
    }

    false
}

/// Always-ON opposite-side wash-trade cross guard.
///
/// Inspects live broker open orders for the same canonical symbol (and exact OCC option contract)
/// and rejects fail-closed with a descriptive conflict message whenever submitting `order` would
/// cross or risk self-matching an opposite-side resting order.
pub fn check_opposite_side_wash_trade_conflict(
    order: &OrderIntent,
    open_orders: &[OpenOrder],
) -> Option<String> {
    let order_sym = canonicalize_symbol(&order.symbol);
    if order_sym.is_empty() || open_orders.is_empty() {
        return None;
    }

    for open in open_orders {
        if !open.remaining_quantity.is_positive() {
            continue;
        }
        if !symbols_equal(&open.symbol, &order_sym) {
            continue;
        }
        if open.side == order.side {
            continue;
        }

        // Market / Stop / StopLimit on either side conflicts with any opposite-side resting order.
        if order.order_type != OrderType::Limit || open.order_type != OrderType::Limit {
            return Some(format!(
                "new {} {} order on {} conflicts with resting opposite-side {} {} order {} (cancel conflicting order first to avoid broker wash-trade rejection)",
                order.side.as_wire_str(),
                order.order_type.as_wire_str(),
                order_sym,
                open.side.as_wire_str(),
                open.order_type.as_wire_str(),
                open.broker_order_ref
            ));
        }

        match (order.side, order.limit_price, open.limit_price) {
            (OrderSide::Buy, Some(buy_px), Some(sell_px)) if buy_px >= sell_px => {
                return Some(format!(
                    "new BUY limit ({buy_px}) on {order_sym} crosses/matches resting SELL limit ({sell_px}) on order {} (wash-trade cross conflict)",
                    open.broker_order_ref
                ));
            }
            (OrderSide::Sell, Some(sell_px), Some(buy_px)) if sell_px <= buy_px => {
                return Some(format!(
                    "new SELL limit ({sell_px}) on {order_sym} crosses/matches resting BUY limit ({buy_px}) on order {} (wash-trade cross conflict)",
                    open.broker_order_ref
                ));
            }
            (_, None, _) | (_, _, None) => {
                return Some(format!(
                    "new {} limit on {order_sym} conflicts with resting opposite-side {} order {} with unspecified limit price",
                    order.side.as_wire_str(),
                    open.side.as_wire_str(),
                    open.broker_order_ref
                ));
            }
            _ => {}
        }
    }

    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    fn fd(s: &str) -> FixedDecimal {
        FixedDecimal::from_str_exact(s).unwrap()
    }

    fn mk_fill(id: &str, sym: &str, asset_type: AssetType, side: OrderSide, qty: &str, px: &str, ts: &str) -> BrokerFill {
        BrokerFill {
            client_fill_id: id.into(),
            broker_order_ref: format!("ord-{id}"),
            symbol: sym.into(),
            asset_type,
            side,
            order_type: OrderType::Limit,
            quantity: fd(qty),
            fill_price: fd(px),
            notional: fd(qty).checked_mul(fd(px)).unwrap(),
            fee: FixedDecimal::ZERO,
            realized_pnl: FixedDecimal::ZERO,
            option_type: None,
            strike: None,
            expiration: None,
            executed_at_utc: ts.into(),
            rationale: String::new(),
        }
    }

    #[test]
    fn wash_sale_policy_defaults_to_block_and_clamps_to_stricter() {
        assert_eq!(WashSalePolicy::default(), WashSalePolicy::Block);
        assert_eq!(
            WashSalePolicy::Warn.stricter(WashSalePolicy::Block),
            WashSalePolicy::Block
        );
        assert_eq!(
            WashSalePolicy::Off.stricter(WashSalePolicy::Warn),
            WashSalePolicy::Warn
        );
        assert!(WashSalePolicy::parse_str("invalid").is_err());
    }

    #[test]
    fn fifo_reconstruction_handles_30_day_window_call_equivalence_and_profitable_closes() {
        let fills = vec![
            mk_fill("b1", "NVDA", AssetType::Equity, OrderSide::Buy, "10", "140", "2026-06-01T14:00:00Z"),
            mk_fill("s1", "NVDA", AssetType::Equity, OrderSide::Sell, "10", "130", "2026-06-02T15:00:00Z"),
            mk_fill("b2", "MSFT", AssetType::Equity, OrderSide::Buy, "5", "400", "2026-06-01T14:00:00Z"),
            mk_fill("s2", "MSFT", AssetType::Equity, OrderSide::Sell, "5", "420", "2026-06-02T15:00:00Z"),
        ];

        let t10 = Utc.with_ymd_and_hms(2026, 6, 12, 15, 0, 0).unwrap();
        let active = reconstruct_wash_sale_cooldowns(&fills, &[], t10);
        assert_eq!(active.len(), 1);
        assert_eq!(active[0].symbol, "NVDA");
        assert_eq!(active[0].safe_reentry_date, "2026-07-03");
        assert!(wash_sale_matches_order("NVDA", AssetType::Equity, &active[0]));
        assert!(wash_sale_matches_order("NVDA261218C00150000", AssetType::Option, &active[0]));
        assert!(!wash_sale_matches_order("NVDA261218P00120000", AssetType::Option, &active[0]));
        assert!(!wash_sale_matches_order("MSFT", AssetType::Equity, &active[0]));

        let t31 = Utc.with_ymd_and_hms(2026, 7, 3, 15, 0, 0).unwrap();
        assert!(reconstruct_wash_sale_cooldowns(&fills, &[], t31).is_empty());
    }
}
