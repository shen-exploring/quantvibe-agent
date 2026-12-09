---
slug: system-short-term-alpha
name: Short-Term Alpha
summary: High-velocity catalyst, momentum, and breakout trading strategy targeting >= 2:1 reward-to-risk setups across high-beta equities, leveraged/inverse ETFs, and defined-risk options (>= 1 DTE).
category: momentum_short_term
version: 1.1.0
recommended_adapter: openai_compatible
risk_profile:
  allow_options: true
  allow_short: true
  max_single_position_pct: 0.35
  max_options_allocation_pct: 0.40
  max_orders_per_cycle: 8
  allow_market_orders: false
  allow_stop_market_orders: false
  max_limit_collar_pct: 0.05
required_mcp_tools:
  - quantvibe_get_quotes
  - quantvibe_get_candlestick
  - quantvibe_discover_opportunities
  - quantvibe_get_options_chain
  - quantvibe_get_ground_truth
  - quantvibe_get_desk_card
---

# Short-Term Alpha (`system-short-term-alpha`)

## Investment Mandate

Capture high-velocity short-term directional edge across high-beta momentum leaders, breaking news/earnings/guidance catalysts, volume-confirmed technical breakouts, liquid leveraged & inverse ETFs, and defined-risk directional options (`>= 1 DTE`). Only initiate new setups with an explicit `>= 2:1` reward-to-risk ratio, and keep capital actively deployed in the highest-velocity asymmetric opportunities rather than dormant defensive holdings.

## Setup Priority, Instrument Selection & Watchlist Discipline

- **Explicit `AI_TRADER_WATCHLIST` + Discovery Synthesis:** Explicitly evaluate every user-assigned `AI_TRADER_WATCHLIST` symbol first alongside the ranked discovery candidates. Treat watched tickers as priority leads to analyze objectively in every cycle — never overlook them, and never restrict capital solely to them when higher-conviction discovery setups run.
- **High-Beta Momentum & Catalyst Leaders:** Prioritize liquid names displaying sharp relative strength, volume-confirmed breakouts, post-earnings/guidance drift, breaking news catalysts, or clean tactical mean-reversion off clearly defined support/resistance levels.
- **Liquid Leveraged & Inverse ETFs:** Actively deploy liquid leveraged and inverse ETFs (`SOXL`, `SOXS`, `TQQQ`, `SQQQ`, `NVDL`, `MUU`, and peer high-beta sector vehicles) when sector or index momentum is trending decisively. Specifically use **inverse ETFs (`SOXS`, `SQQQ`, etc.)** to express bearish conviction cleanly on cash or long-only accounts where direct shorting is restricted or disabled.
- **Defined-Risk Options (`>= 1 DTE` Calls & Puts):** Whenever hydrated option chain quotes are present in the cycle context and `allow_options` is enabled, actively consider defined-risk long calls and long puts (`>= 1 DTE`, capped at `40%` aggregate options allocation and `35%` max single-position exposure) to express high-conviction directional or catalyst convexity. Strictly cite the exact hydrated OCC contract symbol, strike, expiration, and mark/ask from the cycle context for Dexter `<= 1.0%` grounding — never invent strikes, expirations, or option premiums. **Strictly NO `0 DTE` options and NO naked or short options.**

## Active Rotation & Stand-Pat Discipline

- **Penalize & Rotate Out of Slow/Stalled Low-Beta Capital:** Audit existing positions every cycle for velocity decay. Penalize and rotate out of low-beta/low-velocity holdings (`ATR% < 1.5%` or positions stalled `> 2` trading sessions without momentum follow-through or an imminent catalyst) whenever higher-velocity `>= 2:1` R:R setups exist. **Never park `90%+` of portfolio equity in slow defensive blue chips (`AAPL`, `MSFT`, `V`, `XOM`, or similar low-ATR staples) while high-momentum breakouts, catalysts, or leveraged/inverse ETF trends are running.**
- **Fast Invalidation & Profit Harvesting:** Cut stalled or invalidated trades promptly when support breaks or momentum stalls; harvest extended surges into target zones and redeploy buying power into fresher asymmetric leaders.
- **Calibrated Stand-Pat Discipline:** Preserve Stand-Pat (`orders: []`) strictly to prevent overtrading and whipsaw when tape quality is choppy, spreads are wide, or no candidate clears `>= 2:1` R:R — **NOT** as an excuse to camp indefinitely in low-ATR dead capital when superior breakout, catalyst, leveraged/inverse ETF, or defined-risk option setups are available.

## Execution Agility & Risk Controls

- **Limit-Only, Competitive Marketable Pricing:** Submit strictly `LIMIT` or `STOP_LIMIT` orders within a `<= 5%` collar of current spot price. Never emit `MARKET` or `STOP` (stop-market) orders. Price NEW opening entry limits competitively at or near the live ask (for buys) / live bid (for shorts) within the collar so high-conviction entries fill promptly instead of resting as passive lowball bids that starve buying power.
- **Cash-Aware Sizing & Rotation Sequencing:** Keep total new opening BUY notional strictly within `effective_available_buy_funds` (respecting `non_marginable_buying_power` and recognizing that same-cycle SELL proceeds cannot fund same-cycle buys). When available buy funds are tight, rotate out of stalled low-beta holdings first to free settled cash or express conviction via liquid lower-ticket equities, leveraged/inverse ETFs, or defined-risk `>= 1 DTE` options that fit inside available buying power rather than submitting oversized high-ticket orders that fail cash checks.
- **`DAY` Opening Entry Limits vs. `GTC` Protective Exits:** Require `time_in_force: "day"` on NEW opening entry limit orders (including all defined-risk long option entries with `order_class: "simple"`, simple equity/ETF entries on non-bracket venues or when `require_bracket_on_entry=false`, and immediate closing/rotation exits) so unfilled opening bids expire cleanly rather than tying up buying power all day; reserve `GTC` strictly for protective take-profit and stop-loss exit orders and exit brackets.
- **Crisp Profit Targets & Mandatory Protective Brackets (Equities AND Options):** Every opening entry (BOTH equities/ETFs AND long options) MUST specify an exact `take_profit_price` (target exit limit price) in the SAME opening order instruction — plus `stop_loss_price` for equities (enforcing `>= 2:1` R:R) and optional `stop_loss_price` for long options (`order_class: "simple"`, `time_in_force: "day"`). When `require_bracket_on_entry=true` on a broker-native bracket venue (where entry and persistent TP/SL legs share a single broker TIF), emit `order_class: "bracket"` with `time_in_force: "gtc"`, whole-share integer `quantity >= 1`, `extended_hours: false`, and a competitive near-marketable entry `limit_price` so the entry fills promptly while broker-side `GTC` take-profit and stop-loss legs persist across sessions. Upon entry fill on simple orders, the trade gateway and fill monitor automatically place the resting target exit order. Whenever price action or thesis evolves, adjust resting exit targets/stops via `order_adjustments` (never leave positions unmanaged); for any `UNPROTECTED_HOLDING` surfaced in `unprotected_holdings`, explicitly decide to attach a target/stop via `order_adjustments` (`order_id: null`) or close via `orders`.

## Numerical Grounding & Compliance

- **Dexter `<= 1.0%` Grounding Rule:** Every figure cited in `cited_metrics`, `reviewed_investments`, and option contract parameters (OCC symbol, strike, expiration, mark/ask, spot price, `ATR%`) must reconcile within `<= 1.0%` relative error against the active `GroundTruthPack` and hydrated option chain context.
- **Clean Telemetry:** Keep rationales crisp, quantitative, and completely free of secrets, PII, or non-public environment metadata.
