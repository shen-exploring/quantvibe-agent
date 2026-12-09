use crate::broker::{MarketClock, OpenOrder};
use crate::config::ExecutionEnv;
use crate::decimal::FixedDecimal;
use crate::risk::{AssetType, OrderIntent, OrderSide, OrderType, PositionSnapshot};
use crate::symbols::{canonicalize_symbol, symbols_equal};
use crate::wire::GroundTruthPackProto;
use chrono::{DateTime, Datelike, Days, Duration as ChronoDuration, NaiveDate, NaiveTime, Utc, Weekday};
use chrono_tz::America::New_York;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::{Path, PathBuf};

pub const DEFAULT_AGENT_DECIDES_MIN_CONVICTION: i32 = 75;
pub const DEFAULT_MAX_PERMISSION_ADAPT_RETRIES: u8 = 1;
pub const DEFAULT_APPROVAL_SLIPPAGE_BPS: u32 = 50;
pub const VELOCITY_RETENTION_SECONDS: i64 = 7 * 86_400; // 7 days

/// Deterministic leveraged / inverse ETF table (aligned with QuantVibe execution policy).
pub const LEVERAGED_AND_INVERSE_ETFS: &[&str] = &[
    "TQQQ", "SQQQ", "SOXL", "SOXS", "UPRO", "SPXU", "SPXL", "SPXS", "UVXY", "SVXY", "VXX",
    "TNA", "TZA", "LABU", "LABD", "TECL", "TECS", "NUGT", "DUST", "JNUG", "JDST", "BOIL", "KOLD",
    "UCO", "SCO", "TMF", "TMV", "NVDL", "NVDS", "TSLL", "TSLS", "CONL", "MSTX", "MSTU", "FNGU",
    "FNGD", "BULZ", "BERZ", "YINN", "YANG", "CURE", "FAS", "FAZ", "ERX", "ERY", "QLD", "QID",
    "SSO", "SDS", "UDOW", "SDOW",
];

/// Stage B permission action ordered strictly from most permissive (0) to strictest (3)
/// so `max()` enforces order-independent Cedar monotonic lattice semantics:
/// `DENY > HUMAN_REVIEW > AGENT_DECIDES > ALWAYS_ALLOW`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum PermissionAction {
    AlwaysAllow = 0,
    AgentDecides = 1,
    HumanReview = 2,
    Deny = 3,
}

impl PermissionAction {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::AlwaysAllow => "ALWAYS_ALLOW",
            Self::AgentDecides => "AGENT_DECIDES",
            Self::HumanReview => "HUMAN_REVIEW",
            Self::Deny => "DENY",
        }
    }

    pub fn parse(s: &str) -> Result<Self, String> {
        match s.trim().to_ascii_uppercase().as_str() {
            "ALWAYS_ALLOW" | "ALLOW" => Ok(Self::AlwaysAllow),
            "AGENT_DECIDES" | "AGENT" => Ok(Self::AgentDecides),
            "HUMAN_REVIEW" | "REVIEW" | "APPROVAL_REQUIRED" => Ok(Self::HumanReview),
            "DENY" | "BLOCK" | "REJECT" => Ok(Self::Deny),
            other => Err(format!(
                "unsupported permission action `{other}`; expected ALWAYS_ALLOW, AGENT_DECIDES, HUMAN_REVIEW, or DENY"
            )),
        }
    }
}

impl fmt::Display for PermissionAction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum TurboModeKind {
    /// Full human control: on LIVE, every trade requires HUMAN_REVIEW unless explicit allow grants apply.
    #[default]
    Off,
    /// Scoped autonomy: auto-executes ONLY inside explicit scope, notional, velocity, and lease bounds.
    Limited,
    /// Full-scope autonomy: requires `confirm_full_turbo: true` + 4-lock live confirmation.
    /// NEVER bypasses Stage A hard rails, explicit DENY rules, Dexter grounding, or auto-demote triggers.
    Full,
}

impl TurboModeKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Off => "OFF",
            Self::Limited => "LIMITED",
            Self::Full => "FULL",
        }
    }

    pub fn parse(s: &str) -> Result<Self, String> {
        match s.trim().to_ascii_uppercase().as_str() {
            "OFF" | "NONE" | "SUPERVISED" => Ok(Self::Off),
            "LIMITED" | "SCOPED" => Ok(Self::Limited),
            "FULL" | "ALL" | "AUTONOMOUS" => Ok(Self::Full),
            other => Err(format!(
                "unsupported turbo_mode.mode `{other}`; expected OFF, LIMITED, or FULL"
            )),
        }
    }
}

impl fmt::Display for TurboModeKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ReviewTier {
    #[default]
    Single,
    Elevated,
}

impl ReviewTier {
    pub fn parse(s: &str) -> Result<Self, String> {
        match s.trim().to_ascii_uppercase().as_str() {
            "SINGLE" | "STANDARD" => Ok(Self::Single),
            "ELEVATED" | "HIGH" | "DUAL" => Ok(Self::Elevated),
            other => Err(format!(
                "unsupported review_tier `{other}`; expected SINGLE or ELEVATED"
            )),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum MarketCyclePhase {
    BullExpansion,
    CorrectionWatch,
    BearTrend,
    CapitulationNearBottom,
    BottomConfirmation,
}

impl MarketCyclePhase {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::BullExpansion => "BULL_EXPANSION",
            Self::CorrectionWatch => "CORRECTION_WATCH",
            Self::BearTrend => "BEAR_TREND",
            Self::CapitulationNearBottom => "CAPITULATION_NEAR_BOTTOM",
            Self::BottomConfirmation => "BOTTOM_CONFIRMATION",
        }
    }

    pub fn parse(s: &str) -> Result<Self, String> {
        match s.trim().to_ascii_uppercase().as_str() {
            "BULL_EXPANSION" | "BULL" | "EXPANSION" => Ok(Self::BullExpansion),
            "CORRECTION_WATCH" | "CORRECTION" => Ok(Self::CorrectionWatch),
            "BEAR_TREND" | "BEAR" => Ok(Self::BearTrend),
            "CAPITULATION_NEAR_BOTTOM" | "CAPITULATION" => Ok(Self::CapitulationNearBottom),
            "BOTTOM_CONFIRMATION" | "BOTTOM" | "RECOVERY" => Ok(Self::BottomConfirmation),
            other => Err(format!("unsupported market cycle phase `{other}`")),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum PermissionOrderType {
    Market,
    Limit,
    Stop,
    StopLimit,
    TrailingStop,
    Bracket,
    ExtendedHours,
}

impl PermissionOrderType {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Market => "MARKET",
            Self::Limit => "LIMIT",
            Self::Stop => "STOP",
            Self::StopLimit => "STOP_LIMIT",
            Self::TrailingStop => "TRAILING_STOP",
            Self::Bracket => "BRACKET",
            Self::ExtendedHours => "EXTENDED_HOURS",
        }
    }

    pub fn parse(s: &str) -> Result<Self, String> {
        match s.trim().to_ascii_uppercase().as_str() {
            "MARKET" => Ok(Self::Market),
            "LIMIT" => Ok(Self::Limit),
            "STOP" | "STOP_MARKET" => Ok(Self::Stop),
            "STOP_LIMIT" | "STOP-LIMIT" => Ok(Self::StopLimit),
            "TRAILING_STOP" | "TRAILING-STOP" => Ok(Self::TrailingStop),
            "BRACKET" => Ok(Self::Bracket),
            "EXTENDED_HOURS" | "EXTENDED-HOURS" => Ok(Self::ExtendedHours),
            other => Err(format!("unsupported permission order_type `{other}`")),
        }
    }
}

impl fmt::Display for PermissionOrderType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum PermissionSide {
    Buy,
    Sell,
    Short,
    Cover,
}

impl PermissionSide {
    pub fn parse(s: &str) -> Result<Self, String> {
        match s.trim().to_ascii_uppercase().as_str() {
            "BUY" | "BUY_TO_OPEN" => Ok(Self::Buy),
            "SELL" | "SELL_TO_CLOSE" => Ok(Self::Sell),
            "SHORT" | "SELL_SHORT" | "SELL_TO_OPEN" => Ok(Self::Short),
            "COVER" | "BUY_TO_COVER" | "BUY_TO_CLOSE" => Ok(Self::Cover),
            other => Err(format!("unsupported permission side `{other}`")),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum PermissionRiskEffect {
    RiskIncreasing,
    RiskReducing,
}

impl PermissionRiskEffect {
    pub fn parse(s: &str) -> Result<Self, String> {
        match s.trim().to_ascii_uppercase().as_str() {
            "RISK_INCREASING" | "OPENING" => Ok(Self::RiskIncreasing),
            "RISK_REDUCING" | "CLOSING" => Ok(Self::RiskReducing),
            other => Err(format!("unsupported permission risk_effect `{other}`")),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum MarketSession {
    Regular,
    PreMarket,
    AfterHours,
    Overnight,
    MaintenanceBreak,
    Closed,
}

impl MarketSession {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Regular => "REGULAR",
            Self::PreMarket => "PRE_MARKET",
            Self::AfterHours => "AFTER_HOURS",
            Self::Overnight => "OVERNIGHT",
            Self::MaintenanceBreak => "MAINTENANCE_BREAK",
            Self::Closed => "CLOSED",
        }
    }

    /// Wire-exact lowercase session phase matching `quantvibe.trade_gateway.v1.MarketClockProto.session_phase`.
    pub fn as_phase_str(self) -> &'static str {
        match self {
            Self::Regular => "regular",
            Self::PreMarket => "pre_market",
            Self::AfterHours => "after_hours",
            Self::Overnight => "overnight",
            Self::MaintenanceBreak => "maintenance_break",
            Self::Closed => "closed",
        }
    }

    pub fn parse(s: &str) -> Result<Self, String> {
        match s.trim().to_ascii_uppercase().as_str() {
            "REGULAR" | "RTH" => Ok(Self::Regular),
            "PRE_MARKET" | "PRE-MARKET" | "PREMARKET" => Ok(Self::PreMarket),
            "AFTER_HOURS" | "AFTER-HOURS" | "AFTERHOURS" => Ok(Self::AfterHours),
            "OVERNIGHT" => Ok(Self::Overnight),
            "MAINTENANCE_BREAK" | "MAINTENANCE-BREAK" | "MAINTENANCE" => Ok(Self::MaintenanceBreak),
            "CLOSED" => Ok(Self::Closed),
            other => Err(format!("unsupported market_session `{other}`")),
        }
    }

    pub const fn can_trade_equities(self) -> bool {
        matches!(
            self,
            Self::Regular | Self::PreMarket | Self::AfterHours | Self::Overnight
        )
    }

    pub const fn can_trade_options(self) -> bool {
        matches!(self, Self::Regular)
    }

    pub const fn is_extended_hours(self) -> bool {
        matches!(self, Self::PreMarket | Self::AfterHours | Self::Overnight)
    }

    pub const fn is_closed_or_break(self) -> bool {
        matches!(self, Self::MaintenanceBreak | Self::Closed)
    }
}

impl fmt::Display for MarketSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Supported US equity/options market schedule modes (1:1 parity with QuantVibe `quant_calendar`).
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, Default,
)]
#[serde(rename_all = "snake_case")]
pub enum ScheduleMode {
    /// Continuous 23/5 (Sun 21:00 ET -> Fri 20:00 ET) with daily clearing/maintenance break
    /// (`20:00–21:00 ET`, or `17:00–21:00 ET` on half-days followed by a trading day).
    #[default]
    Hours23_5,
    /// Continuous 24/5 ATS (Sun 20:00 ET -> Fri 20:00 ET, no daily maintenance break).
    Ats24_5,
    /// Legacy 16-hour pre-market + regular + after-hours (`04:00–20:00 ET` Mon–Fri only).
    Legacy16h,
}

impl ScheduleMode {
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "" | "23_5" | "23/5" | "23h" | "hours23_5" => Ok(Self::Hours23_5),
            "24_5_ats" | "24/5" | "24_5" | "ats" | "ats24_5" => Ok(Self::Ats24_5),
            "legacy_16h" | "16h" | "legacy" | "legacy16h" => Ok(Self::Legacy16h),
            other => Err(format!(
                "unsupported schedule_mode `{other}`; expected 23_5, 24_5_ats, or legacy_16h"
            )),
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Hours23_5 => "23_5",
            Self::Ats24_5 => "24_5_ats",
            Self::Legacy16h => "legacy_16h",
        }
    }

    /// Returns the stricter (more conservative) of two schedule modes:
    /// `Legacy16h` (no overnight) > `Hours23_5` (daily 20:00-21:00 ET break) > `Ats24_5` (continuous 24/5).
    pub const fn strictest(self, other: Self) -> Self {
        match (self, other) {
            (Self::Legacy16h, _) | (_, Self::Legacy16h) => Self::Legacy16h,
            (Self::Hours23_5, _) | (_, Self::Hours23_5) => Self::Hours23_5,
            (Self::Ats24_5, Self::Ats24_5) => Self::Ats24_5,
        }
    }
}

/// Resolves the effective fail-closed `ScheduleMode` by taking the strictest bound between the
/// locally configured agent mode and the broker/gateway-reported `MarketClock.schedule_mode`.
pub fn resolve_effective_schedule_mode(
    configured: ScheduleMode,
    clock: Option<&MarketClock>,
) -> ScheduleMode {
    let Some(clk) = clock else {
        return configured;
    };
    let trimmed = clk.schedule_mode.trim();
    if trimmed.is_empty() {
        return configured;
    }
    match ScheduleMode::parse(trimmed) {
        Ok(clock_mode) => configured.strictest(clock_mode),
        Err(_) => configured,
    }
}

impl fmt::Display for ScheduleMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

// --- Deterministic XNYS NYSE Holiday & Early-Close Engine (1:1 with QuantVibe `quant_calendar`) ---

const XNYS_ADHOC_HOLIDAYS: &[i32] = &[
    19291101, 19291129, 19330306, 19330307, 19330308, 19330309, 19330310, 19330313, 19330314,
    19450815, 19450816, 19451224, 19561224, 19581226, 19610529, 19631125, 19680212, 19680409,
    19680612, 19680619, 19680626, 19680705, 19680710, 19680717, 19680724, 19680731, 19680807,
    19680814, 19680821, 19680828, 19680911, 19680918, 19680925, 19681002, 19681009, 19681016,
    19681023, 19681030, 19681111, 19681120, 19681204, 19681211, 19681218, 19681225, 19690210,
    19690331, 19690721, 19721228, 19730125, 19770714, 19850927, 19940427, 20010911, 20010912,
    20010913, 20010914, 20040611, 20070102, 20121029, 20121030, 20181205, 20250109,
];

const XNYS_ADHOC_EARLY_CLOSES_1300: &[i32] = &[19971226, 19991231, 20031226];

#[inline]
fn t_hm(h: u32, m: u32) -> NaiveTime {
    NaiveTime::from_hms_opt(h, m, 0).expect("valid static NaiveTime")
}

#[inline]
fn unpack_ymd(code: i32) -> NaiveDate {
    let year = code / 10_000;
    let month = ((code / 100) % 100) as u32;
    let day = (code % 100) as u32;
    NaiveDate::from_ymd_opt(year, month, day).expect("valid static YYYYMMDD date")
}

#[inline]
fn is_weekend_date(date: NaiveDate) -> bool {
    matches!(date.weekday(), Weekday::Sat | Weekday::Sun)
}

#[inline]
fn nearest_workday(date: NaiveDate) -> NaiveDate {
    match date.weekday() {
        Weekday::Sat => date.pred_opt().expect("valid prev day"),
        Weekday::Sun => date.succ_opt().expect("valid next day"),
        _ => date,
    }
}

#[inline]
fn sunday_to_monday(date: NaiveDate) -> NaiveDate {
    if date.weekday() == Weekday::Sun {
        date.succ_opt().expect("valid next day")
    } else {
        date
    }
}

fn nth_weekday_of_month(year: i32, month: u32, weekday: Weekday, n: u32) -> Option<NaiveDate> {
    if n == 0 {
        return None;
    }
    let first = NaiveDate::from_ymd_opt(year, month, 1)?;
    let offset = (weekday.num_days_from_monday() as i32
        - first.weekday().num_days_from_monday() as i32)
        .rem_euclid(7) as u32;
    NaiveDate::from_ymd_opt(year, month, 1 + offset + (n - 1) * 7)
}

fn last_weekday_of_month(year: i32, month: u32, weekday: Weekday) -> Option<NaiveDate> {
    let next_month_first = if month == 12 {
        NaiveDate::from_ymd_opt(year + 1, 1, 1)?
    } else {
        NaiveDate::from_ymd_opt(year, month + 1, 1)?
    };
    let last_day = next_month_first.pred_opt()?;
    let back = (last_day.weekday().num_days_from_monday() as i32
        - weekday.num_days_from_monday() as i32)
        .rem_euclid(7) as u64;
    last_day.checked_sub_days(Days::new(back))
}

fn next_or_same_weekday(date: NaiveDate, weekday: Weekday) -> NaiveDate {
    let forward = (weekday.num_days_from_monday() as i32
        - date.weekday().num_days_from_monday() as i32)
        .rem_euclid(7) as u64;
    date.checked_add_days(Days::new(forward))
        .expect("date within valid range")
}

/// Deterministic Anonymous Gregorian (Meeus/Jones/Butcher) Easter Sunday.
fn gregorian_easter_sunday(year: i32) -> Option<NaiveDate> {
    let a = year.rem_euclid(19);
    let b = year.div_euclid(100);
    let c = year.rem_euclid(100);
    let d = b.div_euclid(4);
    let e = b.rem_euclid(4);
    let f = (b + 8).div_euclid(25);
    let g = (b - f + 1).div_euclid(3);
    let h = (19 * a + b - d - g + 15).rem_euclid(30);
    let i = c.div_euclid(4);
    let k = c.rem_euclid(4);
    let l = (32 + 2 * e + 2 * i - h - k).rem_euclid(7);
    let m = (a + 11 * h + 22 * l).div_euclid(451);
    let month = ((h + l - 7 * m + 114).div_euclid(31)) as u32;
    let day = (((h + l - 7 * m + 114).rem_euclid(31)) + 1) as u32;
    NaiveDate::from_ymd_opt(year, month, day)
}

fn good_friday(year: i32) -> Option<NaiveDate> {
    gregorian_easter_sunday(year)?.checked_sub_days(Days::new(2))
}

fn xnys_holidays_for_year_window(year: i32) -> BTreeSet<NaiveDate> {
    let mut set = BTreeSet::new();
    for &code in XNYS_ADHOC_HOLIDAYS {
        let d = unpack_ymd(code);
        if d.year() >= year - 1 && d.year() <= year + 1 {
            set.insert(d);
        }
    }
    for y in (year - 1)..=(year + 1) {
        // 1. New Year's Day (Jan 1; sunday_to_monday — Saturday Jan 1 is NOT observed)
        if let Some(d) = NaiveDate::from_ymd_opt(y, 1, 1) {
            set.insert(sunday_to_monday(d));
        }
        // 2. MLK Day (3rd Monday in January, 1998+)
        if y >= 1998 {
            if let Some(d) = nth_weekday_of_month(y, 1, Weekday::Mon, 3) {
                set.insert(d);
            }
        }
        // 3. Lincoln's Birthday (1874..=1953)
        if (1874..=1953).contains(&y) {
            if let Some(d) = NaiveDate::from_ymd_opt(y, 2, 12) {
                set.insert(sunday_to_monday(d));
            }
        }
        // 4. Presidents' Day / Washington's Birthday
        if (1880..=1963).contains(&y) {
            if let Some(d) = NaiveDate::from_ymd_opt(y, 2, 22) {
                set.insert(sunday_to_monday(d));
            }
        } else if (1964..=1970).contains(&y) {
            if let Some(d) = NaiveDate::from_ymd_opt(y, 2, 22) {
                set.insert(nearest_workday(d));
            }
        } else if y >= 1971 {
            if let Some(d) = nth_weekday_of_month(y, 2, Weekday::Mon, 3) {
                set.insert(d);
            }
        }
        // 5. Good Friday
        if let Some(d) = good_friday(y) {
            set.insert(d);
        }
        // 6. Memorial Day
        if y <= 1963 {
            if let Some(d) = NaiveDate::from_ymd_opt(y, 5, 30) {
                set.insert(sunday_to_monday(d));
            }
        } else if (1964..=1969).contains(&y) {
            if let Some(d) = NaiveDate::from_ymd_opt(y, 5, 30) {
                set.insert(nearest_workday(d));
            }
        } else if y >= 1971 {
            if let Some(d) = last_weekday_of_month(y, 5, Weekday::Mon) {
                set.insert(d);
            }
        }
        // 7. Juneteenth (June 19, nearest_workday, 2022+)
        if y >= 2022 {
            if let Some(d) = NaiveDate::from_ymd_opt(y, 6, 19) {
                set.insert(nearest_workday(d));
            }
        }
        // 8. Independence Day (July 4)
        if let Some(d) = NaiveDate::from_ymd_opt(y, 7, 4) {
            set.insert(if y <= 1953 {
                sunday_to_monday(d)
            } else {
                nearest_workday(d)
            });
        }
        // 9. Labor Day (1st Monday in September)
        if let Some(d) = nth_weekday_of_month(y, 9, Weekday::Mon, 1) {
            set.insert(d);
        }
        // 10. Columbus Day (<= 1953)
        if y <= 1953 {
            if let Some(d) = NaiveDate::from_ymd_opt(y, 10, 12) {
                set.insert(sunday_to_monday(d));
            }
        }
        // 11. Election Day
        if (1848..=1967).contains(&y) || ((1968..=1980).contains(&y) && y % 4 == 0) {
            if let Some(nov2) = NaiveDate::from_ymd_opt(y, 11, 2) {
                set.insert(next_or_same_weekday(nov2, Weekday::Tue));
            }
        }
        // 12. Veterans Day (1934..=1953)
        if (1934..=1953).contains(&y) {
            if let Some(d) = NaiveDate::from_ymd_opt(y, 11, 11) {
                set.insert(sunday_to_monday(d));
            }
        }
        // 13. Thanksgiving
        if (1864..=1938).contains(&y) {
            if let Some(d) = last_weekday_of_month(y, 11, Weekday::Thu) {
                set.insert(d);
            }
        } else if (1939..=1941).contains(&y) {
            if let Some(last_thu) = last_weekday_of_month(y, 11, Weekday::Thu) {
                if let Some(second_last) = last_thu.checked_sub_days(Days::new(7)) {
                    set.insert(second_last);
                }
            }
        } else if y >= 1942 {
            if let Some(d) = nth_weekday_of_month(y, 11, Weekday::Thu, 4) {
                set.insert(d);
            }
        }
        // 14. Christmas (Dec 25)
        if let Some(d) = NaiveDate::from_ymd_opt(y, 12, 25) {
            set.insert(if y <= 1953 {
                sunday_to_monday(d)
            } else {
                nearest_workday(d)
            });
        }
    }
    set
}

/// Returns `true` when `date` is an XNYS (NYSE/NASDAQ) full or early-close trading day.
pub fn is_xnys_trading_day(date: NaiveDate) -> bool {
    if is_weekend_date(date) {
        return false;
    }
    !xnys_holidays_for_year_window(date.year()).contains(&date)
}

/// Returns the NYSE early-close regular market close time (in ET) if `date` is a half-day.
pub fn xnys_early_close_time_et(date: NaiveDate) -> Option<NaiveTime> {
    if !is_xnys_trading_day(date) {
        return None;
    }
    let y = date.year();
    let t1300 = t_hm(13, 0);
    let t1400 = t_hm(14, 0);
    for &code in XNYS_ADHOC_EARLY_CLOSES_1300 {
        if unpack_ymd(code) == date {
            return Some(t1300);
        }
    }
    // July 3 (Mon, Tue, Thu from 1995+; plus Wed from 2013+)
    if y >= 1995 && date.month() == 7 && date.day() == 3 {
        match date.weekday() {
            Weekday::Mon | Weekday::Tue | Weekday::Thu => return Some(t1300),
            Weekday::Wed if y >= 2013 => return Some(t1300),
            _ => {}
        }
    }
    // July 5 (Fri, 1995..=2012)
    if (1995..=2012).contains(&y)
        && date.month() == 7
        && date.day() == 5
        && date.weekday() == Weekday::Fri
    {
        return Some(t1300);
    }
    // Day after Thanksgiving (Black Friday)
    if y >= 1992 {
        if let Some(tg) = nth_weekday_of_month(y, 11, Weekday::Thu, 4) {
            if tg.succ_opt() == Some(date) {
                return Some(if y == 1992 { t1400 } else { t1300 });
            }
        }
    }
    // Christmas Eve (Mon..=Thu)
    if date.month() == 12
        && date.day() == 24
        && matches!(
            date.weekday(),
            Weekday::Mon | Weekday::Tue | Weekday::Wed | Weekday::Thu
        )
    {
        return Some(if y < 1993 { t1400 } else { t1300 });
    }
    None
}

fn infer_calendar_session(
    now_utc: DateTime<Utc>,
    clock_is_open: Option<bool>,
    mode: ScheduleMode,
) -> MarketSession {
    let et = now_utc.with_timezone(&New_York);
    let ny_date = et.date_naive();
    let ny_time = et.time();
    let overnight_start_et = match mode {
        ScheduleMode::Hours23_5 => t_hm(21, 0),
        ScheduleMode::Ats24_5 | ScheduleMode::Legacy16h => t_hm(20, 0),
    };

    let is_td = is_xnys_trading_day(ny_date);
    let tomorrow_is_td = ny_date.succ_opt().is_some_and(is_xnys_trading_day);

    if is_td {
        let pre_open = t_hm(4, 0);
        let reg_open = t_hm(9, 30);
        let reg_close = xnys_early_close_time_et(ny_date).unwrap_or_else(|| t_hm(16, 0));
        let is_early_close = reg_close < t_hm(16, 0);
        let after_close = if is_early_close {
            t_hm(17, 0)
        } else {
            t_hm(20, 0)
        };

        // 1. Overnight BEFORE today's pre-market (00:00 - 04:00 ET)
        if ny_time < pre_open {
            return if matches!(mode, ScheduleMode::Hours23_5 | ScheduleMode::Ats24_5) {
                MarketSession::Overnight
            } else {
                MarketSession::Closed
            };
        }
        // 2. Pre-market (04:00 - 09:30 ET)
        if ny_time < reg_open {
            return MarketSession::PreMarket;
        }
        // 3. Regular market (09:30 - 16:00 ET or early close)
        if ny_time < reg_close {
            if clock_is_open == Some(false) {
                return MarketSession::Closed;
            }
            return MarketSession::Regular;
        }
        // 4. After-hours (regular close -> 20:00 ET or 17:00 ET on early close)
        if ny_time < after_close {
            return MarketSession::AfterHours;
        }
        // 5. Evening AFTER today's extended hours close
        if mode == ScheduleMode::Hours23_5 && tomorrow_is_td {
            if ny_time < t_hm(21, 0) {
                return MarketSession::MaintenanceBreak;
            }
            return MarketSession::Overnight;
        }
        if mode == ScheduleMode::Ats24_5 && tomorrow_is_td {
            if ny_time >= t_hm(20, 0) {
                return MarketSession::Overnight;
            }
            return MarketSession::Closed;
        }
        return MarketSession::Closed;
    }

    // 6. Weekend or US NYSE market holiday: opens into Overnight prior to next trading day
    if matches!(mode, ScheduleMode::Hours23_5 | ScheduleMode::Ats24_5)
        && tomorrow_is_td
        && ny_time >= overnight_start_et
    {
        return MarketSession::Overnight;
    }

    MarketSession::Closed
}

/// Infers the active US equity/options market session in `America/New_York` time under the
/// specified `ScheduleMode` (`23_5`, `24_5_ats`, or `legacy_16h`), matching QuantVibe's
/// `quant_calendar` 1:1 (including NYSE holidays and early-close half-days).
///
/// Priority:
/// 1. Explicit `clock.session_phase` (if non-empty and valid), monotonically clamped fail-closed
///    when `mode` is stricter (e.g. `Legacy16h` clamps `Overnight`/`MaintenanceBreak` to `Closed`,
///    and `Hours23_5` enforces the daily 20:00–21:00 ET maintenance break / Sunday 21:00 ET open).
/// 2. Explicit `clock.is_open == true` -> `MarketSession::Regular`.
/// 3. Deterministic XNYS calendar + `ScheduleMode` computation at `now_utc`.
pub fn infer_us_market_session_with_mode(
    now_utc: DateTime<Utc>,
    clock: Option<&MarketClock>,
    mode: ScheduleMode,
) -> MarketSession {
    if let Some(c) = clock {
        if !c.session_phase.trim().is_empty() {
            if let Ok(parsed) = MarketSession::parse(&c.session_phase) {
                if mode == ScheduleMode::Legacy16h
                    && matches!(
                        parsed,
                        MarketSession::Overnight | MarketSession::MaintenanceBreak
                    )
                {
                    return MarketSession::Closed;
                }
                if mode == ScheduleMode::Hours23_5 && parsed == MarketSession::Overnight {
                    // Enforce 23/5 maintenance break (20:00-21:00 ET) / Sunday 21:00 ET open even
                    // if a 24_5_ats clock reported `overnight` at 20:30 ET.
                    let clock_ts = DateTime::parse_from_rfc3339(c.timestamp_utc.trim())
                        .map(|dt| dt.with_timezone(&Utc))
                        .unwrap_or(now_utc);
                    let cal = infer_calendar_session(clock_ts, None, ScheduleMode::Hours23_5);
                    if cal.is_closed_or_break() {
                        return cal;
                    }
                }
                return parsed;
            }
        }
        if c.is_open {
            return MarketSession::Regular;
        }
    }

    infer_calendar_session(now_utc, clock.map(|c| c.is_open), mode)
}

/// Infers the active US equity market session in `America/New_York` time using the clock's
/// `schedule_mode` if present, otherwise defaulting to US `23_5` (`ScheduleMode::Hours23_5`).
pub fn infer_us_market_session(
    now_utc: DateTime<Utc>,
    clock: Option<&MarketClock>,
) -> MarketSession {
    let mode = clock
        .and_then(|c| {
            let trimmed = c.schedule_mode.trim();
            (!trimmed.is_empty()).then(|| ScheduleMode::parse(trimmed).ok())
        })
        .flatten()
        .unwrap_or(ScheduleMode::Hours23_5);
    infer_us_market_session_with_mode(now_utc, clock, mode)
}

pub fn is_leveraged_or_inverse_etf(symbol: &str) -> bool {
    let up = symbol.trim().to_ascii_uppercase();
    LEVERAGED_AND_INVERSE_ETFS.contains(&up.as_str())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RiskReducingPolicy {
    /// If true, pure `RISK_REDUCING` exits (strictly shrinking `|qty|` without sign flip)
    /// are auto-allowed even when default baseline is `HUMAN_REVIEW` (subject to Stage A & non-exempt DENY).
    #[serde(default)]
    pub auto_allow_protective_exits: bool,
    #[serde(default = "default_true")]
    pub allow_during_kill_switch: bool,
}

fn default_true() -> bool {
    true
}

impl Default for RiskReducingPolicy {
    fn default() -> Self {
        Self {
            auto_allow_protective_exits: false,
            allow_during_kill_switch: true,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutoDemoteTriggers {
    /// Positive drawdown magnitude threshold (e.g. `0.025` for `-2.5%` intraday drawdown).
    #[serde(default)]
    pub auto_demote_drawdown_pct: Option<FixedDecimal>,
    #[serde(default)]
    pub auto_demote_consecutive_losses: Option<u32>,
    #[serde(default)]
    pub auto_demote_vix_threshold: Option<FixedDecimal>,
    #[serde(default)]
    pub auto_demote_regimes: Vec<MarketCyclePhase>,
    #[serde(default)]
    pub auto_demote_grounding_failures: Option<u32>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TurboScopeMatcher {
    #[serde(default)]
    pub symbols: Vec<String>,
    #[serde(default)]
    pub exclude_symbols: Vec<String>,
    #[serde(default)]
    pub sectors: Vec<String>,
    #[serde(default)]
    pub industries: Vec<String>,
    #[serde(default)]
    pub asset_classes: Vec<AssetType>,
    #[serde(default)]
    pub order_types: Vec<PermissionOrderType>,
    #[serde(default)]
    pub sides: Vec<PermissionSide>,
    #[serde(default)]
    pub risk_effects: Vec<PermissionRiskEffect>,
    #[serde(default)]
    pub market_sessions: Vec<MarketSession>,
}

impl TurboScopeMatcher {
    /// True when at least one POSITIVE scope matcher restricts which orders Turbo applies to
    /// (`exclude_symbols` alone still matches nearly everything, so it does not count).
    pub fn has_positive_matcher(&self) -> bool {
        !self.symbols.is_empty()
            || !self.sectors.is_empty()
            || !self.industries.is_empty()
            || !self.asset_classes.is_empty()
            || !self.order_types.is_empty()
            || !self.sides.is_empty()
            || !self.risk_effects.is_empty()
            || !self.market_sessions.is_empty()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TurboModeConfig {
    #[serde(default)]
    pub mode: TurboModeKind,
    /// Mandatory explicit opt-in required when `mode == TurboModeKind::Full`.
    #[serde(default)]
    pub confirm_full_turbo: bool,
    /// Autonomy level granted inside Turbo scope (`AGENT_DECIDES` default, or `ALWAYS_ALLOW`).
    #[serde(default = "default_turbo_execution_mode")]
    pub execution_mode: PermissionAction,
    /// Optional ISO-8601 UTC lease expiry; auto-reverts to `HUMAN_REVIEW` once expired.
    #[serde(default)]
    pub expires_at_utc: Option<String>,
    /// Required explicit scope bounds for `LIMITED` Turbo mode.
    #[serde(default)]
    pub scope: TurboScopeMatcher,
    #[serde(default)]
    pub max_order_notional_usd: Option<FixedDecimal>,
    #[serde(default)]
    pub max_order_equity_pct: Option<FixedDecimal>,
    #[serde(default)]
    pub max_hourly_notional_usd: Option<FixedDecimal>,
    #[serde(default)]
    pub max_daily_notional_usd: Option<FixedDecimal>,
    #[serde(default)]
    pub max_weekly_notional_usd: Option<FixedDecimal>,
    #[serde(default)]
    pub max_daily_auto_orders: Option<u32>,
    /// Optional explicit per-symbol rolling 24h cumulative cap inside Turbo mode.
    #[serde(default)]
    pub max_symbol_daily_notional_usd: Option<FixedDecimal>,
    #[serde(default)]
    pub auto_demote_on: AutoDemoteTriggers,
}

fn default_turbo_execution_mode() -> PermissionAction {
    PermissionAction::AgentDecides
}

impl Default for TurboModeConfig {
    fn default() -> Self {
        Self {
            mode: TurboModeKind::Off,
            confirm_full_turbo: false,
            execution_mode: PermissionAction::AgentDecides,
            expires_at_utc: None,
            scope: TurboScopeMatcher::default(),
            max_order_notional_usd: None,
            max_order_equity_pct: None,
            max_hourly_notional_usd: None,
            max_daily_notional_usd: None,
            max_weekly_notional_usd: None,
            max_daily_auto_orders: None,
            max_symbol_daily_notional_usd: None,
            auto_demote_on: AutoDemoteTriggers::default(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RollingVelocityBudget {
    /// Sliding rolling window duration in seconds (e.g., `3600` = 1h, `86400` = 24h, `604800` = 7d).
    pub window_seconds: i64,
    #[serde(default)]
    pub max_auto_notional_usd: Option<FixedDecimal>,
    #[serde(default)]
    pub max_auto_equity_pct: Option<FixedDecimal>,
    #[serde(default)]
    pub max_auto_orders: Option<u32>,
    #[serde(default)]
    pub max_symbol_notional_usd: Option<FixedDecimal>,
    #[serde(default = "default_review_action")]
    pub on_exceed: PermissionAction,
    #[serde(default = "default_true")]
    pub risk_reducing_exempt: bool,
}

fn default_review_action() -> PermissionAction {
    PermissionAction::HumanReview
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConcentrationCaps {
    #[serde(default)]
    pub max_single_name_pct: Option<FixedDecimal>,
    #[serde(default)]
    pub max_sector_pct: Option<FixedDecimal>,
    #[serde(default)]
    pub max_leveraged_etf_pct: Option<FixedDecimal>,
    #[serde(default)]
    pub max_gross_exposure_pct: Option<FixedDecimal>,
    /// CRIMS "move closer" passive-breach exemption (default true).
    #[serde(default = "default_true")]
    pub allow_passive_breach_risk_reducing: bool,
    #[serde(default = "default_review_action")]
    pub on_breach: PermissionAction,
}

impl Default for ConcentrationCaps {
    fn default() -> Self {
        Self {
            max_single_name_pct: None,
            max_sector_pct: None,
            max_leveraged_etf_pct: None,
            max_gross_exposure_pct: None,
            allow_passive_breach_risk_reducing: true,
            on_breach: PermissionAction::HumanReview,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegimeAutonomyAdjustment {
    #[serde(default)]
    pub phase: Option<MarketCyclePhase>,
    #[serde(default)]
    pub min_vix: Option<FixedDecimal>,
    /// Multiplier in `(0, 1]` applied to per-order / rolling notional auto caps.
    #[serde(default = "default_one_decimal")]
    pub notional_scale: FixedDecimal,
    /// Added to `min_conviction` (e.g. `10` raises 75 -> 85).
    #[serde(default)]
    pub conviction_bump: i32,
    #[serde(default)]
    pub risk_increasing_floor: Option<PermissionAction>,
    #[serde(default)]
    pub demote_turbo: bool,
}

fn default_one_decimal() -> FixedDecimal {
    FixedDecimal::ONE
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DrawdownAutonomyTier {
    /// Positive intraday drawdown magnitude (e.g. `0.015` = `-1.5%`).
    pub min_intraday_drawdown_pct: FixedDecimal,
    #[serde(default)]
    pub min_consecutive_losses: Option<u32>,
    #[serde(default = "default_one_decimal")]
    pub notional_scale: FixedDecimal,
    #[serde(default)]
    pub conviction_bump: i32,
    #[serde(default)]
    pub demote_turbo: bool,
    #[serde(default)]
    pub risk_increasing_floor: Option<PermissionAction>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyGovernanceConfig {
    #[serde(default = "default_equity_ttl")]
    pub approval_ttl_seconds_equity: u64,
    #[serde(default = "default_option_ttl")]
    pub approval_ttl_seconds_option: u64,
    #[serde(default = "default_approval_slippage_bps")]
    pub max_approval_slippage_bps: u32,
    #[serde(default = "default_review_action")]
    pub unknown_metadata_action: PermissionAction,
    #[serde(default = "default_true")]
    pub require_explicit_loosen_confirm: bool,
}

fn default_equity_ttl() -> u64 {
    900
}
fn default_option_ttl() -> u64 {
    300
}
fn default_approval_slippage_bps() -> u32 {
    DEFAULT_APPROVAL_SLIPPAGE_BPS
}

impl Default for PolicyGovernanceConfig {
    fn default() -> Self {
        Self {
            approval_ttl_seconds_equity: default_equity_ttl(),
            approval_ttl_seconds_option: default_option_ttl(),
            max_approval_slippage_bps: default_approval_slippage_bps(),
            unknown_metadata_action: PermissionAction::HumanReview,
            require_explicit_loosen_confirm: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PermissionRule {
    pub id: String,
    #[serde(default)]
    pub description: String,
    pub action: PermissionAction,
    #[serde(default)]
    pub review_tier: ReviewTier,
    #[serde(default)]
    pub risk_reducing_exempt: bool,
    /// Shadow/dry-run rule: evaluated and recorded in `shadow_traces`, NEVER blocks execution.
    #[serde(default)]
    pub shadow: bool,
    #[serde(default)]
    pub broker_envs: Vec<ExecutionEnv>,
    /// Inclusive lower notional bound (`notional >= min_notional_usd`).
    #[serde(default)]
    pub min_notional_usd: Option<FixedDecimal>,
    /// Exclusive lower notional bound (`notional > notional_gt_usd`).
    #[serde(default)]
    pub notional_gt_usd: Option<FixedDecimal>,
    /// Inclusive upper notional bound (`notional <= max_notional_usd`).
    #[serde(default)]
    pub max_notional_usd: Option<FixedDecimal>,
    /// Inclusive lower equity-percentage bound (ratio, e.g. `0.05` = 5% of NAV).
    #[serde(default)]
    pub min_equity_pct: Option<FixedDecimal>,
    /// Inclusive upper equity-percentage bound (ratio, e.g. `0.25` = 25% of NAV).
    #[serde(default)]
    pub max_equity_pct: Option<FixedDecimal>,
    #[serde(default)]
    pub order_types: Vec<PermissionOrderType>,
    #[serde(default)]
    pub sides: Vec<PermissionSide>,
    #[serde(default)]
    pub risk_effects: Vec<PermissionRiskEffect>,
    #[serde(default)]
    pub asset_classes: Vec<AssetType>,
    #[serde(default)]
    pub sectors: Vec<String>,
    #[serde(default)]
    pub industries: Vec<String>,
    #[serde(default)]
    pub symbols: Vec<String>,
    #[serde(default)]
    pub exclude_symbols: Vec<String>,
    #[serde(default)]
    pub market_sessions: Vec<MarketSession>,
    /// Optional per-rule conviction threshold for `AGENT_DECIDES` (0..=100).
    #[serde(default)]
    pub min_conviction: Option<i32>,
}

impl Default for PermissionRule {
    fn default() -> Self {
        Self {
            id: String::new(),
            description: String::new(),
            action: PermissionAction::HumanReview,
            review_tier: ReviewTier::Single,
            risk_reducing_exempt: false,
            shadow: false,
            broker_envs: Vec::new(),
            min_notional_usd: None,
            notional_gt_usd: None,
            max_notional_usd: None,
            min_equity_pct: None,
            max_equity_pct: None,
            order_types: Vec::new(),
            sides: Vec::new(),
            risk_effects: Vec::new(),
            asset_classes: Vec::new(),
            sectors: Vec::new(),
            industries: Vec::new(),
            symbols: Vec::new(),
            exclude_symbols: Vec::new(),
            market_sessions: Vec::new(),
            min_conviction: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PermissionPolicyConfig {
    #[serde(default = "default_policy_schema_version")]
    pub schema_version: u32,
    #[serde(default)]
    pub preset: Option<String>,
    /// Default action in `PAPER` mode when no rule matches.
    /// NOTE: In `LIVE` mode, baseline defaults fail-closed to `HUMAN_REVIEW` (Full Human Control)
    /// unless explicit rules, protective-exit fast-track, or an active Turbo Grant apply.
    #[serde(default)]
    pub default_action: Option<PermissionAction>,
    #[serde(default)]
    pub risk_reducing_policy: RiskReducingPolicy,
    #[serde(default)]
    pub turbo_mode: TurboModeConfig,
    /// Unconditional restricted symbols (`DENY`, `risk_reducing_exempt: false`, never bypassed by Turbo).
    #[serde(default)]
    pub restricted_symbols: Vec<String>,
    #[serde(default)]
    pub velocity_budgets: Vec<RollingVelocityBudget>,
    #[serde(default)]
    pub concentration_caps: ConcentrationCaps,
    #[serde(default)]
    pub regime_adjustments: Vec<RegimeAutonomyAdjustment>,
    #[serde(default)]
    pub drawdown_ladder: Vec<DrawdownAutonomyTier>,
    /// Minimum conviction (`0..=100`) required for `AGENT_DECIDES` auto-execution.
    #[serde(default = "default_min_conviction")]
    pub agent_decides_min_conviction: i32,
    /// Minimum Dexter grounded metrics required for `AGENT_DECIDES` (default `1`).
    #[serde(default = "default_min_grounded_metrics")]
    pub min_grounded_metrics: usize,
    /// Fallback action when `AGENT_DECIDES` fails conviction or Dexter grounding (`HUMAN_REVIEW` or `DENY`).
    #[serde(default = "default_agent_fallback")]
    pub agent_decides_fallback: PermissionAction,
    /// Escalate first-time unheld ticker entries to `HUMAN_REVIEW` when true.
    #[serde(default)]
    pub escalate_novel_symbols: bool,
    /// Optional pinned strategy template SHA-256; mismatch escalates `RISK_INCREASING` orders to `HUMAN_REVIEW`.
    #[serde(default)]
    pub pinned_template_sha256: Option<String>,
    /// Maximum bounded permission-adaptation retries in a single cycle (`0` or `1`, default `1`).
    #[serde(default = "default_max_adapt_retries")]
    pub max_permission_adapt_retries: u8,
    #[serde(default)]
    pub governance: PolicyGovernanceConfig,
    #[serde(default)]
    pub rules: Vec<PermissionRule>,
}

fn default_policy_schema_version() -> u32 {
    2
}

fn default_min_conviction() -> i32 {
    DEFAULT_AGENT_DECIDES_MIN_CONVICTION
}

fn default_min_grounded_metrics() -> usize {
    1
}

fn default_agent_fallback() -> PermissionAction {
    PermissionAction::HumanReview
}

fn default_max_adapt_retries() -> u8 {
    DEFAULT_MAX_PERMISSION_ADAPT_RETRIES
}

impl Default for PermissionPolicyConfig {
    fn default() -> Self {
        Self {
            schema_version: 2,
            preset: None,
            default_action: None,
            risk_reducing_policy: RiskReducingPolicy::default(),
            turbo_mode: TurboModeConfig::default(),
            restricted_symbols: Vec::new(),
            velocity_budgets: Vec::new(),
            concentration_caps: ConcentrationCaps::default(),
            regime_adjustments: Vec::new(),
            drawdown_ladder: Vec::new(),
            agent_decides_min_conviction: DEFAULT_AGENT_DECIDES_MIN_CONVICTION,
            min_grounded_metrics: 1,
            agent_decides_fallback: PermissionAction::HumanReview,
            escalate_novel_symbols: false,
            pinned_template_sha256: None,
            max_permission_adapt_retries: DEFAULT_MAX_PERMISSION_ADAPT_RETRIES,
            governance: PolicyGovernanceConfig::default(),
            rules: Vec::new(),
        }
    }
}

impl PermissionPolicyConfig {
    /// Deterministic SHA-256 fingerprint over the serialized policy structure.
    pub fn policy_sha256(&self) -> String {
        let canonical = serde_json::to_vec(self).unwrap_or_default();
        let mut h = Sha256::new();
        h.update(&canonical);
        hex::encode(h.finalize())
    }

    pub fn validate(&self) -> Result<(), String> {
        if !(0..=100).contains(&self.agent_decides_min_conviction) {
            return Err(format!(
                "permission_policy.agent_decides_min_conviction must be in 0..=100, got {}",
                self.agent_decides_min_conviction
            ));
        }
        if !matches!(
            self.agent_decides_fallback,
            PermissionAction::HumanReview | PermissionAction::Deny
        ) {
            return Err(format!(
                "permission_policy.agent_decides_fallback must be HUMAN_REVIEW or DENY, got {}",
                self.agent_decides_fallback
            ));
        }
        if self.max_permission_adapt_retries > 1 {
            return Err(format!(
                "permission_policy.max_permission_adapt_retries must be 0 or 1, got {}",
                self.max_permission_adapt_retries
            ));
        }
        // Validate Turbo Mode invariants (fail-closed!)
        if self.turbo_mode.mode == TurboModeKind::Full && !self.turbo_mode.confirm_full_turbo {
            return Err(
                "permission_policy.turbo_mode.mode == FULL strictly requires `confirm_full_turbo: true`"
                    .into(),
            );
        }
        if !matches!(
            self.turbo_mode.execution_mode,
            PermissionAction::AlwaysAllow | PermissionAction::AgentDecides
        ) {
            return Err(format!(
                "permission_policy.turbo_mode.execution_mode must be AGENT_DECIDES or ALWAYS_ALLOW, got {}",
                self.turbo_mode.execution_mode
            ));
        }
        if let Some(ref exp) = self.turbo_mode.expires_at_utc {
            if !exp.trim().is_empty() && DateTime::parse_from_rfc3339(exp.trim()).is_err() {
                return Err(format!(
                    "permission_policy.turbo_mode.expires_at_utc is not valid RFC-3339: `{exp}`"
                ));
            }
        }
        for (name, val) in [
            ("turbo_mode.max_order_notional_usd", self.turbo_mode.max_order_notional_usd),
            ("turbo_mode.max_hourly_notional_usd", self.turbo_mode.max_hourly_notional_usd),
            ("turbo_mode.max_daily_notional_usd", self.turbo_mode.max_daily_notional_usd),
            ("turbo_mode.max_weekly_notional_usd", self.turbo_mode.max_weekly_notional_usd),
            ("turbo_mode.max_symbol_daily_notional_usd", self.turbo_mode.max_symbol_daily_notional_usd),
        ] {
            if let Some(v) = val {
                if !v.is_positive() {
                    return Err(format!("permission_policy.{name} must be > 0, got {v}"));
                }
            }
        }
        if let Some(pct) = self.turbo_mode.max_order_equity_pct {
            if !pct.is_positive() || pct > FixedDecimal::ONE {
                return Err(format!(
                    "permission_policy.turbo_mode.max_order_equity_pct must be within (0, 1], got {pct}"
                ));
            }
        }
        if let Some(dd) = self.turbo_mode.auto_demote_on.auto_demote_drawdown_pct {
            if !dd.is_positive() || dd > FixedDecimal::ONE {
                return Err(format!(
                    "permission_policy.turbo_mode.auto_demote_on.auto_demote_drawdown_pct must be within (0, 1], got {dd}"
                ));
            }
        }
        // LIMITED Turbo must be genuinely limited: a non-empty positive scope matcher PLUS at
        // least one per-order or rolling daily cap (otherwise it silently acts as unbounded FULL
        // Turbo without `confirm_full_turbo` or the LIVE 4-lock).
        if self.turbo_mode.mode == TurboModeKind::Limited {
            if !self.turbo_mode.scope.has_positive_matcher() {
                return Err(
                    "permission_policy.turbo_mode.mode == LIMITED requires a non-empty scope (symbols, sectors, industries, asset_classes, order_types, sides, risk_effects, or market_sessions)"
                        .into(),
                );
            }
            let has_per_order_cap = self.turbo_mode.max_order_notional_usd.is_some()
                || self.turbo_mode.max_order_equity_pct.is_some();
            let has_daily_cap = self.turbo_mode.max_daily_notional_usd.is_some()
                || self.turbo_mode.max_symbol_daily_notional_usd.is_some()
                || self.turbo_mode.max_daily_auto_orders.is_some();
            if !has_per_order_cap && !has_daily_cap {
                return Err(
                    "permission_policy.turbo_mode.mode == LIMITED requires a per-order cap (max_order_notional_usd / max_order_equity_pct) or a daily cap (max_daily_notional_usd / max_symbol_daily_notional_usd / max_daily_auto_orders)"
                        .into(),
                );
            }
        }
        // Escalation-only knobs may only ever tighten (HUMAN_REVIEW or DENY), never grant.
        let escalation_only = |name: String, action: PermissionAction| -> Result<(), String> {
            if matches!(action, PermissionAction::HumanReview | PermissionAction::Deny) {
                Ok(())
            } else {
                Err(format!(
                    "permission_policy.{name} is escalation-only and must be HUMAN_REVIEW or DENY, got {action}"
                ))
            }
        };
        escalation_only(
            "concentration_caps.on_breach".into(),
            self.concentration_caps.on_breach,
        )?;
        escalation_only(
            "governance.unknown_metadata_action".into(),
            self.governance.unknown_metadata_action,
        )?;
        for (idx, adj) in self.regime_adjustments.iter().enumerate() {
            if let Some(floor) = adj.risk_increasing_floor {
                escalation_only(format!("regime_adjustments[{idx}].risk_increasing_floor"), floor)?;
            }
        }
        for (idx, tier) in self.drawdown_ladder.iter().enumerate() {
            if let Some(floor) = tier.risk_increasing_floor {
                escalation_only(format!("drawdown_ladder[{idx}].risk_increasing_floor"), floor)?;
            }
        }
        for (idx, vb) in self.velocity_budgets.iter().enumerate() {
            if vb.window_seconds <= 0 {
                return Err(format!(
                    "permission_policy.velocity_budgets[{idx}].window_seconds must be > 0"
                ));
            }
            if !matches!(vb.on_exceed, PermissionAction::HumanReview | PermissionAction::Deny) {
                return Err(format!(
                    "permission_policy.velocity_budgets[{idx}].on_exceed must be HUMAN_REVIEW or DENY"
                ));
            }
        }
        for (name, pct) in [
            ("concentration_caps.max_single_name_pct", self.concentration_caps.max_single_name_pct),
            ("concentration_caps.max_sector_pct", self.concentration_caps.max_sector_pct),
            ("concentration_caps.max_leveraged_etf_pct", self.concentration_caps.max_leveraged_etf_pct),
        ] {
            if let Some(p) = pct {
                if p.is_negative() || p > FixedDecimal::ONE {
                    return Err(format!("permission_policy.{name} must be within [0, 1], got {p}"));
                }
            }
        }
        for (idx, adj) in self.regime_adjustments.iter().enumerate() {
            if !adj.notional_scale.is_positive() || adj.notional_scale > FixedDecimal::ONE {
                return Err(format!(
                    "permission_policy.regime_adjustments[{idx}].notional_scale must be within (0, 1]"
                ));
            }
        }
        for (idx, tier) in self.drawdown_ladder.iter().enumerate() {
            if !tier.min_intraday_drawdown_pct.is_positive()
                || tier.min_intraday_drawdown_pct > FixedDecimal::ONE
            {
                return Err(format!(
                    "permission_policy.drawdown_ladder[{idx}].min_intraday_drawdown_pct must be within (0, 1]"
                ));
            }
            if !tier.notional_scale.is_positive() || tier.notional_scale > FixedDecimal::ONE {
                return Err(format!(
                    "permission_policy.drawdown_ladder[{idx}].notional_scale must be within (0, 1]"
                ));
            }
        }
        for (idx, rule) in self.rules.iter().enumerate() {
            if let Some(c) = rule.min_conviction {
                if !(0..=100).contains(&c) {
                    return Err(format!(
                        "permission_policy.rules[{idx}] min_conviction must be in 0..=100, got {c}"
                    ));
                }
            }
            if let Some(min_n) = rule.min_notional_usd {
                if min_n.is_negative() {
                    return Err(format!(
                        "permission_policy.rules[{idx}] min_notional_usd cannot be negative"
                    ));
                }
            }
            if let Some(gt_n) = rule.notional_gt_usd {
                if gt_n.is_negative() {
                    return Err(format!(
                        "permission_policy.rules[{idx}] notional_gt_usd cannot be negative"
                    ));
                }
            }
            if let Some(max_n) = rule.max_notional_usd {
                if max_n.is_negative() {
                    return Err(format!(
                        "permission_policy.rules[{idx}] max_notional_usd cannot be negative"
                    ));
                }
                if let Some(min_n) = rule.min_notional_usd {
                    if min_n > max_n {
                        return Err(format!(
                            "permission_policy.rules[{idx}] min_notional_usd ({min_n}) > max_notional_usd ({max_n})"
                        ));
                    }
                }
            }
            if let Some(min_p) = rule.min_equity_pct {
                if min_p.is_negative() || min_p > FixedDecimal::ONE {
                    return Err(format!(
                        "permission_policy.rules[{idx}] min_equity_pct must be within [0, 1], got {min_p}"
                    ));
                }
            }
            if let Some(max_p) = rule.max_equity_pct {
                if max_p.is_negative() || max_p > FixedDecimal::ONE {
                    return Err(format!(
                        "permission_policy.rules[{idx}] max_equity_pct must be within [0, 1], got {max_p}"
                    ));
                }
                if let Some(min_p) = rule.min_equity_pct {
                    if min_p > max_p {
                        return Err(format!(
                            "permission_policy.rules[{idx}] min_equity_pct ({min_p}) > max_equity_pct ({max_p})"
                        ));
                    }
                }
            }
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Persistent Sliding Rolling-Window Velocity Ledger (Anti-Smurfing + Restart Safe)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VelocityEntry {
    pub timestamp_utc: String,
    pub agent_id: String,
    pub execution_env: ExecutionEnv,
    pub symbol: String,
    pub notional_usd: FixedDecimal,
    pub risk_effect: PermissionRiskEffect,
    pub client_order_id: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct VelocityLedgerFile {
    #[serde(default = "default_ledger_version")]
    schema_version: u32,
    #[serde(default)]
    entries: Vec<VelocityEntry>,
}

fn default_ledger_version() -> u32 {
    1
}

#[derive(Debug, Clone, Default)]
pub struct RollingWindowSnapshot {
    pub total_notional_usd: FixedDecimal,
    pub symbol_notional_usd: FixedDecimal,
    pub order_count: u32,
}

#[derive(Debug, Clone)]
pub struct VelocityLedger {
    path: PathBuf,
}

impl VelocityLedger {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    /// Builds the ledger at the single shared `resolve_velocity_ledger_path` location used by
    /// both the trading engine and the approval executor.
    pub fn from_config(config: &crate::config::AgentConfig) -> Self {
        Self::new(crate::state::resolve_velocity_ledger_path(config))
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    fn load_file(&self) -> Result<VelocityLedgerFile, std::io::Error> {
        crate::state::read_json_or_default(&self.path)
    }

    /// Loads all ledger entries. A corrupt or unreadable ledger is a hard error (callers must
    /// fail closed whenever velocity budgets, Turbo caps, or LIVE trading depend on it).
    pub fn load_entries(&self) -> Result<Vec<VelocityEntry>, std::io::Error> {
        Ok(self.load_file()?.entries)
    }

    /// Appends an order intent entry and prunes records older than 7 days under an exclusive
    /// advisory lock (load -> mutate -> atomic save), so concurrent daemon + CLI writers can
    /// never lose updates. Idempotent by `client_order_id`.
    pub fn record_entry(
        &self,
        entry: VelocityEntry,
        now_utc: DateTime<Utc>,
    ) -> Result<(), std::io::Error> {
        let _guard =
            crate::state::acquire_exclusive_lock(&self.path, crate::state::STATE_LOCK_TIMEOUT)?;
        let mut file = self.load_file()?;
        let cutoff = now_utc - ChronoDuration::seconds(VELOCITY_RETENTION_SECONDS);
        file.entries.retain(|e| {
            DateTime::parse_from_rfc3339(&e.timestamp_utc)
                .map(|dt| dt.with_timezone(&Utc) >= cutoff)
                .unwrap_or(false)
        });
        if !entry.client_order_id.is_empty()
            && file
                .entries
                .iter()
                .any(|e| e.client_order_id == entry.client_order_id)
        {
            return Ok(());
        }
        file.entries.push(entry);
        crate::state::atomic_write_json_0600(&self.path, &file)
    }

    /// Removes a previously-recorded intent entry (e.g. the broker definitively rejected the
    /// order after the intent was persisted pre-submit). Returns whether an entry was removed.
    pub fn remove_entry(&self, client_order_id: &str) -> Result<bool, std::io::Error> {
        if client_order_id.trim().is_empty() {
            return Ok(false);
        }
        let _guard =
            crate::state::acquire_exclusive_lock(&self.path, crate::state::STATE_LOCK_TIMEOUT)?;
        let mut file = self.load_file()?;
        let before = file.entries.len();
        file.entries.retain(|e| e.client_order_id != client_order_id);
        if file.entries.len() == before {
            return Ok(false);
        }
        crate::state::atomic_write_json_0600(&self.path, &file)?;
        Ok(true)
    }
}

/// Computes exact sliding-window totals over `[now_utc - window_secs, now_utc]`, combining
/// persisted ledger entries, resting broker open orders (deduped by `client_order_id`),
/// and pending approval intents so neither restarts, UTC midnight resets, nor pending
/// orders can be exploited for smurfing/splitting.
#[allow(clippy::too_many_arguments)]
pub fn compute_sliding_window_totals(
    entries: &[VelocityEntry],
    open_orders: &[OpenOrder],
    pending_symbol_notional: &BTreeMap<String, FixedDecimal>,
    pending_total_notional: FixedDecimal,
    agent_id: &str,
    execution_env: ExecutionEnv,
    symbol: &str,
    window_seconds: i64,
    now_utc: DateTime<Utc>,
) -> RollingWindowSnapshot {
    let cutoff = now_utc - ChronoDuration::seconds(window_seconds.max(1));
    let sym_upper = canonicalize_symbol(symbol);
    let mut seen_coids: BTreeSet<String> = BTreeSet::new();
    let mut total_notional = FixedDecimal::ZERO;
    let mut symbol_notional = FixedDecimal::ZERO;
    let mut order_count: u32 = 0;

    for e in entries {
        if e.agent_id != agent_id || e.execution_env != execution_env {
            continue;
        }
        if e.risk_effect != PermissionRiskEffect::RiskIncreasing {
            continue;
        }
        let Ok(ts) = DateTime::parse_from_rfc3339(&e.timestamp_utc) else {
            continue;
        };
        let ts_utc = ts.with_timezone(&Utc);
        if ts_utc < cutoff || ts_utc > now_utc + ChronoDuration::seconds(60) {
            continue;
        }
        if !e.client_order_id.is_empty() {
            seen_coids.insert(e.client_order_id.clone());
        }
        total_notional = total_notional
            .checked_add(e.notional_usd)
            .unwrap_or(total_notional);
        if symbols_equal(&e.symbol, &sym_upper) {
            symbol_notional = symbol_notional
                .checked_add(e.notional_usd)
                .unwrap_or(symbol_notional);
        }
        order_count = order_count.saturating_add(1);
    }

    // Add resting open buy orders not already accounted for in the ledger
    for ord in open_orders {
        if !ord.client_order_id.is_empty() && seen_coids.contains(&ord.client_order_id) {
            continue;
        }
        if ord.side != OrderSide::Buy {
            continue;
        }
        let rem_qty = ord
            .quantity
            .checked_sub(ord.filled_quantity)
            .unwrap_or(FixedDecimal::ZERO);
        let ord_notional = ord.notional.unwrap_or_else(|| {
            ord.limit_price
                .and_then(|p| rem_qty.checked_mul(p).ok())
                .unwrap_or(FixedDecimal::ZERO)
        });
        if ord_notional.is_positive() {
            total_notional = total_notional
                .checked_add(ord_notional)
                .unwrap_or(total_notional);
            if symbols_equal(&ord.symbol, &sym_upper) {
                symbol_notional = symbol_notional
                    .checked_add(ord_notional)
                    .unwrap_or(symbol_notional);
            }
            order_count = order_count.saturating_add(1);
        }
    }

    // Include pending HUMAN_REVIEW orders queued in ApprovalQueue
    if pending_total_notional.is_positive() {
        total_notional = total_notional
            .checked_add(pending_total_notional)
            .unwrap_or(total_notional);
    }
    if let Some(&sym_pend) = pending_symbol_notional.get(&sym_upper) {
        if sym_pend.is_positive() {
            symbol_notional = symbol_notional
                .checked_add(sym_pend)
                .unwrap_or(symbol_notional);
        }
    }

    RollingWindowSnapshot {
        total_notional_usd: total_notional,
        symbol_notional_usd: symbol_notional,
        order_count,
    }
}

// ---------------------------------------------------------------------------
// Evaluation Input, Trace, Actionable Feedback & Verdict Types
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default)]
pub struct RuntimePermissionContext {
    pub now_utc: DateTime<Utc>,
    pub equity_nav: FixedDecimal,
    /// Intraday drawdown ratio (`<= 0`, e.g. `-0.025` for `-2.5%`).
    pub intraday_drawdown_pct: FixedDecimal,
    pub consecutive_losses: u32,
    pub consecutive_grounding_failures: u32,
    pub market_regime: Option<MarketCyclePhase>,
    pub vix_level: Option<FixedDecimal>,
    /// True when the local runtime turbo revocation sentinel file or env var is active.
    pub turbo_revoked: bool,
    /// True when all 4 live confirmation locks are active (required for FULL turbo on LIVE).
    pub live_4lock_confirmed: bool,
    /// Active strategy template SHA-256 (for `pinned_template_sha256` drift guard).
    pub template_sha256: Option<String>,
    /// Rolling 1h / 24h / 7d totals prior to this order (for velocity & anti-smurfing).
    pub rolling_1h: RollingWindowSnapshot,
    pub rolling_24h: RollingWindowSnapshot,
    pub rolling_7d: RollingWindowSnapshot,
    /// Existing positions for CRIMS pro-forma concentration & novel-symbol checks.
    pub current_symbol_position_usd: FixedDecimal,
    pub current_sector_exposure_usd: FixedDecimal,
    pub current_leveraged_etf_usd: FixedDecimal,
    pub current_gross_exposure_usd: FixedDecimal,
    pub is_novel_symbol: bool,
}

#[derive(Debug, Clone)]
pub struct OrderPermissionInput<'a> {
    pub broker_env: ExecutionEnv,
    pub order: &'a OrderIntent,
    pub notional_usd: FixedDecimal,
    pub equity_pct: FixedDecimal,
    pub side_kind: PermissionSide,
    pub risk_effect: PermissionRiskEffect,
    pub order_type_tags: Vec<PermissionOrderType>,
    pub sector: Option<String>,
    pub industry: Option<String>,
    pub market_session: MarketSession,
    pub conviction: Option<i32>,
    pub dexter_passed: bool,
    pub dexter_checked_count: usize,
    /// Extended v2 runtime context (rolling velocity, drawdown, regime, turbo lease, pro-forma).
    pub runtime: RuntimePermissionContext,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum PermissionOutcome {
    Allow,
    HumanReview,
    Deny,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PermissionRuleTrace {
    pub rule_id: String,
    pub dimension: String,
    pub action: PermissionAction,
    pub review_tier: ReviewTier,
    pub risk_reducing_exempt_applied: bool,
    pub shadow: bool,
    pub reason: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AllowedBounds {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_notional_usd: Option<FixedDecimal>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_equity_pct: Option<FixedDecimal>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remaining_daily_notional_usd: Option<FixedDecimal>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remaining_symbol_notional_usd: Option<FixedDecimal>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_order_types: Vec<PermissionOrderType>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_sessions: Vec<MarketSession>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub min_conviction_required: Option<i32>,
}

/// Structured, actionable permission feedback returned to the agent so it can adapt cleanly
/// INSIDE human bounds (never around them!).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PermissionFeedback {
    pub symbol: String,
    pub decision: PermissionOutcome,
    pub reason_code: String,
    pub human_message: String,
    pub allowed_bounds: AllowedBounds,
    pub can_adapt: bool,
    pub determining_rule_ids: Vec<String>,
}

/// Proactive deterministic permission bounds summary injected into `CycleContext` before Turn 0.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PermissionPromptSummary {
    pub execution_env: ExecutionEnv,
    pub policy_sha256: String,
    pub turbo_mode: TurboModeKind,
    pub turbo_active: bool,
    pub default_action: PermissionAction,
    pub auto_allow_protective_exits: bool,
    pub allowed_bounds: AllowedBounds,
    pub restricted_symbols: Vec<String>,
    pub restricted_sectors: Vec<String>,
    pub restricted_industries: Vec<String>,
    pub summary_text: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PermissionVerdict {
    pub raw_action: PermissionAction,
    pub outcome: PermissionOutcome,
    pub review_tier: ReviewTier,
    pub matched_rule_ids: Vec<String>,
    pub determining_rule_ids: Vec<String>,
    pub traces: Vec<PermissionRuleTrace>,
    pub shadow_traces: Vec<PermissionRuleTrace>,
    pub effective_turbo_mode: TurboModeKind,
    pub turbo_demoted: bool,
    pub turbo_demote_reason: Option<String>,
    pub effective_notional_scale: FixedDecimal,
    pub effective_min_conviction: i32,
    pub policy_sha256: String,
    pub missing_metadata_escalated: bool,
    pub explanation: String,
    pub feedback: Option<PermissionFeedback>,
}

/// Anti-conviction-gaming clamp (`#333`): on any adaptation retry turn, a revised order's
/// conviction is strictly clamped to `min(original_conviction, revised_conviction)` so an
/// LLM cannot inflate its conviction score to bypass an `AGENT_DECIDES` threshold.
pub fn clamp_retry_conviction(original: i32, revised: i32) -> i32 {
    original.min(revised)
}

/// Derives `PermissionSide` and `PermissionRiskEffect` deterministically from current held qty.
/// CRIMS/AIM semantics: strictly shrinking `|held_qty|` toward 0 without flipping sign is
/// `RISK_REDUCING`; opening, adding, or flipping sign across 0 is `RISK_INCREASING`.
pub fn classify_order_side_and_risk_effect(
    order: &OrderIntent,
    held_qty: FixedDecimal,
) -> (PermissionSide, PermissionRiskEffect) {
    match order.side {
        OrderSide::Buy => {
            if held_qty.is_negative() {
                let abs_short = held_qty.abs().unwrap_or(FixedDecimal::ZERO);
                if order.quantity <= abs_short {
                    (PermissionSide::Cover, PermissionRiskEffect::RiskReducing)
                } else {
                    (PermissionSide::Buy, PermissionRiskEffect::RiskIncreasing)
                }
            } else {
                (PermissionSide::Buy, PermissionRiskEffect::RiskIncreasing)
            }
        }
        OrderSide::Sell => {
            let held_long = held_qty.max(FixedDecimal::ZERO);
            if held_long.is_positive() && order.quantity <= held_long {
                (PermissionSide::Sell, PermissionRiskEffect::RiskReducing)
            } else {
                (PermissionSide::Short, PermissionRiskEffect::RiskIncreasing)
            }
        }
    }
}

/// Batch-aware pro-forma position book used to classify each order's risk effect against the
/// holdings that will actually remain once working sells/buys and EARLIER orders of the same
/// batch execute (anti-smurfing: selling `2 x 10` while holding `10` makes the 2nd a new short).
///
/// Netting is deliberately asymmetric and conservative: working/earlier SELLs consume long
/// inventory available to later SELLs, and working/earlier BUYs consume short inventory available
/// to later BUY-to-cover orders. Working orders never *add* inventory for classification.
#[derive(Debug, Clone, Default)]
pub struct ProFormaBook {
    held: BTreeMap<String, FixedDecimal>,
    pending_sell: BTreeMap<String, FixedDecimal>,
    pending_buy: BTreeMap<String, FixedDecimal>,
}

impl ProFormaBook {
    /// Builds the book from broker positions and working open orders. Open orders whose
    /// `client_order_id` starts with `exclude_order_prefix` are skipped (the engine cancels and
    /// replaces agent-owned resting orders on any symbol it trades before submitting).
    pub fn new(
        positions: &[PositionSnapshot],
        open_orders: &[OpenOrder],
        exclude_order_prefix: Option<&str>,
    ) -> Self {
        let mut book = Self::default();
        for pos in positions {
            let s = canonicalize_symbol(&pos.symbol);
            if s.is_empty() {
                continue;
            }
            let entry = book.held.entry(s).or_insert(FixedDecimal::ZERO);
            *entry = entry.checked_add(pos.quantity).unwrap_or(*entry);
        }
        for ord in open_orders {
            if exclude_order_prefix
                .filter(|p| !p.is_empty())
                .is_some_and(|p| ord.client_order_id.starts_with(p))
            {
                continue;
            }
            let s = canonicalize_symbol(&ord.symbol);
            if s.is_empty() || !ord.remaining_quantity.is_positive() {
                continue;
            }
            let bucket = match ord.side {
                OrderSide::Sell => &mut book.pending_sell,
                OrderSide::Buy => &mut book.pending_buy,
            };
            let entry = bucket.entry(s).or_insert(FixedDecimal::ZERO);
            *entry = entry.checked_add(ord.remaining_quantity).unwrap_or(*entry);
        }
        book
    }

    /// Raw broker-held quantity for a symbol (signed; negative = short).
    pub fn held(&self, symbol: &str) -> FixedDecimal {
        self.held
            .get(&canonicalize_symbol(symbol))
            .copied()
            .unwrap_or(FixedDecimal::ZERO)
    }

    /// Effective signed holdings available to `order` after netting working + earlier batch orders.
    pub fn effective_held_for(&self, order: &OrderIntent) -> FixedDecimal {
        let sym = canonicalize_symbol(&order.symbol);
        let held = self.held(&sym);
        match order.side {
            OrderSide::Sell => {
                let long = held.max(FixedDecimal::ZERO);
                let consumed = self.pending_sell.get(&sym).copied().unwrap_or(FixedDecimal::ZERO);
                long.checked_sub(consumed)
                    .unwrap_or(FixedDecimal::ZERO)
                    .max(FixedDecimal::ZERO)
            }
            OrderSide::Buy => {
                if !held.is_negative() {
                    return held;
                }
                let short_abs = held.abs().unwrap_or(FixedDecimal::ZERO);
                let consumed = self.pending_buy.get(&sym).copied().unwrap_or(FixedDecimal::ZERO);
                let remaining = short_abs
                    .checked_sub(consumed)
                    .unwrap_or(FixedDecimal::ZERO)
                    .max(FixedDecimal::ZERO);
                remaining.checked_neg().unwrap_or(FixedDecimal::ZERO)
            }
        }
    }

    pub fn classify(&self, order: &OrderIntent) -> (PermissionSide, PermissionRiskEffect) {
        classify_order_side_and_risk_effect(order, self.effective_held_for(order))
    }

    /// Records `order` as consuming inventory for every LATER order in the same batch.
    pub fn commit(&mut self, order: &OrderIntent) {
        let sym = canonicalize_symbol(&order.symbol);
        let bucket = match order.side {
            OrderSide::Sell => &mut self.pending_sell,
            OrderSide::Buy => &mut self.pending_buy,
        };
        let entry = bucket.entry(sym).or_insert(FixedDecimal::ZERO);
        *entry = entry.checked_add(order.quantity).unwrap_or(*entry);
    }
}

/// Shared, read-only per-batch context used to build Stage B `OrderPermissionInput`s. The exact
/// same builder is used by the trading engine AND the approve-time policy re-check, so approvals
/// are re-evaluated with the real side/risk effect, sector/industry, equity, rolling velocity,
/// exposures, and streak counters (never a synthetic BUY / no-sector / zero-totals input).
#[derive(Debug, Clone)]
pub struct PermissionInputContext<'a> {
    pub agent_id: &'a str,
    pub execution_env: ExecutionEnv,
    pub snapshot: &'a crate::risk::AccountSnapshot,
    pub sector_by_sym: &'a BTreeMap<String, Option<String>>,
    pub desk_cards: &'a BTreeMap<String, Value>,
    pub ground_truth: &'a BTreeMap<String, GroundTruthPackProto>,
    pub quotes: &'a BTreeMap<String, Value>,
    pub open_orders: &'a [OpenOrder],
    pub pending_symbol_notional: &'a BTreeMap<String, FixedDecimal>,
    pub pending_total_notional: FixedDecimal,
    pub market_session: MarketSession,
    pub market_regime: Option<MarketCyclePhase>,
    pub vix_level: Option<FixedDecimal>,
    pub dexter_passed: bool,
    pub dexter_checked_count: usize,
    pub consecutive_losses: u32,
    pub consecutive_grounding_failures: u32,
    pub turbo_revoked: bool,
    pub live_4lock_confirmed: bool,
    pub template_sha256: Option<String>,
    pub now_utc: DateTime<Utc>,
}

/// Maps every held symbol to its sector (for pro-forma sector concentration).
pub fn build_sector_by_symbol(
    positions: &[PositionSnapshot],
    desk_cards: &BTreeMap<String, Value>,
    ground_truth: &BTreeMap<String, GroundTruthPackProto>,
    quotes: &BTreeMap<String, Value>,
) -> BTreeMap<String, Option<String>> {
    let mut out = BTreeMap::new();
    for pos in positions {
        let s = crate::symbols::canonicalize_symbol(&pos.symbol);
        if s.is_empty() {
            continue;
        }
        let (sec, _) = extract_symbol_sector_industry(&s, desk_cards, ground_truth, quotes);
        out.insert(s, sec);
    }
    out
}

/// Exact signed intraday drawdown ratio (e.g. `-0.03` for `-3.0%`).
pub fn intraday_drawdown_ratio(snapshot: &crate::risk::AccountSnapshot) -> FixedDecimal {
    if snapshot.last_equity.is_positive() && snapshot.equity_nav < snapshot.last_equity {
        snapshot
            .equity_nav
            .checked_sub(snapshot.last_equity)
            .and_then(|delta| FixedDecimal::pct_ratio(delta, snapshot.last_equity))
            .unwrap_or(FixedDecimal::ZERO)
    } else if snapshot.drawdown_pct.is_positive() {
        FixedDecimal::pct_ratio(
            snapshot
                .drawdown_pct
                .checked_neg()
                .unwrap_or(FixedDecimal::ZERO),
            FixedDecimal::HUNDRED,
        )
        .unwrap_or(FixedDecimal::ZERO)
    } else {
        FixedDecimal::ZERO
    }
}

/// Builds the full Stage B permission input for one order. `ledger_entries` carries the
/// persisted ledger PLUS earlier orders of the same batch. Returns the input and its rolling
/// 24h snapshot (for feedback synthesis).
#[allow(clippy::too_many_arguments)]
pub fn build_order_permission_input<'a>(
    ctx: &PermissionInputContext<'_>,
    ledger_entries: &[VelocityEntry],
    order: &'a OrderIntent,
    exposure_notional: FixedDecimal,
    side_kind: PermissionSide,
    risk_effect: PermissionRiskEffect,
    sector: Option<String>,
    industry: Option<String>,
    conviction: Option<i32>,
) -> (OrderPermissionInput<'a>, RollingWindowSnapshot) {
    let equity_pct = if ctx.snapshot.equity_nav.is_positive() {
        FixedDecimal::pct_ratio(exposure_notional, ctx.snapshot.equity_nav)
            .unwrap_or(FixedDecimal::ONE)
    } else {
        FixedDecimal::ONE
    };
    let window = |secs: i64| {
        compute_sliding_window_totals(
            ledger_entries,
            ctx.open_orders,
            ctx.pending_symbol_notional,
            ctx.pending_total_notional,
            ctx.agent_id,
            ctx.execution_env,
            &order.symbol,
            secs,
            ctx.now_utc,
        )
    };
    let rolling_1h = window(3_600);
    let rolling_24h = window(86_400);
    let rolling_7d = window(604_800);
    let (sym_usd, sec_usd, lev_usd, gross_usd, is_novel) = compute_current_exposures(
        &ctx.snapshot.positions,
        &order.symbol,
        sector.as_deref(),
        ctx.sector_by_sym,
    );
    let rolling_24h_ret = rolling_24h.clone();
    let input = OrderPermissionInput {
        broker_env: ctx.execution_env,
        order,
        notional_usd: exposure_notional,
        equity_pct,
        side_kind,
        risk_effect,
        order_type_tags: order_type_tags(order),
        sector,
        industry,
        market_session: ctx.market_session,
        conviction,
        dexter_passed: ctx.dexter_passed,
        dexter_checked_count: ctx.dexter_checked_count,
        runtime: RuntimePermissionContext {
            now_utc: ctx.now_utc,
            equity_nav: ctx.snapshot.equity_nav,
            intraday_drawdown_pct: intraday_drawdown_ratio(ctx.snapshot),
            consecutive_losses: ctx.consecutive_losses,
            consecutive_grounding_failures: ctx.consecutive_grounding_failures,
            market_regime: ctx.market_regime,
            vix_level: ctx.vix_level,
            turbo_revoked: ctx.turbo_revoked,
            live_4lock_confirmed: ctx.live_4lock_confirmed,
            template_sha256: ctx.template_sha256.clone(),
            rolling_1h,
            rolling_24h,
            rolling_7d,
            current_symbol_position_usd: sym_usd,
            current_sector_exposure_usd: sec_usd,
            current_leveraged_etf_usd: lev_usd,
            current_gross_exposure_usd: gross_usd,
            is_novel_symbol: is_novel,
        },
    };
    (input, rolling_24h_ret)
}

/// True when a velocity-ledger fault must fail closed: LIVE trading, any configured rolling
/// velocity budget, or any Turbo Mode (whose caps are computed from the ledger).
pub fn velocity_ledger_enforced(
    policy: Option<&PermissionPolicyConfig>,
    execution_env: ExecutionEnv,
    broker_is_live: bool,
) -> bool {
    broker_is_live
        || execution_env == ExecutionEnv::Live
        || policy.is_some_and(|p| {
            !p.velocity_budgets.is_empty() || p.turbo_mode.mode != TurboModeKind::Off
        })
}

/// True when a velocity-ledger load/persist fault must block an order of `risk_effect`.
/// Covers every `RISK_INCREASING` order when velocity is enforced, plus `RISK_REDUCING` exits
/// if any velocity budget is non-exempt (`!risk_reducing_exempt` or `on_exceed == DENY`).
pub fn ledger_required_for_effect(
    policy: Option<&PermissionPolicyConfig>,
    execution_env: ExecutionEnv,
    broker_is_live: bool,
    risk_effect: PermissionRiskEffect,
) -> bool {
    if !velocity_ledger_enforced(policy, execution_env, broker_is_live) {
        return false;
    }
    if risk_effect == PermissionRiskEffect::RiskIncreasing {
        return true;
    }
    policy.is_some_and(|p| {
        p.velocity_budgets
            .iter()
            .any(|vb| !vb.risk_reducing_exempt || vb.on_exceed == PermissionAction::Deny)
    })
}

pub fn order_type_tags(order: &OrderIntent) -> Vec<PermissionOrderType> {
    let mut tags = vec![match order.order_type {
        OrderType::Market => PermissionOrderType::Market,
        OrderType::Limit => PermissionOrderType::Limit,
        OrderType::Stop => PermissionOrderType::Stop,
        OrderType::StopLimit => PermissionOrderType::StopLimit,
    }];
    if order.extended_hours {
        tags.push(PermissionOrderType::ExtendedHours);
    }
    tags
}

/// Computes current position / sector / leveraged-ETF / gross USD exposure from broker positions
/// using verified ground-truth / mark prices (NEVER LLM-supplied numbers).
pub fn compute_current_exposures(
    positions: &[PositionSnapshot],
    symbol: &str,
    sector: Option<&str>,
    sector_by_symbol: &BTreeMap<String, Option<String>>,
) -> (FixedDecimal, FixedDecimal, FixedDecimal, FixedDecimal, bool) {
    let sym_upper = canonicalize_symbol(symbol);
    let mut sym_usd = FixedDecimal::ZERO;
    let mut sec_usd = FixedDecimal::ZERO;
    let mut lev_usd = FixedDecimal::ZERO;
    let mut gross_usd = FixedDecimal::ZERO;
    let mut held = false;

    for pos in positions {
        let mv = pos
            .market_value
            .abs()
            .unwrap_or_else(|_| pos.quantity.abs().unwrap_or(FixedDecimal::ZERO));
        if !mv.is_positive() {
            continue;
        }
        gross_usd = gross_usd.checked_add(mv).unwrap_or(gross_usd);
        let p_sym = canonicalize_symbol(&pos.symbol);
        if p_sym == sym_upper {
            sym_usd = sym_usd.checked_add(mv).unwrap_or(sym_usd);
            if !pos.quantity.is_zero() {
                held = true;
            }
        }
        if is_leveraged_or_inverse_etf(&p_sym) {
            lev_usd = lev_usd.checked_add(mv).unwrap_or(lev_usd);
        }
        if let Some(target_sec) = sector {
            if let Some(Some(pos_sec)) = sector_by_symbol.get(&p_sym) {
                if pos_sec.trim().eq_ignore_ascii_case(target_sec.trim()) {
                    sec_usd = sec_usd.checked_add(mv).unwrap_or(sec_usd);
                }
            }
        }
    }

    (sym_usd, sec_usd, lev_usd, gross_usd, !held)
}

/// Extracts `(sector, industry)` metadata for a symbol strictly from verified broker/platform
/// sources (desk cards, GroundTruthPack decision card JSON, or quotes payloads — NEVER LLM output).
pub fn extract_symbol_sector_industry(
    symbol: &str,
    desk_cards: &BTreeMap<String, Value>,
    ground_truth: &BTreeMap<String, GroundTruthPackProto>,
    quotes: &BTreeMap<String, Value>,
) -> (Option<String>, Option<String>) {
    let sym = canonicalize_symbol(symbol);
    let mut sector: Option<String> = None;
    let mut industry: Option<String> = None;

    let fill_from = |sector: &mut Option<String>, industry: &mut Option<String>, v: &Value| {
        if sector.is_none() {
            *sector = find_metadata_field(v, &["sector", "gics_sector"]);
        }
        if industry.is_none() {
            *industry = find_metadata_field(v, &["industry", "gics_industry", "sub_industry"]);
        }
    };

    if let Some(card) = desk_cards.get(&sym) {
        fill_from(&mut sector, &mut industry, card);
    }
    if sector.is_none() || industry.is_none() {
        if let Some(pack) = ground_truth.get(&sym) {
            if !pack.decision_card_json.trim().is_empty() {
                if let Ok(parsed) = serde_json::from_str::<Value>(&pack.decision_card_json) {
                    fill_from(&mut sector, &mut industry, &parsed);
                }
            }
        }
    }
    if sector.is_none() || industry.is_none() {
        if let Some(q) = quotes.get(&sym) {
            fill_from(&mut sector, &mut industry, q);
        }
    }

    (sector, industry)
}

fn find_metadata_field(v: &Value, keys: &[&str]) -> Option<String> {
    for &k in keys {
        if let Some(s) = v.get(k).and_then(Value::as_str) {
            let trimmed = s.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
    }
    for container in ["profile", "company", "fundamentals", "metadata", "asset"] {
        if let Some(sub) = v.get(container) {
            for &k in keys {
                if let Some(s) = sub.get(k).and_then(Value::as_str) {
                    let trimmed = s.trim();
                    if !trimmed.is_empty() {
                        return Some(trimmed.to_string());
                    }
                }
            }
        }
    }
    None
}

/// Extracts optional `(MarketCyclePhase, VIX)` from quotes or desk_cards if present.
pub fn extract_market_regime_and_vix(
    quotes: &BTreeMap<String, Value>,
    desk_cards: &BTreeMap<String, Value>,
) -> (Option<MarketCyclePhase>, Option<FixedDecimal>) {
    let mut phase = None;
    let mut vix = None;
    for key in ["VIX", "^VIX", "$VIX"] {
        if let Some(q) = quotes.get(key) {
            if let Some(px) = crate::adapters::extract_quote_price(q) {
                vix = Some(px);
                break;
            }
        }
    }
    for v in desk_cards.values().chain(quotes.values()) {
        if phase.is_none() {
            if let Some(raw) = find_metadata_field(v, &["market_regime", "market_cycle_phase", "regime"]) {
                if let Ok(parsed) = MarketCyclePhase::parse(&raw) {
                    phase = Some(parsed);
                }
            }
        }
        if vix.is_none() {
            if let Some(f) = v.get("vix").and_then(Value::as_f64) {
                if let Ok(d) = FixedDecimal::from_f64_checked(f) {
                    if d.is_positive() {
                        vix = Some(d);
                    }
                }
            }
        }
    }
    (phase, vix)
}

fn scale_decimal(val: FixedDecimal, scale: FixedDecimal) -> FixedDecimal {
    if scale >= FixedDecimal::ONE {
        return val;
    }
    val.checked_mul(scale).unwrap_or(val)
}

fn effective_order_notional_for_rule(
    rule: &PermissionRule,
    input: &OrderPermissionInput<'_>,
) -> (FixedDecimal, bool) {
    // Anti-smurfing: for RiskIncreasing orders, evaluate upper notional escalation/deny thresholds
    // AND permissive upper bounds against BOTH individual order AND 24h cumulative symbol notional!
    if input.risk_effect == PermissionRiskEffect::RiskIncreasing {
        let cum_sym = input
            .runtime
            .rolling_24h
            .symbol_notional_usd
            .checked_add(input.notional_usd)
            .unwrap_or(input.notional_usd);
        let used_cum = cum_sym > input.notional_usd
            && (rule.notional_gt_usd.is_some()
                || rule.min_notional_usd.is_some()
                || rule.max_notional_usd.is_some());
        if used_cum {
            return (cum_sym, true);
        }
    }
    (input.notional_usd, false)
}

fn rule_matches(
    rule: &PermissionRule,
    input: &OrderPermissionInput<'_>,
    notional_scale: FixedDecimal,
) -> (bool, bool, bool) {
    if rule.risk_reducing_exempt
        && rule.action != PermissionAction::Deny
        && input.risk_effect == PermissionRiskEffect::RiskReducing
    {
        return (false, true, false);
    }

    if !rule.broker_envs.is_empty() && !rule.broker_envs.contains(&input.broker_env) {
        return (false, false, false);
    }

    let (eff_notional, used_cumulative) = effective_order_notional_for_rule(rule, input);
    let eff_equity_pct = if used_cumulative && input.runtime.equity_nav.is_positive() {
        FixedDecimal::pct_ratio(eff_notional, input.runtime.equity_nav).unwrap_or(input.equity_pct)
    } else {
        input.equity_pct
    };

    let mut triggered_via_cumulative = false;

    if let Some(min_n) = rule.min_notional_usd {
        let scaled = if rule.action >= PermissionAction::HumanReview {
            scale_decimal(min_n, notional_scale)
        } else {
            min_n
        };
        if eff_notional < scaled {
            return (false, false, false);
        }
        if used_cumulative && input.notional_usd < scaled {
            triggered_via_cumulative = true;
        }
    }
    if let Some(gt_n) = rule.notional_gt_usd {
        let scaled = if rule.action >= PermissionAction::HumanReview {
            scale_decimal(gt_n, notional_scale)
        } else {
            gt_n
        };
        if eff_notional <= scaled {
            return (false, false, false);
        }
        if used_cumulative && input.notional_usd <= scaled {
            triggered_via_cumulative = true;
        }
    }
    if let Some(max_n) = rule.max_notional_usd {
        let scaled = if rule.action < PermissionAction::HumanReview {
            scale_decimal(max_n, notional_scale)
        } else {
            max_n
        };
        if eff_notional > scaled {
            return (false, false, false);
        }
    }
    if let Some(min_pct) = rule.min_equity_pct {
        let scaled = if rule.action >= PermissionAction::HumanReview {
            scale_decimal(min_pct, notional_scale)
        } else {
            min_pct
        };
        if eff_equity_pct < scaled {
            return (false, false, false);
        }
        if used_cumulative && input.equity_pct < scaled {
            triggered_via_cumulative = true;
        }
    }
    if let Some(max_pct) = rule.max_equity_pct {
        let scaled = if rule.action < PermissionAction::HumanReview {
            scale_decimal(max_pct, notional_scale)
        } else {
            max_pct
        };
        if eff_equity_pct > scaled {
            return (false, false, false);
        }
    }

    if !rule.order_types.is_empty()
        && !rule
            .order_types
            .iter()
            .any(|rt| input.order_type_tags.contains(rt))
    {
        return (false, false, false);
    }

    if !rule.sides.is_empty() && !rule.sides.contains(&input.side_kind) {
        return (false, false, false);
    }

    if !rule.risk_effects.is_empty() && !rule.risk_effects.contains(&input.risk_effect) {
        return (false, false, false);
    }

    if !rule.asset_classes.is_empty() && !rule.asset_classes.contains(&input.order.asset_type) {
        return (false, false, false);
    }

    let sym = crate::symbols::canonicalize_symbol(&input.order.symbol);
    if !rule.exclude_symbols.is_empty()
        && rule
            .exclude_symbols
            .iter()
            .any(|s| crate::symbols::symbols_equal(s, &sym))
    {
        return (false, false, false);
    }
    if !rule.symbols.is_empty()
        && !rule
            .symbols
            .iter()
            .any(|s| crate::symbols::symbols_equal(s, &sym))
    {
        return (false, false, false);
    }

    if !rule.sectors.is_empty() {
        let Some(ref sec) = input.sector else {
            return (false, false, false);
        };
        if !rule
            .sectors
            .iter()
            .any(|s| s.trim().eq_ignore_ascii_case(sec.trim()))
        {
            return (false, false, false);
        }
    }

    if !rule.industries.is_empty() {
        let Some(ref ind) = input.industry else {
            return (false, false, false);
        };
        if !rule
            .industries
            .iter()
            .any(|s| s.trim().eq_ignore_ascii_case(ind.trim()))
        {
            return (false, false, false);
        }
    }

    if !rule.market_sessions.is_empty() && !rule.market_sessions.contains(&input.market_session) {
        return (false, false, false);
    }

    (true, false, triggered_via_cumulative)
}

fn check_turbo_scope(
    scope: &TurboScopeMatcher,
    input: &OrderPermissionInput<'_>,
) -> Result<(), (String, String, bool)> {
    let sym = crate::symbols::canonicalize_symbol(&input.order.symbol);
    if !scope.exclude_symbols.is_empty()
        && scope
            .exclude_symbols
            .iter()
            .any(|s| crate::symbols::symbols_equal(s, &sym))
    {
        return Err((
            "TURBO_SCOPE_MISMATCH".into(),
            format!("symbol {sym} is excluded from LIMITED Turbo scope"),
            false,
        ));
    }
    if !scope.symbols.is_empty()
        && !scope
            .symbols
            .iter()
            .any(|s| crate::symbols::symbols_equal(s, &sym))
    {
        return Err((
            "TURBO_SCOPE_MISMATCH".into(),
            format!("symbol {sym} is outside LIMITED Turbo symbol scope"),
            false,
        ));
    }
    if !scope.asset_classes.is_empty() && !scope.asset_classes.contains(&input.order.asset_type) {
        return Err((
            "TURBO_SCOPE_MISMATCH".into(),
            format!("asset class {} is outside LIMITED Turbo scope", input.order.asset_type.as_wire_str()),
            false,
        ));
    }
    if !scope.order_types.is_empty()
        && !scope
            .order_types
            .iter()
            .any(|rt| input.order_type_tags.contains(rt))
    {
        let allowed_list: Vec<&str> = scope.order_types.iter().map(|t| t.as_str()).collect();
        return Err((
            "ORDER_TYPE_DISALLOWED".into(),
            format!(
                "order type {} is outside LIMITED Turbo allowed order types [{}]",
                input.order.order_type.as_wire_str(),
                allowed_list.join(", ")
            ),
            true, // Order type IS adaptable (e.g. MARKET -> LIMIT)!
        ));
    }
    if !scope.sides.is_empty() && !scope.sides.contains(&input.side_kind) {
        return Err((
            "TURBO_SCOPE_MISMATCH".into(),
            format!("order side {:?} is outside LIMITED Turbo scope", input.side_kind),
            false,
        ));
    }
    if !scope.risk_effects.is_empty() && !scope.risk_effects.contains(&input.risk_effect) {
        return Err((
            "TURBO_SCOPE_MISMATCH".into(),
            format!("risk effect {:?} is outside LIMITED Turbo scope", input.risk_effect),
            false,
        ));
    }
    if !scope.market_sessions.is_empty() && !scope.market_sessions.contains(&input.market_session) {
        return Err((
            "SESSION_OUTSIDE_SCOPE".into(),
            format!("market session {} is outside LIMITED Turbo scope", input.market_session),
            false,
        ));
    }
    if !scope.sectors.is_empty() {
        let Some(ref sec) = input.sector else {
            return Err((
                "MISSING_SECTOR_INDUSTRY_METADATA".into(),
                format!("missing sector metadata for {sym} while LIMITED Turbo sector scope is configured"),
                false,
            ));
        };
        if !scope
            .sectors
            .iter()
            .any(|s| s.trim().eq_ignore_ascii_case(sec.trim()))
        {
            return Err((
                "TURBO_SCOPE_MISMATCH".into(),
                format!("sector `{sec}` is outside LIMITED Turbo scope"),
                false,
            ));
        }
    }
    if !scope.industries.is_empty() {
        let Some(ref ind) = input.industry else {
            return Err((
                "MISSING_SECTOR_INDUSTRY_METADATA".into(),
                format!("missing industry metadata for {sym} while LIMITED Turbo industry scope is configured"),
                false,
            ));
        };
        if !scope
            .industries
            .iter()
            .any(|s| s.trim().eq_ignore_ascii_case(ind.trim()))
        {
            return Err((
                "TURBO_SCOPE_MISMATCH".into(),
                format!("industry `{ind}` is outside LIMITED Turbo scope"),
                false,
            ));
        }
    }
    Ok(())
}

/// Enforces every configured `turbo_mode.max_*` cap (per-order notional, per-order equity share,
/// per-symbol 24h cumulative, rolling 1h/24h/7d notional, and 24h auto-order count) for BOTH
/// LIMITED and FULL Turbo. RISK_REDUCING exits are exempt (they never increase exposure).
fn check_turbo_caps(
    turbo: &TurboModeConfig,
    input: &OrderPermissionInput<'_>,
    notional_scale: FixedDecimal,
    is_risk_reducing: bool,
    mode_label: &str,
) -> Result<(), (String, String, bool)> {
    if is_risk_reducing {
        return Ok(());
    }
    let sym = crate::symbols::canonicalize_symbol(&input.order.symbol);
    let rt = &input.runtime;
    let plus = |base: FixedDecimal| base.checked_add(input.notional_usd).unwrap_or(input.notional_usd);
    let cum_sym_24h = plus(rt.rolling_24h.symbol_notional_usd);
    let cum_tot_1h = plus(rt.rolling_1h.total_notional_usd);
    let cum_tot_24h = plus(rt.rolling_24h.total_notional_usd);
    let cum_tot_7d = plus(rt.rolling_7d.total_notional_usd);
    let remaining = |cap: FixedDecimal, prior: FixedDecimal| {
        cap.checked_sub(prior)
            .unwrap_or(FixedDecimal::ZERO)
            .max(FixedDecimal::ZERO)
    };

    if let Some(cap) = turbo.max_order_notional_usd {
        let eff_cap = scale_decimal(cap, notional_scale);
        if input.notional_usd > eff_cap {
            return Err((
                "NOTIONAL_ABOVE_LIMIT".into(),
                format!(
                    "order notional {} exceeds {mode_label} Turbo max_order_notional_usd {}",
                    format_usd(input.notional_usd),
                    format_usd(eff_cap)
                ),
                true,
            ));
        }
        if cum_sym_24h > eff_cap {
            // Anti-smurfing on the Turbo per-order notional cap.
            let rem = remaining(eff_cap, rt.rolling_24h.symbol_notional_usd);
            return Err((
                "CUMULATIVE_SYMBOL_CAP_EXCEEDED".into(),
                format!(
                    "cumulative 24h notional {} for {sym} (prior {} + proposed {}) exceeds cap {}",
                    format_usd(cum_sym_24h),
                    format_usd(rt.rolling_24h.symbol_notional_usd),
                    format_usd(input.notional_usd),
                    format_usd(eff_cap)
                ),
                rem.is_positive(),
            ));
        }
    }
    if let Some(cap_sym) = turbo.max_symbol_daily_notional_usd {
        let eff_cap = scale_decimal(cap_sym, notional_scale);
        if cum_sym_24h > eff_cap {
            let rem = remaining(eff_cap, rt.rolling_24h.symbol_notional_usd);
            return Err((
                "CUMULATIVE_SYMBOL_CAP_EXCEEDED".into(),
                format!(
                    "cumulative 24h notional {} for {sym} exceeds {mode_label} Turbo max_symbol_daily_notional_usd {}",
                    format_usd(cum_sym_24h),
                    format_usd(eff_cap)
                ),
                rem.is_positive(),
            ));
        }
    }
    if let Some(pct_cap) = turbo.max_order_equity_pct {
        let eff_pct = scale_decimal(pct_cap, notional_scale);
        if input.equity_pct > eff_pct {
            return Err((
                "EQUITY_PCT_ABOVE_LIMIT".into(),
                format!(
                    "order equity share {} exceeds {mode_label} Turbo max_order_equity_pct {}",
                    format_pct(input.equity_pct),
                    format_pct(eff_pct)
                ),
                true,
            ));
        }
    }
    for (cap_opt, cum, prior, field, code) in [
        (
            turbo.max_hourly_notional_usd,
            cum_tot_1h,
            rt.rolling_1h.total_notional_usd,
            "max_hourly_notional_usd (rolling 1h)",
            "TURBO_VELOCITY_EXCEEDED",
        ),
        (
            turbo.max_daily_notional_usd,
            cum_tot_24h,
            rt.rolling_24h.total_notional_usd,
            "max_daily_notional_usd (rolling 24h)",
            "DAILY_BUDGET_EXCEEDED",
        ),
        (
            turbo.max_weekly_notional_usd,
            cum_tot_7d,
            rt.rolling_7d.total_notional_usd,
            "max_weekly_notional_usd (rolling 7d)",
            "TURBO_VELOCITY_EXCEEDED",
        ),
    ] {
        if let Some(cap) = cap_opt {
            let eff_cap = scale_decimal(cap, notional_scale);
            if cum > eff_cap {
                let rem = remaining(eff_cap, prior);
                return Err((
                    code.into(),
                    format!(
                        "cumulative notional {} exceeds {mode_label} Turbo {field} cap {}",
                        format_usd(cum),
                        format_usd(eff_cap)
                    ),
                    rem.is_positive(),
                ));
            }
        }
    }
    if let Some(max_ord) = turbo.max_daily_auto_orders {
        if rt.rolling_24h.order_count >= max_ord {
            return Err((
                "TURBO_VELOCITY_EXCEEDED".into(),
                format!(
                    "rolling 24h auto order count {} reached {mode_label} Turbo max_daily_auto_orders {}",
                    rt.rolling_24h.order_count, max_ord
                ),
                false,
            ));
        }
    }
    Ok(())
}

fn check_auto_demote(
    triggers: &AutoDemoteTriggers,
    rt: &RuntimePermissionContext,
) -> Option<String> {
    if rt.turbo_revoked {
        return Some("Turbo Mode manually revoked via local sentinel".to_string());
    }
    if let Some(dd_limit) = triggers.auto_demote_drawdown_pct {
        let dd_mag = if rt.intraday_drawdown_pct.is_negative() {
            rt.intraday_drawdown_pct.abs().unwrap_or(FixedDecimal::ZERO)
        } else {
            FixedDecimal::ZERO
        };
        if dd_mag >= dd_limit {
            return Some(format!(
                "intraday drawdown {} >= auto-demote threshold {}",
                rt.intraday_drawdown_pct, dd_limit
            ));
        }
    }
    if let Some(max_losses) = triggers.auto_demote_consecutive_losses {
        if max_losses > 0 && rt.consecutive_losses >= max_losses {
            return Some(format!(
                "consecutive losses {} >= auto-demote threshold {}",
                rt.consecutive_losses, max_losses
            ));
        }
    }
    if let Some(vix_limit) = triggers.auto_demote_vix_threshold {
        if let Some(vix) = rt.vix_level {
            if vix >= vix_limit {
                return Some(format!(
                    "VIX {vix} >= auto-demote threshold {vix_limit}"
                ));
            }
        }
    }
    if !triggers.auto_demote_regimes.is_empty() {
        if let Some(phase) = rt.market_regime {
            if triggers.auto_demote_regimes.contains(&phase) {
                return Some(format!(
                    "market regime {} triggered Turbo auto-demote",
                    phase.as_str()
                ));
            }
        }
    }
    if let Some(max_gf) = triggers.auto_demote_grounding_failures {
        if max_gf > 0 && rt.consecutive_grounding_failures >= max_gf {
            return Some(format!(
                "consecutive Dexter grounding failures {} >= auto-demote threshold {}",
                rt.consecutive_grounding_failures, max_gf
            ));
        }
    }
    None
}

fn compute_allowed_bounds(
    policy: &PermissionPolicyConfig,
    input: &OrderPermissionInput<'_>,
    notional_scale: FixedDecimal,
    eff_min_conviction: i32,
) -> AllowedBounds {
    let mut max_notional: Option<FixedDecimal> = None;
    let mut max_equity_pct: Option<FixedDecimal> = None;
    let mut allowed_order_types: Vec<PermissionOrderType> = Vec::new();
    let mut denied_order_types: BTreeSet<PermissionOrderType> = BTreeSet::new();
    let mut allowed_sessions: Vec<MarketSession> = Vec::new();

    if policy.turbo_mode.mode == TurboModeKind::Limited {
        if let Some(n) = policy.turbo_mode.max_order_notional_usd {
            max_notional = Some(scale_decimal(n, notional_scale));
        }
        if let Some(p) = policy.turbo_mode.max_order_equity_pct {
            max_equity_pct = Some(scale_decimal(p, notional_scale));
        }
        if !policy.turbo_mode.scope.order_types.is_empty() {
            allowed_order_types = policy.turbo_mode.scope.order_types.clone();
        }
        if !policy.turbo_mode.scope.market_sessions.is_empty() {
            allowed_sessions = policy.turbo_mode.scope.market_sessions.clone();
        }
    }

    for rule in &policy.rules {
        if rule.shadow {
            continue;
        }
        if !rule.broker_envs.is_empty() && !rule.broker_envs.contains(&input.broker_env) {
            continue;
        }
        if rule.action >= PermissionAction::HumanReview {
            if let Some(gt_n) = rule.notional_gt_usd {
                let cap = scale_decimal(gt_n, notional_scale);
                max_notional = Some(max_notional.map_or(cap, |prev| prev.min(cap)));
            }
            if let Some(min_n) = rule.min_notional_usd {
                let cap = scale_decimal(min_n, notional_scale);
                max_notional = Some(max_notional.map_or(cap, |prev| prev.min(cap)));
            }
            if let Some(min_p) = rule.min_equity_pct {
                let cap = scale_decimal(min_p, notional_scale);
                max_equity_pct = Some(max_equity_pct.map_or(cap, |prev| prev.min(cap)));
            }
            if rule.symbols.is_empty()
                && rule.sectors.is_empty()
                && rule.industries.is_empty()
                && rule.min_notional_usd.is_none()
                && rule.notional_gt_usd.is_none()
            {
                for ot in &rule.order_types {
                    denied_order_types.insert(*ot);
                }
            }
        } else if let Some(max_n) = rule.max_notional_usd {
            let cap = scale_decimal(max_n, notional_scale);
            max_notional = Some(max_notional.map_or(cap, |prev| prev.min(cap)));
        }
    }

    if allowed_order_types.is_empty() {
        let base = [
            PermissionOrderType::Limit,
            PermissionOrderType::StopLimit,
            PermissionOrderType::Market,
            PermissionOrderType::Stop,
        ];
        allowed_order_types = base
            .into_iter()
            .filter(|ot| !denied_order_types.contains(ot))
            .collect();
    } else {
        allowed_order_types.retain(|ot| !denied_order_types.contains(ot));
    }

    // Also include single-name concentration room if configured
    if let Some(cap_pct) = policy.concentration_caps.max_single_name_pct {
        if input.runtime.equity_nav.is_positive() {
            if let Ok(cap_usd) = input.runtime.equity_nav.checked_mul(cap_pct) {
                let room = cap_usd
                    .checked_sub(input.runtime.current_symbol_position_usd)
                    .unwrap_or(FixedDecimal::ZERO)
                    .max(FixedDecimal::ZERO);
                max_notional = Some(max_notional.map_or(room, |prev| prev.min(room)));
            }
        }
    }

    // Compute remaining daily budget (Turbo + rolling 24h velocity budgets)
    let mut daily_cap: Option<FixedDecimal> = policy
        .turbo_mode
        .max_daily_notional_usd
        .map(|d| scale_decimal(d, notional_scale));
    let mut symbol_daily_cap: Option<FixedDecimal> = policy
        .turbo_mode
        .max_symbol_daily_notional_usd
        .map(|d| scale_decimal(d, notional_scale));

    for vb in &policy.velocity_budgets {
        if vb.window_seconds == 86_400 {
            if let Some(n) = vb.max_auto_notional_usd {
                let s = scale_decimal(n, notional_scale);
                daily_cap = Some(daily_cap.map_or(s, |prev| prev.min(s)));
            }
            if let Some(sn) = vb.max_symbol_notional_usd {
                let s = scale_decimal(sn, notional_scale);
                symbol_daily_cap = Some(symbol_daily_cap.map_or(s, |prev| prev.min(s)));
            }
        }
    }
    // Anti-smurfing: per-symbol 24h cap is bounded by per-order max_notional_usd if configured
    if let Some(mn) = max_notional {
        symbol_daily_cap = Some(symbol_daily_cap.map_or(mn, |prev| prev.min(mn)));
    }

    let remaining_daily = daily_cap.map(|cap| {
        cap.checked_sub(input.runtime.rolling_24h.total_notional_usd)
            .unwrap_or(FixedDecimal::ZERO)
            .max(FixedDecimal::ZERO)
    });
    let remaining_symbol = symbol_daily_cap.map(|cap| {
        cap.checked_sub(input.runtime.rolling_24h.symbol_notional_usd)
            .unwrap_or(FixedDecimal::ZERO)
            .max(FixedDecimal::ZERO)
    });

    if let Some(rem) = remaining_daily {
        max_notional = Some(max_notional.map_or(rem, |prev| prev.min(rem)));
    }
    if let Some(rem) = remaining_symbol {
        max_notional = Some(max_notional.map_or(rem, |prev| prev.min(rem)));
    }

    AllowedBounds {
        max_notional_usd: max_notional,
        max_equity_pct,
        remaining_daily_notional_usd: remaining_daily,
        remaining_symbol_notional_usd: remaining_symbol,
        allowed_order_types,
        allowed_sessions,
        min_conviction_required: Some(eff_min_conviction),
    }
}

fn format_usd(d: FixedDecimal) -> String {
    let f = d.to_f64();
    format!("${f:.2}")
}

fn format_pct(ratio: FixedDecimal) -> String {
    let pct = ratio.to_f64() * 100.0;
    format!("{pct:.2}%")
}

/// Builds a concise proactive summary of the human's active permission bounds for `CycleContext`
/// so AI adapters plan cleanly within human limits up front (`#333`).
pub fn build_permission_prompt_summary(
    policy_opt: Option<&PermissionPolicyConfig>,
    broker_env: ExecutionEnv,
    equity_nav: FixedDecimal,
    rolling_24h: &RollingWindowSnapshot,
    turbo_revoked: bool,
    now_utc: DateTime<Utc>,
) -> PermissionPromptSummary {
    let Some(policy) = policy_opt else {
        let default_action = match broker_env {
            ExecutionEnv::Live => PermissionAction::HumanReview,
            ExecutionEnv::Paper => PermissionAction::AlwaysAllow,
        };
        return PermissionPromptSummary {
            execution_env: broker_env,
            policy_sha256: "unconfigured".into(),
            turbo_mode: TurboModeKind::Off,
            turbo_active: false,
            default_action,
            auto_allow_protective_exits: false,
            allowed_bounds: AllowedBounds::default(),
            restricted_symbols: Vec::new(),
            restricted_sectors: Vec::new(),
            restricted_industries: Vec::new(),
            summary_text: match broker_env {
                ExecutionEnv::Live => {
                    "LIVE mode (Supervised default): All trades require human approval (HUMAN_REVIEW).".into()
                }
                ExecutionEnv::Paper => {
                    "PAPER mode: Standard paper execution rules active.".into()
                }
            },
        };
    };

    let policy_sha = policy.policy_sha256();
    let lease_valid = policy
        .turbo_mode
        .expires_at_utc
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| {
            DateTime::parse_from_rfc3339(s)
                .map(|dt| now_utc < dt.with_timezone(&Utc))
                .unwrap_or(false)
        })
        .unwrap_or(true);
    let turbo_active = policy.turbo_mode.mode != TurboModeKind::Off
        && !turbo_revoked
        && lease_valid
        && (policy.turbo_mode.mode != TurboModeKind::Full || policy.turbo_mode.confirm_full_turbo);

    let dummy_order = OrderIntent {
        client_order_id: String::new(),
        symbol: "SPY".into(),
        asset_type: AssetType::Equity,
        side: OrderSide::Buy,
        order_type: OrderType::Limit,
        quantity: FixedDecimal::ONE,
        limit_price: Some(FixedDecimal::ONE),
        stop_price: None,
        option_type: None,
        strike: None,
        expiration: None,
        extended_hours: false,
        time_in_force: None,
        position_intent: None,
        order_class: None,
        take_profit_price: None,
        stop_loss_price: None,
        stop_loss_limit_price: None,
        rationale: String::new(),
    };
    let dummy_input = OrderPermissionInput {
        broker_env,
        order: &dummy_order,
        notional_usd: FixedDecimal::ZERO,
        equity_pct: FixedDecimal::ZERO,
        side_kind: PermissionSide::Buy,
        risk_effect: PermissionRiskEffect::RiskIncreasing,
        order_type_tags: vec![PermissionOrderType::Limit],
        sector: None,
        industry: None,
        market_session: MarketSession::Regular,
        conviction: None,
        dexter_passed: true,
        dexter_checked_count: 1,
        runtime: RuntimePermissionContext {
            now_utc,
            equity_nav,
            rolling_24h: rolling_24h.clone(),
            ..RuntimePermissionContext::default()
        },
    };
    let bounds = compute_allowed_bounds(
        policy,
        &dummy_input,
        FixedDecimal::ONE,
        policy.agent_decides_min_conviction,
    );

    let mut restricted_symbols: BTreeSet<String> = policy
        .restricted_symbols
        .iter()
        .map(|s| crate::symbols::canonicalize_symbol(s))
        .collect();
    let mut restricted_sectors: BTreeSet<String> = BTreeSet::new();
    let mut restricted_industries: BTreeSet<String> = BTreeSet::new();
    for rule in &policy.rules {
        if !rule.shadow && rule.action == PermissionAction::Deny {
            for s in &rule.symbols {
                restricted_symbols.insert(crate::symbols::canonicalize_symbol(s));
            }
            for s in &rule.sectors {
                restricted_sectors.insert(s.trim().to_string());
            }
            for i in &rule.industries {
                restricted_industries.insert(i.trim().to_string());
            }
        }
    }

    let default_action = match broker_env {
        ExecutionEnv::Live => PermissionAction::HumanReview,
        ExecutionEnv::Paper => policy.default_action.unwrap_or(PermissionAction::AlwaysAllow),
    };

    let mut parts = vec![format!(
        "Env={}, Turbo={} (active={}), Default={}",
        broker_env.as_str().to_ascii_uppercase(),
        policy.turbo_mode.mode,
        turbo_active,
        default_action
    )];
    if let Some(mn) = bounds.max_notional_usd {
        parts.push(format!("MaxAutoOrder={}", format_usd(mn)));
    }
    if let Some(mp) = bounds.max_equity_pct {
        parts.push(format!("MaxEquityPct={}", format_pct(mp)));
    }
    if let Some(rem) = bounds.remaining_daily_notional_usd {
        parts.push(format!("RemainingDailyAutoBudget={}", format_usd(rem)));
    }
    if !bounds.allowed_order_types.is_empty() {
        let ots: Vec<&str> = bounds.allowed_order_types.iter().map(|t| t.as_str()).collect();
        parts.push(format!("AllowedOrderTypes=[{}]", ots.join(",")));
    }
    parts.push(format!(
        "MinConviction={}",
        policy.agent_decides_min_conviction
    ));
    if !restricted_symbols.is_empty() {
        let v: Vec<String> = restricted_symbols.iter().cloned().collect();
        parts.push(format!("DeniedSymbols=[{}]", v.join(",")));
    }
    if !restricted_industries.is_empty() {
        let v: Vec<String> = restricted_industries.iter().cloned().collect();
        parts.push(format!("DeniedIndustries=[{}]", v.join(",")));
    }

    PermissionPromptSummary {
        execution_env: broker_env,
        policy_sha256: policy_sha,
        turbo_mode: policy.turbo_mode.mode,
        turbo_active,
        default_action,
        auto_allow_protective_exits: policy.risk_reducing_policy.auto_allow_protective_exits,
        allowed_bounds: bounds,
        restricted_symbols: restricted_symbols.into_iter().collect(),
        restricted_sectors: restricted_sectors.into_iter().collect(),
        restricted_industries: restricted_industries.into_iter().collect(),
        summary_text: parts.join("; "),
    }
}

/// Evaluates Stage B `TradePermissionPolicy v2` deterministically using:
/// 1. Full Human Control (`HUMAN_REVIEW` baseline on `LIVE`) + opt-in `turbo_mode` (`OFF`/`LIMITED`/`FULL`)
/// 2. Self-demoting safety nets (intraday drawdown, consecutive losses, VIX/regime, grounding failures, lease expiry)
/// 3. Order-independent Cedar monotonic lattice (`DENY > HUMAN_REVIEW > AGENT_DECIDES > ALWAYS_ALLOW`)
/// 4. CRIMS passive-breach "move closer" exemption for `RISK_REDUCING` exits
/// 5. Sliding rolling-window velocity budgets (`1h`/`24h`/`7d`) & anti-smurfing cumulative symbol caps
/// 6. Non-short-circuiting decision trace (`determining_rule_ids`, `traces`, `shadow_traces`)
/// 7. Structured actionable `PermissionFeedback` with `allowed_bounds` & `can_adapt`!
pub fn evaluate_permission(
    policy_opt: Option<&PermissionPolicyConfig>,
    input: &OrderPermissionInput<'_>,
) -> PermissionVerdict {
    let Some(policy) = policy_opt else {
        return match input.broker_env {
            ExecutionEnv::Live => {
                let msg = "No permission_policy configured in LIVE mode; defaulting fail-closed to HUMAN_REVIEW.".to_string();
                PermissionVerdict {
                    raw_action: PermissionAction::HumanReview,
                    outcome: PermissionOutcome::HumanReview,
                    review_tier: ReviewTier::Single,
                    matched_rule_ids: vec!["DEFAULT_LIVE_FAIL_CLOSED".to_string()],
                    determining_rule_ids: vec!["DEFAULT_LIVE_FAIL_CLOSED".to_string()],
                    traces: vec![PermissionRuleTrace {
                        rule_id: "DEFAULT_LIVE_FAIL_CLOSED".into(),
                        dimension: "baseline".into(),
                        action: PermissionAction::HumanReview,
                        review_tier: ReviewTier::Single,
                        risk_reducing_exempt_applied: false,
                        shadow: false,
                        reason: msg.clone(),
                    }],
                    shadow_traces: Vec::new(),
                    effective_turbo_mode: TurboModeKind::Off,
                    turbo_demoted: false,
                    turbo_demote_reason: None,
                    effective_notional_scale: FixedDecimal::ONE,
                    effective_min_conviction: DEFAULT_AGENT_DECIDES_MIN_CONVICTION,
                    policy_sha256: "unconfigured".into(),
                    missing_metadata_escalated: false,
                    explanation: msg.clone(),
                    feedback: Some(PermissionFeedback {
                        symbol: input.order.symbol.clone(),
                        decision: PermissionOutcome::HumanReview,
                        reason_code: "DEFAULT_LIVE_FAIL_CLOSED".into(),
                        human_message: msg,
                        allowed_bounds: AllowedBounds::default(),
                        can_adapt: false,
                        determining_rule_ids: vec!["DEFAULT_LIVE_FAIL_CLOSED".into()],
                    }),
                }
            }
            ExecutionEnv::Paper => PermissionVerdict {
                raw_action: PermissionAction::AlwaysAllow,
                outcome: PermissionOutcome::Allow,
                review_tier: ReviewTier::Single,
                matched_rule_ids: vec!["DEFAULT_PAPER_ALLOW".to_string()],
                determining_rule_ids: vec!["DEFAULT_PAPER_ALLOW".to_string()],
                traces: vec![PermissionRuleTrace {
                    rule_id: "DEFAULT_PAPER_ALLOW".into(),
                    dimension: "baseline".into(),
                    action: PermissionAction::AlwaysAllow,
                    review_tier: ReviewTier::Single,
                    risk_reducing_exempt_applied: false,
                    shadow: false,
                    reason: "No permission_policy configured in PAPER mode; default allow.".into(),
                }],
                shadow_traces: Vec::new(),
                effective_turbo_mode: TurboModeKind::Off,
                turbo_demoted: false,
                turbo_demote_reason: None,
                effective_notional_scale: FixedDecimal::ONE,
                effective_min_conviction: DEFAULT_AGENT_DECIDES_MIN_CONVICTION,
                policy_sha256: "unconfigured".into(),
                missing_metadata_escalated: false,
                explanation: "No permission_policy configured in PAPER mode; default allow.".into(),
                feedback: None,
            },
        };
    };

    let policy_sha = policy.policy_sha256();
    let sym = crate::symbols::canonicalize_symbol(&input.order.symbol);
    let is_risk_reducing = input.risk_effect == PermissionRiskEffect::RiskReducing;

    let mut traces: Vec<PermissionRuleTrace> = Vec::new();
    let mut shadow_traces: Vec<PermissionRuleTrace> = Vec::new();
    let mut matched_rule_ids: Vec<String> = Vec::new();
    let mut reasons: Vec<String> = Vec::new();
    let mut feedback_reason_code: Option<String> = None;
    let mut feedback_adaptable_flags: Vec<bool> = Vec::new();

    // --- Step 0: Regime & Drawdown Risk-Scaling Ladder ---
    let mut notional_scale = FixedDecimal::ONE;
    let mut conviction_bump: i32 = 0;
    let mut ladder_demote_turbo = false;
    let mut ladder_demote_reason: Option<String> = None;
    let mut ladder_floor: Option<(PermissionAction, String, String)> = None;

    for (idx, adj) in policy.regime_adjustments.iter().enumerate() {
        let phase_match = adj
            .phase
            .is_some_and(|p| input.runtime.market_regime == Some(p));
        let vix_match = adj
            .min_vix
            .is_some_and(|mv| input.runtime.vix_level.is_some_and(|v| v >= mv));
        if phase_match || vix_match {
            notional_scale = notional_scale.min(adj.notional_scale);
            conviction_bump = conviction_bump.saturating_add(adj.conviction_bump);
            if adj.demote_turbo {
                ladder_demote_turbo = true;
                ladder_demote_reason = Some(format!("regime_adjustment[{idx}] triggered Turbo demotion"));
            }
            if !is_risk_reducing {
                if let Some(floor) = adj.risk_increasing_floor {
                    // Escalation-only: never let a floor act as an ALLOW grant.
                    let floor = floor.max(PermissionAction::HumanReview);
                    let rid = format!("REGIME_ADJUSTMENT_{idx}");
                    let r = format!("market regime/VIX floor escalated action to {floor}");
                    if ladder_floor.as_ref().is_none_or(|(prev, _, _)| floor > *prev) {
                        ladder_floor = Some((floor, rid, r));
                    }
                }
            }
        }
    }

    let dd_mag = if input.runtime.intraday_drawdown_pct.is_negative() {
        input
            .runtime
            .intraday_drawdown_pct
            .abs()
            .unwrap_or(FixedDecimal::ZERO)
    } else {
        FixedDecimal::ZERO
    };
    for (idx, tier) in policy.drawdown_ladder.iter().enumerate() {
        let dd_hit = dd_mag >= tier.min_intraday_drawdown_pct;
        let loss_hit = tier
            .min_consecutive_losses
            .is_some_and(|ml| ml > 0 && input.runtime.consecutive_losses >= ml);
        if dd_hit || loss_hit {
            notional_scale = scale_decimal(notional_scale, tier.notional_scale);
            conviction_bump = conviction_bump.saturating_add(tier.conviction_bump);
            if tier.demote_turbo {
                ladder_demote_turbo = true;
                ladder_demote_reason = Some(format!(
                    "drawdown_ladder[{idx}] demoted Turbo (drawdown={}, losses={})",
                    input.runtime.intraday_drawdown_pct, input.runtime.consecutive_losses
                ));
            }
            if !is_risk_reducing {
                if let Some(floor) = tier.risk_increasing_floor {
                    // Escalation-only: never let a floor act as an ALLOW grant.
                    let floor = floor.max(PermissionAction::HumanReview);
                    let rid = format!("DRAWDOWN_TIER_{idx}");
                    let r = format!(
                        "intraday drawdown {} / consecutive losses {} escalated action to {floor}",
                        input.runtime.intraday_drawdown_pct, input.runtime.consecutive_losses
                    );
                    if ladder_floor.as_ref().is_none_or(|(prev, _, _)| floor > *prev) {
                        ladder_floor = Some((floor, rid, r));
                    }
                }
            }
        }
    }

    // --- Step 1: Compute Base Autonomy Grant (Supervised vs Protective Exit vs Turbo Mode) ---
    let mut effective_turbo_mode = policy.turbo_mode.mode;
    let mut turbo_demoted = false;
    let mut turbo_demote_reason: Option<String> = None;
    let mut turbo_grant_action: Option<PermissionAction> = None;
    let mut turbo_escalation: Option<(String, String, bool)> = None;

    if policy.turbo_mode.mode != TurboModeKind::Off {
        // Check auto-demote triggers & ladder demotion FIRST
        if let Some(reason) = check_auto_demote(&policy.turbo_mode.auto_demote_on, &input.runtime)
            .or(if ladder_demote_turbo {
                ladder_demote_reason.clone()
            } else {
                None
            })
        {
            effective_turbo_mode = TurboModeKind::Off;
            turbo_demoted = true;
            turbo_demote_reason = Some(reason.clone());
            turbo_escalation = Some(("TURBO_AUTO_DEMOTED".into(), reason, false));
        } else if let Some(ref exp_str) = policy.turbo_mode.expires_at_utc {
            let trimmed = exp_str.trim();
            if !trimmed.is_empty() {
                let expired = DateTime::parse_from_rfc3339(trimmed)
                    .map(|dt| input.runtime.now_utc >= dt.with_timezone(&Utc))
                    .unwrap_or(true);
                if expired {
                    effective_turbo_mode = TurboModeKind::Off;
                    turbo_demoted = true;
                    let r = format!("Turbo Mode lease expired at {trimmed}; auto-reverted to HUMAN_REVIEW");
                    turbo_demote_reason = Some(r.clone());
                    turbo_escalation = Some(("TURBO_LEASE_EXPIRED".into(), r, false));
                }
            }
        }

        if !turbo_demoted {
            match policy.turbo_mode.mode {
                TurboModeKind::Off => {}
                TurboModeKind::Full => {
                    if !policy.turbo_mode.confirm_full_turbo {
                        effective_turbo_mode = TurboModeKind::Off;
                        turbo_escalation = Some((
                            "FULL_TURBO_UNCONFIRMED".into(),
                            "FULL Turbo requires explicit `confirm_full_turbo: true`".into(),
                            false,
                        ));
                    } else if input.broker_env == ExecutionEnv::Live
                        && !input.runtime.live_4lock_confirmed
                    {
                        effective_turbo_mode = TurboModeKind::Off;
                        turbo_escalation = Some((
                            "FULL_TURBO_LIVE_LOCK_REQUIRED".into(),
                            "FULL Turbo on LIVE requires 4-lock live confirmation".into(),
                            false,
                        ));
                    } else if let Err(esc) = check_turbo_caps(
                        &policy.turbo_mode,
                        input,
                        notional_scale,
                        is_risk_reducing,
                        "FULL",
                    ) {
                        // FULL Turbo still honors every configured `turbo_mode.max_*` cap.
                        turbo_escalation = Some(esc);
                    } else {
                        turbo_grant_action = Some(policy.turbo_mode.execution_mode);
                        matched_rule_ids.push("TURBO_FULL_GRANT".into());
                        traces.push(PermissionRuleTrace {
                            rule_id: "TURBO_FULL_GRANT".into(),
                            dimension: "turbo_mode".into(),
                            action: policy.turbo_mode.execution_mode,
                            review_tier: ReviewTier::Single,
                            risk_reducing_exempt_applied: false,
                            shadow: false,
                            reason: format!(
                                "FULL Turbo active (execution_mode={})",
                                policy.turbo_mode.execution_mode
                            ),
                        });
                    }
                }
                TurboModeKind::Limited => {
                    // Verify ALL LIMITED Turbo bounds (non-empty scope + at least one cap + limits)
                    let has_per_order_cap = policy.turbo_mode.max_order_notional_usd.is_some()
                        || policy.turbo_mode.max_order_equity_pct.is_some();
                    let has_daily_cap = policy.turbo_mode.max_daily_notional_usd.is_some()
                        || policy.turbo_mode.max_symbol_daily_notional_usd.is_some()
                        || policy.turbo_mode.max_daily_auto_orders.is_some();
                    let limited_check = if !policy.turbo_mode.scope.has_positive_matcher() {
                        Err((
                            "TURBO_SCOPE_EMPTY".to_string(),
                            "LIMITED Turbo has no positive scope matcher; refusing to grant autonomy"
                                .to_string(),
                            false,
                        ))
                    } else if !has_per_order_cap && !has_daily_cap {
                        Err((
                            "TURBO_CAPS_MISSING".to_string(),
                            "LIMITED Turbo has neither a per-order cap nor a daily cap; refusing to grant autonomy"
                                .to_string(),
                            false,
                        ))
                    } else {
                        check_turbo_scope(&policy.turbo_mode.scope, input).and_then(|()| {
                            check_turbo_caps(
                                &policy.turbo_mode,
                                input,
                                notional_scale,
                                is_risk_reducing,
                                "LIMITED",
                            )
                        })
                    };
                    match limited_check {
                        Err(esc) => turbo_escalation = Some(esc),
                        Ok(()) => {
                            turbo_grant_action = Some(policy.turbo_mode.execution_mode);
                            matched_rule_ids.push("TURBO_LIMITED_GRANT".into());
                            traces.push(PermissionRuleTrace {
                                rule_id: "TURBO_LIMITED_GRANT".into(),
                                dimension: "turbo_mode".into(),
                                action: policy.turbo_mode.execution_mode,
                                review_tier: ReviewTier::Single,
                                risk_reducing_exempt_applied: false,
                                shadow: false,
                                reason: format!(
                                    "LIMITED Turbo grant matched (execution_mode={})",
                                    policy.turbo_mode.execution_mode
                                ),
                            });
                        }
                    }
                }
            }
        }
    }

    // --- Step 2: Evaluate ALL Monotonic Restrictions & Custom Rules (Non-Short-Circuiting Cedar Lattice) ---
    let mut strictest: Option<PermissionAction> = turbo_grant_action;
    let mut review_tier = ReviewTier::Single;
    let mut agent_decides_min_conv: i32 = policy
        .agent_decides_min_conviction
        .saturating_add(conviction_bump)
        .clamp(0, 100);
    let mut saw_agent_rule_conv = false;

    // 2a. Protective exit fast-track (if enabled and risk-reducing, sets base grant to AlwaysAllow
    //     while STILL evaluating all non-exempt DENY rules!)
    if is_risk_reducing
        && policy.risk_reducing_policy.auto_allow_protective_exits
        && strictest.is_none()
    {
        strictest = Some(PermissionAction::AlwaysAllow);
        matched_rule_ids.push("PROTECTIVE_EXIT_FAST_TRACK".into());
        traces.push(PermissionRuleTrace {
            rule_id: "PROTECTIVE_EXIT_FAST_TRACK".into(),
            dimension: "risk_reducing".into(),
            action: PermissionAction::AlwaysAllow,
            review_tier: ReviewTier::Single,
            risk_reducing_exempt_applied: true,
            shadow: false,
            reason: "pure RISK_REDUCING exit fast-tracked per risk_reducing_policy.auto_allow_protective_exits".into(),
        });
    }

    let mut exempt_traces: Vec<PermissionRuleTrace> = Vec::new();
    let mut apply_verdict = |rid: String,
                             dim: &str,
                             action: PermissionAction,
                             tier: ReviewTier,
                             reason: String,
                             code: Option<&str>,
                             adaptable: Option<bool>| {
        matched_rule_ids.push(rid.clone());
        traces.push(PermissionRuleTrace {
            rule_id: rid,
            dimension: dim.to_string(),
            action,
            review_tier: tier,
            risk_reducing_exempt_applied: false,
            shadow: false,
            reason: reason.clone(),
        });
        if action >= PermissionAction::HumanReview {
            reasons.push(reason);
            if let Some(c) = code {
                // Prefer DENY reason code over HUMAN_REVIEW reason code
                if feedback_reason_code.is_none() || action == PermissionAction::Deny {
                    feedback_reason_code = Some(c.to_string());
                }
            }
            if let Some(a) = adaptable {
                feedback_adaptable_flags.push(a);
            }
        }
        strictest = Some(match strictest {
            Some(prev) => prev.max(action),
            None => action,
        });
        if action == PermissionAction::HumanReview && tier > review_tier {
            review_tier = tier;
        }
    };

    // 2b. Record Turbo escalation trace if Turbo was configured but didn't grant
    if let Some((code, reason, adaptable)) = turbo_escalation {
        apply_verdict(
            code.clone(),
            "turbo_mode",
            PermissionAction::HumanReview,
            ReviewTier::Single,
            reason,
            Some(&code),
            Some(adaptable),
        );
    }

    // 2c. Ladder regime/drawdown floor
    if let Some((floor, rid, reason)) = ladder_floor {
        apply_verdict(
            rid.clone(),
            "regime_drawdown_ladder",
            floor,
            ReviewTier::Single,
            reason,
            Some(&rid),
            Some(false),
        );
    }

    // 2d. Unconditional Restricted Symbols (NEVER bypassed by Turbo or risk_reducing_exempt!)
    if policy
        .restricted_symbols
        .iter()
        .any(|s| crate::symbols::symbols_equal(s, &sym))
    {
        apply_verdict(
            "RESTRICTED_SYMBOL".into(),
            "restricted_symbols",
            PermissionAction::Deny,
            ReviewTier::Single,
            format!("symbol {sym} is on restricted_symbols unconditional DENY list"),
            Some("SYMBOL_RESTRICTED"),
            Some(false),
        );
    }

    // 2e. Pinned template SHA-256 drift guard
    if !is_risk_reducing {
        if let Some(ref pinned) = policy.pinned_template_sha256 {
            let p_trim = pinned.trim();
            if !p_trim.is_empty() {
                let actual = input
                    .runtime
                    .template_sha256
                    .as_deref()
                    .map(str::trim)
                    .unwrap_or("");
                if !actual.eq_ignore_ascii_case(p_trim) {
                    apply_verdict(
                        "TEMPLATE_SHA256_DRIFT".into(),
                        "ai_governance",
                        PermissionAction::HumanReview,
                        ReviewTier::Single,
                        format!(
                            "strategy template SHA-256 `{actual}` differs from pinned `{p_trim}`"
                        ),
                        Some("TEMPLATE_SHA256_DRIFT"),
                        Some(false),
                    );
                }
            }
        }
    }

    // 2f. Novel-symbol escalation
    if !is_risk_reducing && policy.escalate_novel_symbols && input.runtime.is_novel_symbol {
        apply_verdict(
            "NOVEL_SYMBOL_REVIEW".into(),
            "ai_governance",
            PermissionAction::HumanReview,
            ReviewTier::Single,
            format!("first-time unheld ticker {sym} requires HUMAN_REVIEW per escalate_novel_symbols"),
            Some("NOVEL_SYMBOL"),
            Some(false),
        );
    }

    // 2g. Rolling Velocity Budgets (`1h` / `24h` / `7d`) — immune to midnight reset & smurfing!
    for (idx, vb) in policy.velocity_budgets.iter().enumerate() {
        let on_exceed = vb.on_exceed.max(PermissionAction::HumanReview);
        if vb.risk_reducing_exempt && is_risk_reducing && on_exceed != PermissionAction::Deny {
            exempt_traces.push(PermissionRuleTrace {
                rule_id: format!("velocity_budget_{idx}"),
                dimension: "velocity".into(),
                action: on_exceed,
                review_tier: ReviewTier::Single,
                risk_reducing_exempt_applied: true,
                shadow: false,
                reason: "bypassed for RISK_REDUCING exit".into(),
            });
            continue;
        }
        let snap = if vb.window_seconds <= 3_600 {
            &input.runtime.rolling_1h
        } else if vb.window_seconds <= 86_400 {
            &input.runtime.rolling_24h
        } else {
            &input.runtime.rolling_7d
        };
        let cum_total = snap
            .total_notional_usd
            .checked_add(input.notional_usd)
            .unwrap_or(input.notional_usd);
        let cum_sym = snap
            .symbol_notional_usd
            .checked_add(input.notional_usd)
            .unwrap_or(input.notional_usd);

        if let Some(cap) = vb.max_symbol_notional_usd {
            let eff_cap = scale_decimal(cap, notional_scale);
            if cum_sym > eff_cap {
                let rem = eff_cap
                    .checked_sub(snap.symbol_notional_usd)
                    .unwrap_or(FixedDecimal::ZERO)
                    .max(FixedDecimal::ZERO);
                apply_verdict(
                    format!("VELOCITY_SYMBOL_CAP_{idx}"),
                    "velocity",
                    on_exceed,
                    ReviewTier::Single,
                    format!(
                        "cumulative {}s notional {} for {sym} exceeds per-symbol cap {} (remaining {})",
                        vb.window_seconds,
                        format_usd(cum_sym),
                        format_usd(eff_cap),
                        format_usd(rem)
                    ),
                    Some("CUMULATIVE_SYMBOL_CAP_EXCEEDED"),
                    Some(rem.is_positive()),
                );
            }
        }
        if let Some(cap) = vb.max_auto_notional_usd {
            let eff_cap = scale_decimal(cap, notional_scale);
            if cum_total > eff_cap {
                let rem = eff_cap
                    .checked_sub(snap.total_notional_usd)
                    .unwrap_or(FixedDecimal::ZERO)
                    .max(FixedDecimal::ZERO);
                apply_verdict(
                    format!("VELOCITY_NOTIONAL_CAP_{idx}"),
                    "velocity",
                    on_exceed,
                    ReviewTier::Single,
                    format!(
                        "rolling {}s notional {} exceeds cap {} (remaining {})",
                        vb.window_seconds,
                        format_usd(cum_total),
                        format_usd(eff_cap),
                        format_usd(rem)
                    ),
                    Some("DAILY_BUDGET_EXCEEDED"),
                    Some(rem.is_positive()),
                );
            }
        }
        if let Some(cap_pct) = vb.max_auto_equity_pct {
            if input.runtime.equity_nav.is_positive() {
                let eff_pct = scale_decimal(cap_pct, notional_scale);
                let cum_pct = FixedDecimal::pct_ratio(cum_total, input.runtime.equity_nav)
                    .unwrap_or(FixedDecimal::ONE);
                if cum_pct > eff_pct {
                    apply_verdict(
                        format!("VELOCITY_EQUITY_PCT_CAP_{idx}"),
                        "velocity",
                        on_exceed,
                        ReviewTier::Single,
                        format!(
                            "rolling {}s equity velocity {} exceeds cap {}",
                            vb.window_seconds,
                            format_pct(cum_pct),
                            format_pct(eff_pct)
                        ),
                        Some("DAILY_BUDGET_EXCEEDED"),
                        Some(false),
                    );
                }
            }
        }
        if let Some(max_orders) = vb.max_auto_orders {
            if snap.order_count >= max_orders {
                apply_verdict(
                    format!("VELOCITY_ORDER_COUNT_CAP_{idx}"),
                    "velocity",
                    on_exceed,
                    ReviewTier::Single,
                    format!(
                        "rolling {}s auto order count {} reached cap {}",
                        vb.window_seconds, snap.order_count, max_orders
                    ),
                    Some("DAILY_BUDGET_EXCEEDED"),
                    Some(false),
                );
            }
        }
    }

    // 2h. Pro-Forma Concentration Caps with CRIMS Passive-Breach "Move Closer" Exemption
    if input.runtime.equity_nav.is_positive() {
        let caps = &policy.concentration_caps;
        // Escalation-only: a breach can never act as an ALLOW grant.
        let breach_action = caps.on_breach.max(PermissionAction::HumanReview);
        let skip_passive = caps.allow_passive_breach_risk_reducing
            && is_risk_reducing
            && caps.on_breach != PermissionAction::Deny;

        if let Some(max_sn) = caps.max_single_name_pct {
            if !skip_passive {
                let pro_forma = input
                    .runtime
                    .current_symbol_position_usd
                    .checked_add(input.notional_usd)
                    .unwrap_or(input.notional_usd);
                let pro_pct = FixedDecimal::pct_ratio(pro_forma, input.runtime.equity_nav)
                    .unwrap_or(FixedDecimal::ONE);
                if pro_pct > max_sn {
                    let room = input
                        .runtime
                        .equity_nav
                        .checked_mul(max_sn)
                        .ok()
                        .and_then(|c| c.checked_sub(input.runtime.current_symbol_position_usd).ok())
                        .unwrap_or(FixedDecimal::ZERO)
                        .max(FixedDecimal::ZERO);
                    apply_verdict(
                        "CONCENTRATION_SINGLE_NAME".into(),
                        "concentration",
                        breach_action,
                        ReviewTier::Single,
                        format!(
                            "pro-forma single-name exposure for {sym} ({}) exceeds cap {}",
                            format_pct(pro_pct),
                            format_pct(max_sn)
                        ),
                        Some("CONCENTRATION_CAP_EXCEEDED"),
                        Some(room.is_positive()),
                    );
                }
            }
        }
        if let Some(max_sec) = caps.max_sector_pct {
            if !skip_passive {
                if input.sector.as_deref().map(str::trim).is_none_or(str::is_empty) {
                    apply_verdict(
                        "MISSING_SECTOR_FOR_CONCENTRATION".into(),
                        "concentration",
                        policy
                            .governance
                            .unknown_metadata_action
                            .max(PermissionAction::HumanReview),
                        ReviewTier::Single,
                        format!("missing sector metadata for {sym} while max_sector_pct is active"),
                        Some("MISSING_SECTOR_INDUSTRY_METADATA"),
                        Some(false),
                    );
                } else {
                    let pro_forma = input
                        .runtime
                        .current_sector_exposure_usd
                        .checked_add(input.notional_usd)
                        .unwrap_or(input.notional_usd);
                    let pro_pct = FixedDecimal::pct_ratio(pro_forma, input.runtime.equity_nav)
                        .unwrap_or(FixedDecimal::ONE);
                    if pro_pct > max_sec {
                        apply_verdict(
                            "CONCENTRATION_SECTOR".into(),
                            "concentration",
                            breach_action,
                            ReviewTier::Single,
                            format!(
                                "pro-forma sector exposure ({}) exceeds cap {}",
                                format_pct(pro_pct),
                                format_pct(max_sec)
                            ),
                            Some("CONCENTRATION_CAP_EXCEEDED"),
                            Some(false),
                        );
                    }
                }
            }
        }
        if let Some(max_lev) = caps.max_leveraged_etf_pct {
            if !skip_passive && is_leveraged_or_inverse_etf(&sym) {
                let pro_forma = input
                    .runtime
                    .current_leveraged_etf_usd
                    .checked_add(input.notional_usd)
                    .unwrap_or(input.notional_usd);
                let pro_pct = FixedDecimal::pct_ratio(pro_forma, input.runtime.equity_nav)
                    .unwrap_or(FixedDecimal::ONE);
                if pro_pct > max_lev {
                    apply_verdict(
                        "CONCENTRATION_LEVERAGED_ETF".into(),
                        "concentration",
                        breach_action,
                        ReviewTier::Single,
                        format!(
                            "leveraged/inverse ETF {sym} pro-forma exposure ({}) exceeds cap {}",
                            format_pct(pro_pct),
                            format_pct(max_lev)
                        ),
                        Some("LEVERAGED_ETF_RESTRICTED"),
                        Some(false),
                    );
                }
            }
        }
        if let Some(max_gross) = caps.max_gross_exposure_pct {
            if !skip_passive {
                let pro_forma = input
                    .runtime
                    .current_gross_exposure_usd
                    .checked_add(input.notional_usd)
                    .unwrap_or(input.notional_usd);
                let pro_pct = FixedDecimal::pct_ratio(pro_forma, input.runtime.equity_nav)
                    .unwrap_or(FixedDecimal::ONE);
                if pro_pct > max_gross {
                    apply_verdict(
                        "CONCENTRATION_GROSS".into(),
                        "concentration",
                        breach_action,
                        ReviewTier::Single,
                        format!(
                            "pro-forma gross exposure ({}) exceeds cap {}",
                            format_pct(pro_pct),
                            format_pct(max_gross)
                        ),
                        Some("CONCENTRATION_CAP_EXCEEDED"),
                        Some(false),
                    );
                }
            }
        }
    }

    // 2i. Detect missing sector/industry metadata when ANY active rule filters by sector/industry
    let any_sector_rule = policy.rules.iter().any(|r| {
        !r.shadow
            && !r.sectors.is_empty()
            && (r.broker_envs.is_empty() || r.broker_envs.contains(&input.broker_env))
            && !(r.risk_reducing_exempt && r.action != PermissionAction::Deny && is_risk_reducing)
    });
    let any_industry_rule = policy.rules.iter().any(|r| {
        !r.shadow
            && !r.industries.is_empty()
            && (r.broker_envs.is_empty() || r.broker_envs.contains(&input.broker_env))
            && !(r.risk_reducing_exempt && r.action != PermissionAction::Deny && is_risk_reducing)
    });

    let missing_sector = any_sector_rule
        && input
            .sector
            .as_deref()
            .map(str::trim)
            .is_none_or(str::is_empty);
    let missing_industry = any_industry_rule
        && input
            .industry
            .as_deref()
            .map(str::trim)
            .is_none_or(str::is_empty);
    let missing_metadata = missing_sector || missing_industry;

    // 2j. Evaluate ALL custom `policy.rules` (non-short-circuiting!)
    for (idx, rule) in policy.rules.iter().enumerate() {
        let rid = if rule.id.trim().is_empty() {
            format!("rule-{idx}")
        } else {
            rule.id.clone()
        };
        let (matched, exempted, via_cumulative) = rule_matches(rule, input, notional_scale);
        if exempted {
            let tr = PermissionRuleTrace {
                rule_id: rid,
                dimension: "custom_rule".into(),
                action: rule.action,
                review_tier: rule.review_tier,
                risk_reducing_exempt_applied: true,
                shadow: rule.shadow,
                reason: "bypassed for RISK_REDUCING exit".into(),
            };
            if rule.shadow {
                shadow_traces.push(tr);
            } else {
                exempt_traces.push(tr);
            }
            continue;
        }
        if !matched {
            continue;
        }

        if rule.shadow {
            shadow_traces.push(PermissionRuleTrace {
                rule_id: rid,
                dimension: "shadow_rule".into(),
                action: rule.action,
                review_tier: rule.review_tier,
                risk_reducing_exempt_applied: false,
                shadow: true,
                reason: if rule.description.is_empty() {
                    format!("shadow rule matched with action {}", rule.action)
                } else {
                    rule.description.clone()
                },
            });
            continue;
        }

        // Classify reason code & adaptability for non-Allow rules
        let (code, adaptable) = if rule.action >= PermissionAction::HumanReview {
            if !rule.industries.is_empty() {
                ("INDUSTRY_RESTRICTED", false)
            } else if !rule.sectors.is_empty() {
                ("SECTOR_RESTRICTED", false)
            } else if !rule.symbols.is_empty() {
                ("SYMBOL_RESTRICTED", false)
            } else if !rule.order_types.is_empty()
                && rule.notional_gt_usd.is_none()
                && rule.min_notional_usd.is_none()
            {
                ("ORDER_TYPE_DISALLOWED", true)
            } else if via_cumulative {
                let cap_opt = rule.notional_gt_usd.or(rule.min_notional_usd);
                let rem_pos = cap_opt
                    .map(|c| {
                        scale_decimal(c, notional_scale)
                            .checked_sub(input.runtime.rolling_24h.symbol_notional_usd)
                            .unwrap_or(FixedDecimal::ZERO)
                            .is_positive()
                    })
                    .unwrap_or(false);
                ("CUMULATIVE_SYMBOL_CAP_EXCEEDED", rem_pos)
            } else if rule.notional_gt_usd.is_some() || rule.min_notional_usd.is_some() {
                ("NOTIONAL_ABOVE_LIMIT", true)
            } else if rule.min_equity_pct.is_some() {
                ("EQUITY_PCT_ABOVE_LIMIT", true)
            } else if !rule.market_sessions.is_empty() {
                ("SESSION_RESTRICTED", false)
            } else {
                ("POLICY_RULE_RESTRICTED", false)
            }
        } else {
            ("RULE_ALLOW", false)
        };

        let desc = if !rule.description.trim().is_empty() {
            rule.description.clone()
        } else if via_cumulative {
            format!(
                "rule `{rid}` triggered via cumulative 24h symbol notional (anti-smurfing guard)"
            )
        } else {
            format!("rule `{rid}` matched with action {}", rule.action)
        };

        apply_verdict(
            rid,
            "custom_rule",
            rule.action,
            rule.review_tier,
            desc,
            if rule.action >= PermissionAction::HumanReview {
                Some(code)
            } else {
                None
            },
            if rule.action >= PermissionAction::HumanReview {
                Some(adaptable)
            } else {
                None
            },
        );

        if rule.action == PermissionAction::AgentDecides {
            if let Some(mc) = rule.min_conviction {
                let bumped = mc.saturating_add(conviction_bump).clamp(0, 100);
                if !saw_agent_rule_conv || bumped > agent_decides_min_conv {
                    agent_decides_min_conv = bumped;
                    saw_agent_rule_conv = true;
                }
            }
        }
    }
    traces.extend(exempt_traces);

    // --- Step 3: Baseline Default Fallback if No Rule / Grant Matched ---
    let mut raw_action = match strictest {
        Some(action) => action,
        None => match input.broker_env {
            ExecutionEnv::Live => {
                matched_rule_ids.push("DEFAULT_LIVE_FAIL_CLOSED".to_string());
                traces.push(PermissionRuleTrace {
                    rule_id: "DEFAULT_LIVE_FAIL_CLOSED".into(),
                    dimension: "baseline".into(),
                    action: PermissionAction::HumanReview,
                    review_tier: ReviewTier::Single,
                    risk_reducing_exempt_applied: false,
                    shadow: false,
                    reason: "LIVE default fail-closed: Full Human Control requires HUMAN_REVIEW".into(),
                });
                if feedback_reason_code.is_none() {
                    feedback_reason_code = Some("DEFAULT_LIVE_FAIL_CLOSED".into());
                }
                feedback_adaptable_flags.push(false);
                PermissionAction::HumanReview
            }
            ExecutionEnv::Paper => {
                let d = policy
                    .default_action
                    .unwrap_or(PermissionAction::AlwaysAllow);
                let rid = format!("DEFAULT_PAPER_{}", d.as_str());
                matched_rule_ids.push(rid.clone());
                traces.push(PermissionRuleTrace {
                    rule_id: rid,
                    dimension: "baseline".into(),
                    action: d,
                    review_tier: ReviewTier::Single,
                    risk_reducing_exempt_applied: false,
                    shadow: false,
                    reason: format!("PAPER default action {d}"),
                });
                d
            }
        },
    };

    if missing_metadata {
        let missing_what = match (missing_sector, missing_industry) {
            (true, true) => "sector and industry",
            (true, false) => "sector",
            (false, true) => "industry",
            (false, false) => unreachable!(),
        };
        let esc = policy
            .governance
            .unknown_metadata_action
            .max(PermissionAction::HumanReview);
        if raw_action < esc {
            raw_action = esc;
        }
        matched_rule_ids.push("MISSING_SECTOR_INDUSTRY_METADATA".to_string());
        let msg = format!(
            "missing {missing_what} metadata for {sym} while sector/industry rules are active (fail-closed to {raw_action})"
        );
        traces.push(PermissionRuleTrace {
            rule_id: "MISSING_SECTOR_INDUSTRY_METADATA".into(),
            dimension: "metadata".into(),
            action: esc,
            review_tier: ReviewTier::Single,
            risk_reducing_exempt_applied: false,
            shadow: false,
            reason: msg.clone(),
        });
        reasons.push(msg);
        if feedback_reason_code.is_none() {
            feedback_reason_code = Some("MISSING_SECTOR_INDUSTRY_METADATA".into());
        }
        feedback_adaptable_flags.push(false);
    }

    // --- Step 4: Evaluate AI-Native Gate when Lattice Action == AGENT_DECIDES ---
    let outcome = match raw_action {
        PermissionAction::Deny => {
            if reasons.is_empty() {
                reasons.push(format!(
                    "blocked by DENY permission rule(s): [{}]",
                    matched_rule_ids.join(", ")
                ));
            }
            PermissionOutcome::Deny
        }
        PermissionAction::HumanReview => {
            if reasons.is_empty() {
                reasons.push(format!(
                    "requires human review per rule(s): [{}]",
                    matched_rule_ids.join(", ")
                ));
            }
            PermissionOutcome::HumanReview
        }
        PermissionAction::AlwaysAllow => {
            reasons.push(format!(
                "auto-allowed per rule(s): [{}]",
                matched_rule_ids.join(", ")
            ));
            PermissionOutcome::Allow
        }
        PermissionAction::AgentDecides => {
            let conv = input.conviction.unwrap_or(0);
            let min_grounded = policy.min_grounded_metrics.max(1);
            if input.dexter_passed
                && input.dexter_checked_count >= min_grounded
                && conv >= agent_decides_min_conv
            {
                reasons.push(format!(
                    "AGENT_DECIDES approved (conviction {conv} >= {agent_decides_min_conv}, dexter passed with {} checked metric(s))",
                    input.dexter_checked_count
                ));
                PermissionOutcome::Allow
            } else {
                let esc_outcome = match policy.agent_decides_fallback {
                    PermissionAction::Deny => PermissionOutcome::Deny,
                    _ => PermissionOutcome::HumanReview,
                };
                let code = if !input.dexter_passed || input.dexter_checked_count < min_grounded {
                    "DEXTER_GROUNDING_INSUFFICIENT"
                } else {
                    "LOW_CONVICTION"
                };
                let msg = format!(
                    "AGENT_DECIDES escalated to {} (conviction={conv}, required>={agent_decides_min_conv}, dexter_passed={}, checked={})",
                    policy.agent_decides_fallback, input.dexter_passed, input.dexter_checked_count
                );
                traces.push(PermissionRuleTrace {
                    rule_id: code.into(),
                    dimension: "ai_gate".into(),
                    action: policy.agent_decides_fallback,
                    review_tier: ReviewTier::Single,
                    risk_reducing_exempt_applied: false,
                    shadow: false,
                    reason: msg.clone(),
                });
                reasons.push(msg);
                feedback_reason_code = Some(code.into());
                feedback_adaptable_flags.push(false);
                esc_outcome
            }
        }
    };

    // Cedar-style minimal `determining_rule_ids`: rules whose action equals the winning effective action.
    let winning_action = match outcome {
        PermissionOutcome::Deny => PermissionAction::Deny,
        PermissionOutcome::HumanReview => PermissionAction::HumanReview,
        PermissionOutcome::Allow => raw_action,
    };
    let mut determining_rule_ids: Vec<String> = traces
        .iter()
        .filter(|t| !t.shadow && !t.risk_reducing_exempt_applied && t.action == winning_action)
        .map(|t| t.rule_id.clone())
        .collect();
    if determining_rule_ids.is_empty() {
        determining_rule_ids = matched_rule_ids.clone();
    }

    // Build structured actionable PermissionFeedback for non-Allow outcomes (`#333`)
    let feedback = if outcome != PermissionOutcome::Allow {
        let bounds =
            compute_allowed_bounds(policy, input, notional_scale, agent_decides_min_conv);
        // Adaptable ONLY if EVERY blocking/escalating reason is adaptable (a single non-adaptable
        // DENY like INDUSTRY_RESTRICTED or exhausted cap forces `can_adapt = false`!)
        let mut can_adapt = !feedback_adaptable_flags.is_empty()
            && feedback_adaptable_flags.iter().all(|&a| a);
        // If max_notional_usd is 0 or remaining budget is 0, cannot adapt!
        if bounds
            .max_notional_usd
            .is_some_and(|n| !n.is_positive())
            || bounds
                .remaining_daily_notional_usd
                .is_some_and(|n| !n.is_positive())
            || bounds
                .remaining_symbol_notional_usd
                .is_some_and(|n| !n.is_positive())
        {
            can_adapt = false;
        }
        let reason_code = feedback_reason_code.unwrap_or_else(|| match outcome {
            PermissionOutcome::Deny => "PERMISSION_DENIED".into(),
            PermissionOutcome::HumanReview => "HUMAN_REVIEW_REQUIRED".into(),
            PermissionOutcome::Allow => unreachable!(),
        });

        let ot_str = if bounds.allowed_order_types.is_empty() {
            input.order.order_type.as_wire_str().to_string()
        } else {
            bounds
                .allowed_order_types
                .iter()
                .map(|t| t.as_str())
                .collect::<Vec<_>>()
                .join("/")
        };
        let human_message = match reason_code.as_str() {
            "NOTIONAL_ABOVE_LIMIT"
            | "EQUITY_PCT_ABOVE_LIMIT"
            | "ORDER_TYPE_DISALLOWED"
            | "DAILY_BUDGET_EXCEEDED"
            | "CUMULATIVE_SYMBOL_CAP_EXCEEDED" => {
                let limit_str = match (bounds.max_notional_usd, bounds.max_equity_pct) {
                    (Some(n), Some(p)) => format!("{} ({} of equity)", format_usd(n), format_pct(p)),
                    (Some(n), None) => format_usd(n),
                    (None, Some(p)) => format!("{} of equity", format_pct(p)),
                    (None, None) => "configured bounds".into(),
                };
                let rem_str = match (
                    bounds.remaining_daily_notional_usd,
                    bounds.remaining_symbol_notional_usd,
                ) {
                    (Some(rd), Some(rs)) => format!(
                        "; remaining daily auto budget is {}, remaining {sym} 24h budget is {}",
                        format_usd(rd),
                        format_usd(rs)
                    ),
                    (Some(rd), None) => {
                        format!("; remaining daily auto budget is {}", format_usd(rd))
                    }
                    (None, Some(rs)) => {
                        format!("; remaining {sym} 24h budget is {}", format_usd(rs))
                    }
                    (None, None) => String::new(),
                };
                format!(
                    "Only investments under {limit_str} are auto-allowed for {ot_str} orders{rem_str} (proposed: {} {}). {}",
                    format_usd(input.notional_usd),
                    input.order.order_type.as_wire_str(),
                    reasons.join("; ")
                )
            }
            _ => reasons.join("; "),
        };

        Some(PermissionFeedback {
            symbol: sym,
            decision: outcome,
            reason_code,
            human_message,
            allowed_bounds: bounds,
            can_adapt,
            determining_rule_ids: determining_rule_ids.clone(),
        })
    } else {
        None
    };

    PermissionVerdict {
        raw_action,
        outcome,
        review_tier,
        matched_rule_ids,
        determining_rule_ids,
        traces,
        shadow_traces,
        effective_turbo_mode,
        turbo_demoted,
        turbo_demote_reason,
        effective_notional_scale: notional_scale,
        effective_min_conviction: agent_decides_min_conv,
        policy_sha256: policy_sha,
        missing_metadata_escalated: missing_metadata,
        explanation: reasons.join("; "),
        feedback,
    }
}

// ---------------------------------------------------------------------------
// Asymmetric Policy Change Safety (`classify_policy_diff`)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum PolicyDiffKind {
    Unchanged,
    Tightened,
    Loosened,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyDiffReport {
    pub kind: PolicyDiffKind,
    pub old_sha256: String,
    pub new_sha256: String,
    pub loosened_reasons: Vec<String>,
    pub tightened_reasons: Vec<String>,
}

/// Deterministic asymmetric policy diff (`#334`/`#335`):
/// Tightening (lower caps, new DENY, Turbo OFF/revoked, higher min_conviction) applies in 0ms;
/// ANY loosening on LIVE requires explicit confirmation (`--confirm-loosen --sha256 <new_sha>`).
pub fn classify_policy_diff(
    old: &PermissionPolicyConfig,
    new: &PermissionPolicyConfig,
) -> PolicyDiffReport {
    let old_sha256 = old.policy_sha256();
    let new_sha256 = new.policy_sha256();
    if old_sha256 == new_sha256 {
        return PolicyDiffReport {
            kind: PolicyDiffKind::Unchanged,
            old_sha256,
            new_sha256,
            loosened_reasons: Vec::new(),
            tightened_reasons: Vec::new(),
        };
    }

    let mut loosened = Vec::new();
    let mut tightened = Vec::new();

    // 1. Default action
    let old_def = old.default_action.unwrap_or(PermissionAction::HumanReview);
    let new_def = new.default_action.unwrap_or(PermissionAction::HumanReview);
    if new_def < old_def {
        loosened.push(format!("default_action loosened from {old_def} to {new_def}"));
    } else if new_def > old_def {
        tightened.push(format!("default_action tightened from {old_def} to {new_def}"));
    }

    // 2. Turbo mode expansion
    if new.turbo_mode.mode > old.turbo_mode.mode {
        loosened.push(format!(
            "turbo_mode.mode expanded from {} to {}",
            old.turbo_mode.mode, new.turbo_mode.mode
        ));
    } else if new.turbo_mode.mode < old.turbo_mode.mode {
        tightened.push(format!(
            "turbo_mode.mode restricted from {} to {}",
            old.turbo_mode.mode, new.turbo_mode.mode
        ));
    }
    if new.turbo_mode.execution_mode < old.turbo_mode.execution_mode {
        loosened.push(format!(
            "turbo_mode.execution_mode loosened from {} to {}",
            old.turbo_mode.execution_mode, new.turbo_mode.execution_mode
        ));
    }
    for (name, old_v, new_v) in [
        ("turbo_mode.max_order_notional_usd", old.turbo_mode.max_order_notional_usd, new.turbo_mode.max_order_notional_usd),
        ("turbo_mode.max_order_equity_pct", old.turbo_mode.max_order_equity_pct, new.turbo_mode.max_order_equity_pct),
        ("turbo_mode.max_hourly_notional_usd", old.turbo_mode.max_hourly_notional_usd, new.turbo_mode.max_hourly_notional_usd),
        ("turbo_mode.max_daily_notional_usd", old.turbo_mode.max_daily_notional_usd, new.turbo_mode.max_daily_notional_usd),
        ("turbo_mode.max_weekly_notional_usd", old.turbo_mode.max_weekly_notional_usd, new.turbo_mode.max_weekly_notional_usd),
        ("concentration_caps.max_single_name_pct", old.concentration_caps.max_single_name_pct, new.concentration_caps.max_single_name_pct),
        ("concentration_caps.max_sector_pct", old.concentration_caps.max_sector_pct, new.concentration_caps.max_sector_pct),
        ("concentration_caps.max_leveraged_etf_pct", old.concentration_caps.max_leveraged_etf_pct, new.concentration_caps.max_leveraged_etf_pct),
        ("concentration_caps.max_gross_exposure_pct", old.concentration_caps.max_gross_exposure_pct, new.concentration_caps.max_gross_exposure_pct),
    ] {
        match (old_v, new_v) {
            (Some(ov), None) => loosened.push(format!("{name} cap removed (was {ov})")),
            (Some(ov), Some(nv)) if nv > ov => {
                loosened.push(format!("{name} raised from {ov} to {nv}"))
            }
            (Some(ov), Some(nv)) if nv < ov => {
                tightened.push(format!("{name} lowered from {ov} to {nv}"))
            }
            (None, Some(nv)) => tightened.push(format!("{name} added cap {nv}")),
            _ => {}
        }
    }

    // 3. Protective exits
    if !old.risk_reducing_policy.auto_allow_protective_exits
        && new.risk_reducing_policy.auto_allow_protective_exits
    {
        loosened.push("risk_reducing_policy.auto_allow_protective_exits enabled".into());
    } else if old.risk_reducing_policy.auto_allow_protective_exits
        && !new.risk_reducing_policy.auto_allow_protective_exits
    {
        tightened.push("risk_reducing_policy.auto_allow_protective_exits disabled".into());
    }

    // 4. Restricted symbols
    let old_rs: BTreeSet<String> = old
        .restricted_symbols
        .iter()
        .map(|s| crate::symbols::canonicalize_symbol(s))
        .collect();
    let new_rs: BTreeSet<String> = new
        .restricted_symbols
        .iter()
        .map(|s| crate::symbols::canonicalize_symbol(s))
        .collect();
    for removed in old_rs.difference(&new_rs) {
        loosened.push(format!("restricted_symbol `{removed}` removed"));
    }
    for added in new_rs.difference(&old_rs) {
        tightened.push(format!("restricted_symbol `{added}` added"));
    }

    // 5. AI conviction threshold
    if new.agent_decides_min_conviction < old.agent_decides_min_conviction {
        loosened.push(format!(
            "agent_decides_min_conviction lowered from {} to {}",
            old.agent_decides_min_conviction, new.agent_decides_min_conviction
        ));
    } else if new.agent_decides_min_conviction > old.agent_decides_min_conviction {
        tightened.push(format!(
            "agent_decides_min_conviction raised from {} to {}",
            old.agent_decides_min_conviction, new.agent_decides_min_conviction
        ));
    }

    // 6. Rules: check removed/downgraded strict rules or added/broadened permissive rules
    let old_strict: Vec<&PermissionRule> = old
        .rules
        .iter()
        .filter(|r| !r.shadow && r.action >= PermissionAction::HumanReview)
        .collect();
    let new_strict: Vec<&PermissionRule> = new
        .rules
        .iter()
        .filter(|r| !r.shadow && r.action >= PermissionAction::HumanReview)
        .collect();
    for or in &old_strict {
        if !new_strict.contains(or) {
            loosened.push(format!(
                "strict rule `{}` ({}) removed or modified",
                or.id, or.action
            ));
        }
    }
    for nr in &new_strict {
        if !old_strict.contains(nr) {
            tightened.push(format!("strict rule `{}` ({}) added", nr.id, nr.action));
        }
    }
    let old_allow: Vec<&PermissionRule> = old
        .rules
        .iter()
        .filter(|r| !r.shadow && r.action < PermissionAction::HumanReview)
        .collect();
    let new_allow: Vec<&PermissionRule> = new
        .rules
        .iter()
        .filter(|r| !r.shadow && r.action < PermissionAction::HumanReview)
        .collect();
    for na in &new_allow {
        if !old_allow.contains(na) {
            loosened.push(format!("allow/agent rule `{}` ({}) added", na.id, na.action));
        }
    }

    let kind = if !loosened.is_empty() {
        PolicyDiffKind::Loosened
    } else {
        PolicyDiffKind::Tightened
    };

    PolicyDiffReport {
        kind,
        old_sha256,
        new_sha256,
        loosened_reasons: loosened,
        tightened_reasons: tightened,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fd(s: &str) -> FixedDecimal {
        FixedDecimal::from_str_exact(s).unwrap()
    }

    fn sample_order(sym: &str, side: OrderSide, order_type: OrderType) -> OrderIntent {
        OrderIntent {
            client_order_id: "qv-test-1".into(),
            symbol: sym.into(),
            asset_type: AssetType::Equity,
            side,
            order_type,
            quantity: fd("10"),
            limit_price: Some(fd("100")),
            stop_price: None,
            option_type: None,
            strike: None,
            expiration: None,
            extended_hours: false,
            time_in_force: None,
            position_intent: None,
            order_class: None,
            take_profit_price: None,
            stop_loss_price: None,
            stop_loss_limit_price: None,
            rationale: "test".into(),
        }
    }

    fn base_runtime() -> RuntimePermissionContext {
        RuntimePermissionContext {
            now_utc: Utc::now(),
            equity_nav: fd("100000"),
            live_4lock_confirmed: true,
            ..RuntimePermissionContext::default()
        }
    }

    #[test]
    fn live_default_with_no_policy_or_empty_rules_fails_closed_to_human_review() {
        let ord = sample_order("AAPL", OrderSide::Buy, OrderType::Limit);
        let input = OrderPermissionInput {
            broker_env: ExecutionEnv::Live,
            order: &ord,
            notional_usd: fd("1000"),
            equity_pct: fd("0.01"),
            side_kind: PermissionSide::Buy,
            risk_effect: PermissionRiskEffect::RiskIncreasing,
            order_type_tags: vec![PermissionOrderType::Limit],
            sector: Some("Technology".into()),
            industry: Some("Consumer Electronics".into()),
            market_session: MarketSession::Regular,
            conviction: Some(90),
            dexter_passed: true,
            dexter_checked_count: 2,
            runtime: base_runtime(),
        };

        let v_none = evaluate_permission(None, &input);
        assert_eq!(v_none.outcome, PermissionOutcome::HumanReview);
        assert!(v_none.feedback.as_ref().is_some_and(|f| !f.can_adapt));

        let empty_policy = PermissionPolicyConfig {
            default_action: Some(PermissionAction::AlwaysAllow),
            ..PermissionPolicyConfig::default()
        };
        let v_empty = evaluate_permission(Some(&empty_policy), &input);
        assert_eq!(v_empty.outcome, PermissionOutcome::HumanReview);

        // Protective exit fast-track when enabled allows pure RISK_REDUCING sell
        let mut prot_policy = PermissionPolicyConfig::default();
        prot_policy.risk_reducing_policy.auto_allow_protective_exits = true;
        let sell_ord = sample_order("AAPL", OrderSide::Sell, OrderType::Limit);
        let sell_input = OrderPermissionInput {
            order: &sell_ord,
            side_kind: PermissionSide::Sell,
            risk_effect: PermissionRiskEffect::RiskReducing,
            ..input.clone()
        };
        assert_eq!(
            evaluate_permission(Some(&prot_policy), &sell_input).outcome,
            PermissionOutcome::Allow
        );
    }

    #[test]
    fn strictest_wins_monotonicity_blocks_broad_allow_bypass() {
        let policy = PermissionPolicyConfig {
            rules: vec![
                PermissionRule {
                    id: "broad-allow-equities".into(),
                    action: PermissionAction::AlwaysAllow,
                    asset_classes: vec![AssetType::Equity],
                    ..PermissionRule::default()
                },
                PermissionRule {
                    id: "review-above-5k".into(),
                    action: PermissionAction::HumanReview,
                    notional_gt_usd: Some(fd("5000")),
                    ..PermissionRule::default()
                },
                PermissionRule {
                    id: "deny-biotech".into(),
                    action: PermissionAction::Deny,
                    industries: vec!["Biotechnology".into()],
                    ..PermissionRule::default()
                },
                PermissionRule {
                    id: "shadow-experimental-deny".into(),
                    action: PermissionAction::Deny,
                    shadow: true,
                    symbols: vec!["NVDA".into()],
                    ..PermissionRule::default()
                },
            ],
            ..PermissionPolicyConfig::default()
        };

        let ord = sample_order("NVDA", OrderSide::Buy, OrderType::Limit);

        // Under $5k tech -> ALLOW (shadow rule logged in shadow_traces, does NOT block!)
        let small = OrderPermissionInput {
            broker_env: ExecutionEnv::Live,
            order: &ord,
            notional_usd: fd("2500"),
            equity_pct: fd("0.025"),
            side_kind: PermissionSide::Buy,
            risk_effect: PermissionRiskEffect::RiskIncreasing,
            order_type_tags: vec![PermissionOrderType::Limit],
            sector: Some("Technology".into()),
            industry: Some("Semiconductors".into()),
            market_session: MarketSession::Regular,
            conviction: Some(85),
            dexter_passed: true,
            dexter_checked_count: 2,
            runtime: base_runtime(),
        };
        let v_small = evaluate_permission(Some(&policy), &small);
        assert_eq!(v_small.outcome, PermissionOutcome::Allow);
        assert_eq!(v_small.shadow_traces.len(), 1);
        assert_eq!(v_small.shadow_traces[0].rule_id, "shadow-experimental-deny");

        // Over $5k tech -> HUMAN_REVIEW with adaptable feedback!
        let large = OrderPermissionInput {
            notional_usd: fd("7500"),
            ..small.clone()
        };
        let v_large = evaluate_permission(Some(&policy), &large);
        assert_eq!(v_large.outcome, PermissionOutcome::HumanReview);
        let fb = v_large.feedback.expect("feedback present");
        assert_eq!(fb.reason_code, "NOTIONAL_ABOVE_LIMIT");
        assert!(fb.can_adapt);
        assert!(fb.human_message.contains("$5000.00"));
        assert_eq!(fb.allowed_bounds.max_notional_usd, Some(fd("5000")));

        // Biotech -> DENY, NOT adaptable (`can_adapt == false`)!
        let biotech = OrderPermissionInput {
            industry: Some("Biotechnology".into()),
            ..large
        };
        let v_bio = evaluate_permission(Some(&policy), &biotech);
        assert_eq!(v_bio.outcome, PermissionOutcome::Deny);
        let fb_bio = v_bio.feedback.expect("deny feedback");
        assert_eq!(fb_bio.reason_code, "INDUSTRY_RESTRICTED");
        assert!(!fb_bio.can_adapt);
    }

    #[test]
    fn missing_sector_or_industry_metadata_fails_closed_when_rule_configured() {
        let policy = PermissionPolicyConfig {
            rules: vec![
                PermissionRule {
                    id: "allow-small".into(),
                    action: PermissionAction::AlwaysAllow,
                    max_notional_usd: Some(fd("5000")),
                    ..PermissionRule::default()
                },
                PermissionRule {
                    id: "deny-energy".into(),
                    action: PermissionAction::Deny,
                    sectors: vec!["Energy".into()],
                    ..PermissionRule::default()
                },
            ],
            ..PermissionPolicyConfig::default()
        };
        let ord = sample_order("XYZ", OrderSide::Buy, OrderType::Limit);
        let input = OrderPermissionInput {
            broker_env: ExecutionEnv::Live,
            order: &ord,
            notional_usd: fd("1000"),
            equity_pct: fd("0.01"),
            side_kind: PermissionSide::Buy,
            risk_effect: PermissionRiskEffect::RiskIncreasing,
            order_type_tags: vec![PermissionOrderType::Limit],
            sector: None,
            industry: None,
            market_session: MarketSession::Regular,
            conviction: Some(90),
            dexter_passed: true,
            dexter_checked_count: 1,
            runtime: base_runtime(),
        };
        let v = evaluate_permission(Some(&policy), &input);
        assert_eq!(v.outcome, PermissionOutcome::HumanReview);
        assert!(v.missing_metadata_escalated);
        assert!(v.feedback.as_ref().is_some_and(|f| !f.can_adapt));
    }

    #[test]
    fn agent_decides_threshold_and_risk_reducing_exempt_work_properly() {
        let policy = PermissionPolicyConfig {
            agent_decides_min_conviction: 75,
            rules: vec![
                PermissionRule {
                    id: "agent-small".into(),
                    action: PermissionAction::AgentDecides,
                    max_notional_usd: Some(fd("5000")),
                    ..PermissionRule::default()
                },
                PermissionRule {
                    id: "review-large-entries-only".into(),
                    action: PermissionAction::HumanReview,
                    risk_reducing_exempt: true,
                    notional_gt_usd: Some(fd("5000")),
                    ..PermissionRule::default()
                },
                PermissionRule {
                    id: "allow-closing-exits".into(),
                    action: PermissionAction::AlwaysAllow,
                    risk_effects: vec![PermissionRiskEffect::RiskReducing],
                    ..PermissionRule::default()
                },
            ],
            ..PermissionPolicyConfig::default()
        };

        let buy_ord = sample_order("AAPL", OrderSide::Buy, OrderType::Limit);
        let low_conv = OrderPermissionInput {
            broker_env: ExecutionEnv::Live,
            order: &buy_ord,
            notional_usd: fd("2000"),
            equity_pct: fd("0.02"),
            side_kind: PermissionSide::Buy,
            risk_effect: PermissionRiskEffect::RiskIncreasing,
            order_type_tags: vec![PermissionOrderType::Limit],
            sector: None,
            industry: None,
            market_session: MarketSession::Regular,
            conviction: Some(60),
            dexter_passed: true,
            dexter_checked_count: 2,
            runtime: base_runtime(),
        };
        let v_low = evaluate_permission(Some(&policy), &low_conv);
        assert_eq!(v_low.outcome, PermissionOutcome::HumanReview);
        assert_eq!(
            v_low.feedback.as_ref().map(|f| f.reason_code.as_str()),
            Some("LOW_CONVICTION")
        );

        let high_conv = OrderPermissionInput {
            conviction: Some(82),
            ..low_conv.clone()
        };
        assert_eq!(
            evaluate_permission(Some(&policy), &high_conv).outcome,
            PermissionOutcome::Allow
        );

        let sell_ord = sample_order("AAPL", OrderSide::Sell, OrderType::Limit);
        let big_exit = OrderPermissionInput {
            order: &sell_ord,
            notional_usd: fd("20000"),
            equity_pct: fd("0.20"),
            side_kind: PermissionSide::Sell,
            risk_effect: PermissionRiskEffect::RiskReducing,
            ..high_conv
        };
        assert_eq!(
            evaluate_permission(Some(&policy), &big_exit).outcome,
            PermissionOutcome::Allow
        );
    }

    #[test]
    fn turbo_mode_limited_scope_velocity_expiry_auto_demote_and_deny_override() {
        let now = Utc::now();
        let future_lease = (now + ChronoDuration::hours(24)).to_rfc3339();
        let past_lease = (now - ChronoDuration::minutes(5)).to_rfc3339();

        let mut policy = PermissionPolicyConfig {
            restricted_symbols: vec!["GME".into()],
            turbo_mode: TurboModeConfig {
                mode: TurboModeKind::Limited,
                confirm_full_turbo: false,
                execution_mode: PermissionAction::AgentDecides,
                expires_at_utc: Some(future_lease),
                scope: TurboScopeMatcher {
                    asset_classes: vec![AssetType::Equity],
                    order_types: vec![PermissionOrderType::Limit],
                    sectors: vec!["Information Technology".into()],
                    market_sessions: vec![MarketSession::Regular],
                    ..TurboScopeMatcher::default()
                },
                max_order_notional_usd: Some(fd("2500")),
                max_order_equity_pct: Some(fd("0.05")),
                max_daily_notional_usd: Some(fd("5000")),
                auto_demote_on: AutoDemoteTriggers {
                    auto_demote_drawdown_pct: Some(fd("0.025")),
                    auto_demote_vix_threshold: Some(fd("30")),
                    ..AutoDemoteTriggers::default()
                },
                ..TurboModeConfig::default()
            },
            ..PermissionPolicyConfig::default()
        };

        let ord = sample_order("NVDA", OrderSide::Buy, OrderType::Limit);
        let in_scope = OrderPermissionInput {
            broker_env: ExecutionEnv::Live,
            order: &ord,
            notional_usd: fd("2000"),
            equity_pct: fd("0.02"),
            side_kind: PermissionSide::Buy,
            risk_effect: PermissionRiskEffect::RiskIncreasing,
            order_type_tags: vec![PermissionOrderType::Limit],
            sector: Some("Information Technology".into()),
            industry: Some("Semiconductors".into()),
            market_session: MarketSession::Regular,
            conviction: Some(82),
            dexter_passed: true,
            dexter_checked_count: 2,
            runtime: RuntimePermissionContext {
                now_utc: now,
                equity_nav: fd("100000"),
                live_4lock_confirmed: true,
                ..RuntimePermissionContext::default()
            },
        };

        // 1. In-scope under cap -> auto-executes!
        let v_ok = evaluate_permission(Some(&policy), &in_scope);
        assert_eq!(v_ok.outcome, PermissionOutcome::Allow);
        assert_eq!(v_ok.effective_turbo_mode, TurboModeKind::Limited);

        // 2. Out-of-scope sector -> escalates to HUMAN_REVIEW (non-adaptable)
        let out_sec = OrderPermissionInput {
            sector: Some("Energy".into()),
            ..in_scope.clone()
        };
        let v_sec = evaluate_permission(Some(&policy), &out_sec);
        assert_eq!(v_sec.outcome, PermissionOutcome::HumanReview);
        assert_eq!(
            v_sec.feedback.as_ref().map(|f| f.reason_code.as_str()),
            Some("TURBO_SCOPE_MISMATCH")
        );

        // 3. Out-of-scope order type (MARKET when only LIMIT allowed) -> HUMAN_REVIEW & adaptable!
        let mkt_ord = sample_order("NVDA", OrderSide::Buy, OrderType::Market);
        let mkt_in = OrderPermissionInput {
            order: &mkt_ord,
            order_type_tags: vec![PermissionOrderType::Market],
            ..in_scope.clone()
        };
        let v_mkt = evaluate_permission(Some(&policy), &mkt_in);
        assert_eq!(v_mkt.outcome, PermissionOutcome::HumanReview);
        assert!(v_mkt.feedback.as_ref().is_some_and(|f| f.can_adapt));

        // 4. Anti-smurfing: second $2,000 order on NVDA same day when cap is $2,500 -> CUMULATIVE_SYMBOL_CAP_EXCEEDED!
        let mut smurf = in_scope.clone();
        smurf.runtime.rolling_24h = RollingWindowSnapshot {
            total_notional_usd: fd("2000"),
            symbol_notional_usd: fd("2000"),
            order_count: 1,
        };
        let v_smurf = evaluate_permission(Some(&policy), &smurf);
        assert_eq!(v_smurf.outcome, PermissionOutcome::HumanReview);
        let fb_smurf = v_smurf.feedback.expect("smurf feedback");
        assert_eq!(fb_smurf.reason_code, "CUMULATIVE_SYMBOL_CAP_EXCEEDED");
        assert_eq!(fb_smurf.allowed_bounds.remaining_symbol_notional_usd, Some(fd("500")));

        // 5. Explicit DENY (`restricted_symbols`) ALWAYS overrides LIMITED Turbo!
        let gme_ord = sample_order("GME", OrderSide::Buy, OrderType::Limit);
        let gme_in = OrderPermissionInput {
            order: &gme_ord,
            ..in_scope.clone()
        };
        assert_eq!(
            evaluate_permission(Some(&policy), &gme_in).outcome,
            PermissionOutcome::Deny
        );

        // 6. Auto-demote on intraday drawdown -2.6% >= 2.5% -> HUMAN_REVIEW (`TURBO_AUTO_DEMOTED`)
        let mut dd_in = in_scope.clone();
        dd_in.runtime.intraday_drawdown_pct = fd("-0.026");
        let v_dd = evaluate_permission(Some(&policy), &dd_in);
        assert_eq!(v_dd.outcome, PermissionOutcome::HumanReview);
        assert!(v_dd.turbo_demoted);
        assert_eq!(v_dd.effective_turbo_mode, TurboModeKind::Off);

        // 7. Expired Turbo lease -> auto-reverts to HUMAN_REVIEW (`TURBO_LEASE_EXPIRED`)
        policy.turbo_mode.expires_at_utc = Some(past_lease);
        let v_exp = evaluate_permission(Some(&policy), &in_scope);
        assert_eq!(v_exp.outcome, PermissionOutcome::HumanReview);
        assert!(v_exp.turbo_demoted);
        assert_eq!(
            v_exp.feedback.as_ref().map(|f| f.reason_code.as_str()),
            Some("TURBO_LEASE_EXPIRED")
        );
    }

    #[test]
    fn turbo_mode_full_requires_confirmation_and_still_enforces_deny_grounding_and_demote() {
        let mut policy = PermissionPolicyConfig {
            restricted_symbols: vec!["AMC".into()],
            turbo_mode: TurboModeConfig {
                mode: TurboModeKind::Full,
                confirm_full_turbo: false, // Missing confirmation!
                execution_mode: PermissionAction::AgentDecides,
                auto_demote_on: AutoDemoteTriggers {
                    auto_demote_drawdown_pct: Some(fd("0.03")),
                    ..AutoDemoteTriggers::default()
                },
                ..TurboModeConfig::default()
            },
            ..PermissionPolicyConfig::default()
        };
        // Config validation MUST fail closed without `confirm_full_turbo: true`
        assert!(policy.validate().is_err());

        let ord = sample_order("AAPL", OrderSide::Buy, OrderType::Limit);
        let base = OrderPermissionInput {
            broker_env: ExecutionEnv::Live,
            order: &ord,
            notional_usd: fd("10000"),
            equity_pct: fd("0.10"),
            side_kind: PermissionSide::Buy,
            risk_effect: PermissionRiskEffect::RiskIncreasing,
            order_type_tags: vec![PermissionOrderType::Limit],
            sector: Some("Technology".into()),
            industry: Some("Consumer Electronics".into()),
            market_session: MarketSession::Regular,
            conviction: Some(85),
            dexter_passed: true,
            dexter_checked_count: 2,
            runtime: base_runtime(),
        };

        // Even at evaluation, unconfirmed FULL turbo fails closed to HUMAN_REVIEW
        assert_eq!(
            evaluate_permission(Some(&policy), &base).outcome,
            PermissionOutcome::HumanReview
        );

        // Confirm FULL turbo -> validates & auto-executes across scope
        policy.turbo_mode.confirm_full_turbo = true;
        assert!(policy.validate().is_ok());
        assert_eq!(
            evaluate_permission(Some(&policy), &base).outcome,
            PermissionOutcome::Allow
        );

        // Still fails closed on explicit DENY
        let amc = sample_order("AMC", OrderSide::Buy, OrderType::Limit);
        let amc_in = OrderPermissionInput {
            order: &amc,
            ..base.clone()
        };
        assert_eq!(
            evaluate_permission(Some(&policy), &amc_in).outcome,
            PermissionOutcome::Deny
        );

        // Still fails closed on Dexter grounding failure
        let bad_dexter = OrderPermissionInput {
            dexter_passed: false,
            ..base.clone()
        };
        assert_eq!(
            evaluate_permission(Some(&policy), &bad_dexter).outcome,
            PermissionOutcome::HumanReview
        );

        // Still auto-demotes on intraday drawdown breach
        let mut dd = base;
        dd.runtime.intraday_drawdown_pct = fd("-0.035");
        let v_dd = evaluate_permission(Some(&policy), &dd);
        assert_eq!(v_dd.outcome, PermissionOutcome::HumanReview);
        assert!(v_dd.turbo_demoted);
    }

    #[test]
    fn crims_passive_breach_move_closer_and_asymmetric_policy_diff() {
        let policy = PermissionPolicyConfig {
            default_action: Some(PermissionAction::AlwaysAllow),
            risk_reducing_policy: RiskReducingPolicy {
                auto_allow_protective_exits: true,
                allow_during_kill_switch: true,
            },
            concentration_caps: ConcentrationCaps {
                max_single_name_pct: Some(fd("0.10")),
                allow_passive_breach_risk_reducing: true,
                on_breach: PermissionAction::HumanReview,
                ..ConcentrationCaps::default()
            },
            rules: vec![PermissionRule {
                id: "allow-equities".into(),
                action: PermissionAction::AlwaysAllow,
                asset_classes: vec![AssetType::Equity],
                ..PermissionRule::default()
            }],
            ..PermissionPolicyConfig::default()
        };

        // Already at 12% ($12,000 of $100,000) passive breach on AAPL
        let mut rt = base_runtime();
        rt.current_symbol_position_usd = fd("12000");

        // Risk-reducing partial sell (trim $2,000) passes cleanly!
        let trim = sample_order("AAPL", OrderSide::Sell, OrderType::Limit);
        let trim_in = OrderPermissionInput {
            broker_env: ExecutionEnv::Live,
            order: &trim,
            notional_usd: fd("2000"),
            equity_pct: fd("0.02"),
            side_kind: PermissionSide::Sell,
            risk_effect: PermissionRiskEffect::RiskReducing,
            order_type_tags: vec![PermissionOrderType::Limit],
            sector: Some("Technology".into()),
            industry: None,
            market_session: MarketSession::Regular,
            conviction: Some(80),
            dexter_passed: true,
            dexter_checked_count: 2,
            runtime: rt.clone(),
        };
        assert_eq!(
            evaluate_permission(Some(&policy), &trim_in).outcome,
            PermissionOutcome::Allow
        );

        // Risk-increasing buy escalates to HUMAN_REVIEW!
        let add = sample_order("AAPL", OrderSide::Buy, OrderType::Limit);
        let add_in = OrderPermissionInput {
            order: &add,
            side_kind: PermissionSide::Buy,
            risk_effect: PermissionRiskEffect::RiskIncreasing,
            runtime: rt,
            ..trim_in
        };
        assert_eq!(
            evaluate_permission(Some(&policy), &add_in).outcome,
            PermissionOutcome::HumanReview
        );

        // Sign-flipping sell (sell 15 shares when holding 10) is classified RISK_INCREASING!
        let mut flip = sample_order("AAPL", OrderSide::Sell, OrderType::Limit);
        flip.quantity = fd("15");
        let (_, eff) = classify_order_side_and_risk_effect(&flip, fd("10"));
        assert_eq!(eff, PermissionRiskEffect::RiskIncreasing);

        // Asymmetric policy diff: tightening vs loosening
        let mut tighter = policy.clone();
        tighter.restricted_symbols.push("TSLA".into());
        assert_eq!(classify_policy_diff(&policy, &tighter).kind, PolicyDiffKind::Tightened);

        let mut looser = policy.clone();
        looser.concentration_caps.max_single_name_pct = Some(fd("0.20"));
        assert_eq!(classify_policy_diff(&policy, &looser).kind, PolicyDiffKind::Loosened);
    }

    #[test]
    fn sliding_velocity_ledger_persists_with_0600_and_stops_midnight_reset_gaming() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("velocity.json");
        let ledger = VelocityLedger::new(&path);
        let now = Utc::now();

        // Entry 2 hours ago (even if across UTC midnight) still counts in 24h rolling window!
        ledger
            .record_entry(
                VelocityEntry {
                    timestamp_utc: (now - ChronoDuration::hours(2)).to_rfc3339(),
                    agent_id: "agent-1".into(),
                    execution_env: ExecutionEnv::Live,
                    symbol: "NVDA".into(),
                    notional_usd: fd("2000"),
                    risk_effect: PermissionRiskEffect::RiskIncreasing,
                    client_order_id: "qv-1".into(),
                },
                now,
            )
            .unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        let entries = ledger.load_entries().unwrap();
        let snap_24h = compute_sliding_window_totals(
            &entries,
            &[],
            &BTreeMap::new(),
            FixedDecimal::ZERO,
            "agent-1",
            ExecutionEnv::Live,
            "NVDA",
            86_400,
            now,
        );
        assert_eq!(snap_24h.symbol_notional_usd, fd("2000"));
        assert_eq!(snap_24h.order_count, 1);

        let snap_1h = compute_sliding_window_totals(
            &entries,
            &[],
            &BTreeMap::new(),
            FixedDecimal::ZERO,
            "agent-1",
            ExecutionEnv::Live,
            "NVDA",
            3_600,
            now,
        );
        assert_eq!(snap_1h.symbol_notional_usd, FixedDecimal::ZERO);
    }

    #[test]
    fn p1_1_limited_turbo_validation_and_full_turbo_caps_and_escalation_lattice() {
        let now = Utc::now();

        // 1. LIMITED with empty scope MUST fail validate() AND fail closed at runtime
        let mut empty_scope = PermissionPolicyConfig {
            turbo_mode: TurboModeConfig {
                mode: TurboModeKind::Limited,
                max_order_notional_usd: Some(fd("2500")),
                ..TurboModeConfig::default()
            },
            ..PermissionPolicyConfig::default()
        };
        assert!(empty_scope.validate().is_err());
        // exclude_symbols alone is NOT a positive scope matcher!
        empty_scope.turbo_mode.scope.exclude_symbols = vec!["GME".into()];
        assert!(empty_scope.validate().is_err());

        // 2. LIMITED with scope but missing both per-order cap and daily cap MUST fail validate()
        let no_caps = PermissionPolicyConfig {
            turbo_mode: TurboModeConfig {
                mode: TurboModeKind::Limited,
                scope: TurboScopeMatcher {
                    order_types: vec![PermissionOrderType::Limit],
                    ..TurboScopeMatcher::default()
                },
                ..TurboModeConfig::default()
            },
            ..PermissionPolicyConfig::default()
        };
        assert!(no_caps.validate().is_err());

        // Valid with scope + per-order cap (or daily cap)
        let mut with_order_cap = no_caps.clone();
        with_order_cap.turbo_mode.max_order_notional_usd = Some(fd("2500"));
        assert!(with_order_cap.validate().is_ok());
        let mut with_daily_cap = no_caps.clone();
        with_daily_cap.turbo_mode.max_daily_notional_usd = Some(fd("5000"));
        assert!(with_daily_cap.validate().is_ok());

        // Unvalidated LIMITED policy in memory still fails closed at runtime!
        let nvda_buy = sample_order("NVDA", OrderSide::Buy, OrderType::Limit);
        let mut rt = base_runtime();
        rt.now_utc = now;
        rt.live_4lock_confirmed = true;
        let base_in = OrderPermissionInput {
            broker_env: ExecutionEnv::Live,
            order: &nvda_buy,
            notional_usd: fd("1000"),
            equity_pct: fd("0.01"),
            side_kind: PermissionSide::Buy,
            risk_effect: PermissionRiskEffect::RiskIncreasing,
            order_type_tags: vec![PermissionOrderType::Limit],
            sector: Some("Technology".into()),
            industry: Some("Semiconductors".into()),
            market_session: MarketSession::Regular,
            conviction: Some(90),
            dexter_passed: true,
            dexter_checked_count: 1,
            runtime: rt.clone(),
        };
        assert_eq!(
            evaluate_permission(Some(&empty_scope), &base_in).outcome,
            PermissionOutcome::HumanReview
        );
        assert_eq!(
            evaluate_permission(Some(&no_caps), &base_in).outcome,
            PermissionOutcome::HumanReview
        );

        // 3. FULL Turbo MUST enforce configured max_* caps (never silently ignore them!)
        let mut full_capped = PermissionPolicyConfig {
            turbo_mode: TurboModeConfig {
                mode: TurboModeKind::Full,
                confirm_full_turbo: true,
                execution_mode: PermissionAction::AlwaysAllow,
                max_order_notional_usd: Some(fd("1500")),
                max_daily_notional_usd: Some(fd("2000")),
                max_daily_auto_orders: Some(2),
                ..TurboModeConfig::default()
            },
            ..PermissionPolicyConfig::default()
        };
        assert!(full_capped.validate().is_ok());
        assert_eq!(
            evaluate_permission(Some(&full_capped), &base_in).outcome,
            PermissionOutcome::Allow
        );
        // Order notional $1,800 > max_order_notional_usd $1,500 -> escalates to HUMAN_REVIEW!
        let over_order_in = OrderPermissionInput {
            notional_usd: fd("1800"),
            ..base_in.clone()
        };
        assert_eq!(
            evaluate_permission(Some(&full_capped), &over_order_in).outcome,
            PermissionOutcome::HumanReview
        );
        // Cumulative 24h notional ($1,200 + $1,000 = $2,200 > $2,000 daily cap) -> HUMAN_REVIEW!
        let mut rt_vel = rt.clone();
        rt_vel.rolling_24h = RollingWindowSnapshot {
            total_notional_usd: fd("1200"),
            symbol_notional_usd: fd("400"),
            order_count: 1,
        };
        let over_daily_in = OrderPermissionInput {
            runtime: rt_vel.clone(),
            ..base_in.clone()
        };
        assert_eq!(
            evaluate_permission(Some(&full_capped), &over_daily_in).outcome,
            PermissionOutcome::HumanReview
        );
        // Daily order count cap (2 >= 2) -> HUMAN_REVIEW!
        full_capped.turbo_mode.max_daily_notional_usd = Some(fd("10000"));
        let mut rt_cnt = rt.clone();
        rt_cnt.rolling_24h.order_count = 2;
        let over_cnt_in = OrderPermissionInput {
            runtime: rt_cnt,
            ..base_in.clone()
        };
        assert_eq!(
            evaluate_permission(Some(&full_capped), &over_cnt_in).outcome,
            PermissionOutcome::HumanReview
        );

        // 4. Escalation-only knobs reject AlwaysAllow/AgentDecides in validate() AND never skip
        //    DEFAULT_LIVE_FAIL_CLOSED even if constructed directly in memory!
        let mut pol_conc = PermissionPolicyConfig::default();
        pol_conc.concentration_caps.max_single_name_pct = Some(fd("0.05"));
        pol_conc.concentration_caps.on_breach = PermissionAction::AlwaysAllow;
        assert!(pol_conc.validate().is_err());
        let conc_breach = OrderPermissionInput {
            notional_usd: fd("10000"),
            ..base_in.clone()
        };
        assert_eq!(
            evaluate_permission(Some(&pol_conc), &conc_breach).outcome,
            PermissionOutcome::HumanReview
        );

        let mut pol_meta = PermissionPolicyConfig::default();
        pol_meta.governance.unknown_metadata_action = PermissionAction::AlwaysAllow;
        assert!(pol_meta.validate().is_err());
        pol_meta.concentration_caps.max_sector_pct = Some(fd("0.30"));
        let no_sec = OrderPermissionInput {
            sector: None,
            ..base_in.clone()
        };
        assert_eq!(
            evaluate_permission(Some(&pol_meta), &no_sec).outcome,
            PermissionOutcome::HumanReview
        );

        let mut pol_reg = PermissionPolicyConfig::default();
        pol_reg.regime_adjustments.push(RegimeAutonomyAdjustment {
            phase: Some(MarketCyclePhase::BearTrend),
            min_vix: None,
            notional_scale: FixedDecimal::ONE,
            conviction_bump: 0,
            risk_increasing_floor: Some(PermissionAction::AlwaysAllow),
            demote_turbo: false,
        });
        assert!(pol_reg.validate().is_err());
        let mut rt_bear = rt.clone();
        rt_bear.market_regime = Some(MarketCyclePhase::BearTrend);
        let bear_in = OrderPermissionInput {
            runtime: rt_bear,
            ..base_in.clone()
        };
        assert_eq!(
            evaluate_permission(Some(&pol_reg), &bear_in).outcome,
            PermissionOutcome::HumanReview
        );

        let mut pol_dd = PermissionPolicyConfig::default();
        pol_dd.drawdown_ladder.push(DrawdownAutonomyTier {
            min_intraday_drawdown_pct: fd("0.01"),
            min_consecutive_losses: None,
            notional_scale: FixedDecimal::ONE,
            conviction_bump: 0,
            demote_turbo: false,
            risk_increasing_floor: Some(PermissionAction::AgentDecides),
        });
        assert!(pol_dd.validate().is_err());
        let mut rt_dd = rt;
        rt_dd.intraday_drawdown_pct = fd("-0.02");
        let dd_in = OrderPermissionInput {
            runtime: rt_dd,
            ..base_in
        };
        assert_eq!(
            evaluate_permission(Some(&pol_dd), &dd_in).outcome,
            PermissionOutcome::HumanReview
        );
    }

    #[test]
    fn p1_3_pro_forma_book_nets_working_orders_and_intra_batch_sells() {
        let positions = vec![crate::risk::PositionSnapshot {
            symbol: "NVDA".into(),
            asset_type: AssetType::Equity,
            quantity: fd("10"),
            avg_cost: fd("100"),
            mark_price: fd("125"),
            market_value: fd("1250"),
            unrealized_pnl: fd("250"),
            option_type: None,
            strike: None,
            expiration: None,
        }];
        let working = vec![
            OpenOrder {
                broker_order_ref: "foreign-sell".into(),
                client_order_id: "manual-1".into(),
                symbol: "NVDA".into(),
                asset_type: AssetType::Equity,
                side: OrderSide::Sell,
                order_type: OrderType::Limit,
                quantity: fd("4"),
                filled_quantity: FixedDecimal::ZERO,
                remaining_quantity: fd("4"),
                notional: None,
                limit_price: Some(fd("130")),
                stop_price: None,
                status: "new".into(),
                order_class: None,
                time_in_force: None,
                submitted_at_utc: None,
                parent_order_id: None,
            },
            OpenOrder {
                broker_order_ref: "agent-sell".into(),
                client_order_id: "qv-12345678-open1".into(),
                symbol: "NVDA".into(),
                asset_type: AssetType::Equity,
                side: OrderSide::Sell,
                order_type: OrderType::Limit,
                quantity: fd("6"),
                filled_quantity: FixedDecimal::ZERO,
                remaining_quantity: fd("6"),
                notional: None,
                limit_price: Some(fd("130")),
                stop_price: None,
                status: "new".into(),
                order_class: None,
                time_in_force: None,
                submitted_at_utc: None,
                parent_order_id: None,
            },
        ];

        // Engine book excludes agent-owned open orders (replaced by reconciliation): 10 - 4 = 6 left
        let mut engine_book = ProFormaBook::new(&positions, &working, Some("qv-12345678-"));
        let mut sell_6 = sample_order("NVDA", OrderSide::Sell, OrderType::Limit);
        sell_6.quantity = fd("6");
        assert_eq!(
            engine_book.classify(&sell_6),
            (PermissionSide::Sell, PermissionRiskEffect::RiskReducing)
        );
        engine_book.commit(&sell_6);
        let mut sell_1 = sample_order("NVDA", OrderSide::Sell, OrderType::Limit);
        sell_1.quantity = fd("1");
        assert_eq!(
            engine_book.classify(&sell_1),
            (PermissionSide::Short, PermissionRiskEffect::RiskIncreasing)
        );

        // Approval book includes ALL working orders (never cancels): 10 - 4 - 6 = 0 left
        let appr_book = ProFormaBook::new(&positions, &working, None);
        assert_eq!(
            appr_book.classify(&sell_1),
            (PermissionSide::Short, PermissionRiskEffect::RiskIncreasing)
        );
    }

    #[test]
    fn p0_2_p1_5_velocity_ledger_corrupt_fails_closed_and_concurrent_writes_are_lossless() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vel.json");
        std::fs::write(&path, "{ corrupt json").unwrap();
        let ledger = VelocityLedger::new(&path);
        assert_eq!(ledger.load_entries().unwrap_err().kind(), std::io::ErrorKind::InvalidData);

        std::fs::remove_file(&path).unwrap();
        let now = Utc::now();
        std::thread::scope(|s| {
            for t in 0..8usize {
                let l = VelocityLedger::new(&path);
                s.spawn(move || {
                    l.record_entry(
                        VelocityEntry {
                            timestamp_utc: now.to_rfc3339(),
                            agent_id: "ag".into(),
                            execution_env: ExecutionEnv::Live,
                            symbol: "NVDA".into(),
                            notional_usd: fd("100"),
                            risk_effect: PermissionRiskEffect::RiskIncreasing,
                            client_order_id: format!("coid-{t}"),
                        },
                        now,
                    )
                    .unwrap();
                });
            }
        });
        let entries = ledger.load_entries().unwrap();
        assert_eq!(entries.len(), 8, "concurrent locked writes must never lose an entry");
        assert!(ledger.remove_entry("coid-3").unwrap());
        assert_eq!(ledger.load_entries().unwrap().len(), 7);
    }

    #[test]
    fn us_23_5_24_5_and_legacy_16h_market_session_calendar_parity() {
        let ts = |s: &str| DateTime::parse_from_rfc3339(s).unwrap().with_timezone(&Utc);

        // Critical regression: Sunday 21:41 ET (2026-12-07T02:41:50Z) -> Overnight in 23_5 & 24_5_ats, Closed in legacy_16h
        let sun_2141_et = ts("2026-12-07T02:41:50Z");
        let s_23_5 = infer_us_market_session_with_mode(sun_2141_et, None, ScheduleMode::Hours23_5);
        assert_eq!(s_23_5, MarketSession::Overnight);
        assert!(s_23_5.can_trade_equities());
        assert!(!s_23_5.can_trade_options());
        assert!(s_23_5.is_extended_hours());
        assert_eq!(infer_us_market_session(sun_2141_et, None), MarketSession::Overnight);
        assert_eq!(
            infer_us_market_session_with_mode(sun_2141_et, None, ScheduleMode::Ats24_5),
            MarketSession::Overnight
        );
        assert_eq!(
            infer_us_market_session_with_mode(sun_2141_et, None, ScheduleMode::Legacy16h),
            MarketSession::Closed
        );

        // Sunday 20:30 ET (2026-12-07T01:30:00Z): Closed in 23_5 (opens 21:00 ET), Overnight in 24_5_ats (opens 20:00 ET)
        let sun_2030_et = ts("2026-12-07T01:30:00Z");
        assert_eq!(
            infer_us_market_session_with_mode(sun_2030_et, None, ScheduleMode::Hours23_5),
            MarketSession::Closed
        );
        assert_eq!(
            infer_us_market_session_with_mode(sun_2030_et, None, ScheduleMode::Ats24_5),
            MarketSession::Overnight
        );

        // Monday Dec 7, 2026 (EST = UTC-5) full cycle:
        // 02:30 ET -> Overnight
        assert_eq!(
            infer_us_market_session(ts("2026-12-07T07:30:00Z"), None),
            MarketSession::Overnight
        );
        // 07:30 ET -> PreMarket
        let pre = infer_us_market_session(ts("2026-12-07T12:30:00Z"), None);
        assert_eq!(pre, MarketSession::PreMarket);
        assert!(pre.can_trade_equities() && !pre.can_trade_options() && pre.is_extended_hours());
        // 11:00 ET -> Regular
        let reg = infer_us_market_session(ts("2026-12-07T16:00:00Z"), None);
        assert_eq!(reg, MarketSession::Regular);
        assert!(reg.can_trade_equities() && reg.can_trade_options() && !reg.is_extended_hours());
        // 18:00 ET -> AfterHours
        let ah = infer_us_market_session(ts("2026-12-07T23:00:00Z"), None);
        assert_eq!(ah, MarketSession::AfterHours);
        assert!(ah.can_trade_equities() && !ah.can_trade_options() && ah.is_extended_hours());
        // 20:30 ET -> MaintenanceBreak in 23_5, Overnight in 24_5_ats, Closed in legacy_16h
        let mon_2030_et = ts("2026-12-08T01:30:00Z");
        let mb = infer_us_market_session_with_mode(mon_2030_et, None, ScheduleMode::Hours23_5);
        assert_eq!(mb, MarketSession::MaintenanceBreak);
        assert!(!mb.can_trade_equities() && !mb.can_trade_options() && !mb.is_extended_hours());
        assert_eq!(
            infer_us_market_session_with_mode(mon_2030_et, None, ScheduleMode::Ats24_5),
            MarketSession::Overnight
        );
        assert_eq!(
            infer_us_market_session_with_mode(mon_2030_et, None, ScheduleMode::Legacy16h),
            MarketSession::Closed
        );
        // 21:05 ET -> Overnight
        assert_eq!(
            infer_us_market_session(ts("2026-12-08T02:05:00Z"), None),
            MarketSession::Overnight
        );

        // Friday Dec 11, 2026 20:30 ET -> Closed (weekend begins; no maintenance break or overnight)
        assert_eq!(
            infer_us_market_session(ts("2026-12-12T01:30:00Z"), None),
            MarketSession::Closed
        );
        // Saturday Dec 12, 2026 12:00 ET -> Closed
        assert_eq!(
            infer_us_market_session(ts("2026-12-12T17:00:00Z"), None),
            MarketSession::Closed
        );

        // NYSE Full-Day Holiday: Good Friday 2026-04-03 (11:00 EDT = 15:00Z) -> Closed
        assert!(!is_xnys_trading_day(NaiveDate::from_ymd_opt(2026, 4, 3).unwrap()));
        assert_eq!(
            infer_us_market_session(ts("2026-04-03T15:00:00Z"), None),
            MarketSession::Closed
        );
        // NYSE Ad-Hoc Holiday: Jimmy Carter 2025-01-09 -> Closed
        assert!(!is_xnys_trading_day(NaiveDate::from_ymd_opt(2025, 1, 9).unwrap()));
        // Sunday night before MLK Monday 2026-01-19 -> Closed (tomorrow is NOT a trading day!)
        assert!(!is_xnys_trading_day(NaiveDate::from_ymd_opt(2026, 1, 19).unwrap()));
        assert_eq!(
            infer_us_market_session(ts("2026-01-19T02:30:00Z"), None), // Sun 21:30 EST
            MarketSession::Closed
        );
        // MLK Monday night 21:30 EST (2026-01-20T02:30:00Z) -> Overnight (Tuesday IS a trading day!)
        assert_eq!(
            infer_us_market_session(ts("2026-01-20T02:30:00Z"), None),
            MarketSession::Overnight
        );

        // NYSE Half-Day Early Close: Christmas Eve Thu 2026-12-24 (13:00 ET regular close, 17:00 ET AH close)
        // Next day 2026-12-25 is Christmas -> Closed after 17:00 ET
        assert_eq!(
            xnys_early_close_time_et(NaiveDate::from_ymd_opt(2026, 12, 24).unwrap()),
            Some(t_hm(13, 0))
        );
        // 13:30 ET on Dec 24, 2026 -> AfterHours (NOT Regular!)
        assert_eq!(
            infer_us_market_session(ts("2026-12-24T18:30:00Z"), None),
            MarketSession::AfterHours
        );
        // 17:30 ET on Dec 24, 2026 -> Closed (tomorrow is Christmas)
        assert_eq!(
            infer_us_market_session(ts("2026-12-24T22:30:00Z"), None),
            MarketSession::Closed
        );

        // Half-Day followed by a trading day: July 3, 2024 (Wed early close -> Thu July 4 holiday),
        // vs Dec 24, 2024 (Tue early close -> Wed Dec 25 holiday). For half-day followed by trading day,
        // verify July 3, 2029 (Tue early close; Wed Jul 4 holiday) vs ad-hoc early close 1997-12-26 (Fri).
        // Also verify MarketClock.session_phase takes authoritative precedence!
        let override_clock = MarketClock::from_session(
            "2026-12-07T02:41:50Z".into(),
            MarketSession::MaintenanceBreak,
            ScheduleMode::Hours23_5,
            String::new(),
            String::new(),
        );
        assert_eq!(
            infer_us_market_session(sun_2141_et, Some(&override_clock)),
            MarketSession::MaintenanceBreak
        );

        // DST Spring-Forward (Sun 2026-03-08: EDT = UTC-4 -> 21:00 EDT == 2026-03-09T01:00:00Z)
        assert_eq!(
            infer_us_market_session_with_mode(
                ts("2026-03-09T00:59:00Z"),
                None,
                ScheduleMode::Hours23_5
            ),
            MarketSession::Closed
        );
        assert_eq!(
            infer_us_market_session_with_mode(
                ts("2026-03-09T01:00:00Z"),
                None,
                ScheduleMode::Hours23_5
            ),
            MarketSession::Overnight
        );
        // DST Fall-Back (Sun 2026-11-01: EST = UTC-5 -> 21:00 EST == 2026-11-02T02:00:00Z)
        assert_eq!(
            infer_us_market_session_with_mode(
                ts("2026-11-02T01:59:00Z"),
                None,
                ScheduleMode::Hours23_5
            ),
            MarketSession::Closed
        );
        assert_eq!(
            infer_us_market_session_with_mode(
                ts("2026-11-02T02:00:00Z"),
                None,
                ScheduleMode::Hours23_5
            ),
            MarketSession::Overnight
        );

        // Strictest-wins ScheduleMode clamping: Legacy16h MUST clamp gateway's 23_5 Overnight -> Closed
        let gw_overnight_23_5 = MarketClock::from_session(
            "2026-12-07T02:41:50Z".into(),
            MarketSession::Overnight,
            ScheduleMode::Hours23_5,
            String::new(),
            String::new(),
        );
        assert_eq!(
            resolve_effective_schedule_mode(ScheduleMode::Legacy16h, Some(&gw_overnight_23_5)),
            ScheduleMode::Legacy16h
        );
        assert_eq!(
            infer_us_market_session_with_mode(
                sun_2141_et,
                Some(&gw_overnight_23_5),
                ScheduleMode::Legacy16h
            ),
            MarketSession::Closed
        );
        // Hours23_5 MUST clamp a 24_5_ats gateway reporting Overnight during Mon 20:30 ET break -> MaintenanceBreak
        let gw_ats_mon_2030 = MarketClock::from_session(
            "2026-12-08T01:30:00Z".into(),
            MarketSession::Overnight,
            ScheduleMode::Ats24_5,
            String::new(),
            String::new(),
        );
        assert_eq!(
            resolve_effective_schedule_mode(ScheduleMode::Hours23_5, Some(&gw_ats_mon_2030)),
            ScheduleMode::Hours23_5
        );
        assert_eq!(
            infer_us_market_session_with_mode(
                mon_2030_et,
                Some(&gw_ats_mon_2030),
                ScheduleMode::Hours23_5
            ),
            MarketSession::MaintenanceBreak
        );
        // Hours23_5 MUST clamp a 24_5_ats gateway reporting Overnight at Sun 20:30 ET -> Closed
        let gw_ats_sun_2030 = MarketClock::from_session(
            "2026-12-07T01:30:00Z".into(),
            MarketSession::Overnight,
            ScheduleMode::Ats24_5,
            String::new(),
            String::new(),
        );
        assert_eq!(
            infer_us_market_session_with_mode(
                sun_2030_et,
                Some(&gw_ats_sun_2030),
                ScheduleMode::Hours23_5
            ),
            MarketSession::Closed
        );
    }
}
