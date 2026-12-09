"use strict";

(() => {
  const UI_HEADER = { "X-Quant-Agent-UI": "1" };

  let currentState = null;
  let pendingLivePayload = null;
  let pendingApprovalRecord = null;
  let dirtyForms = false;

  const $ = (id) => document.getElementById(id);

  function showToast(message, isError) {
    const region = $("toast-region");
    if (!region) return;
    const item = document.createElement("div");
    item.className = isError ? "toast toast-err" : "toast toast-ok";
    item.textContent = message;
    region.replaceChildren(item);
    window.setTimeout(() => {
      if (item.parentNode === region) {
        region.removeChild(item);
      }
    }, 6000);
  }

  async function apiGet(path) {
    const resp = await fetch(path, {
      method: "GET",
      credentials: "same-origin",
      headers: { Accept: "application/json" },
    });
    const text = await resp.text();
    let body = null;
    try {
      body = text ? JSON.parse(text) : null;
    } catch {
      body = { error: text || `HTTP ${resp.status}` };
    }
    if (!resp.ok) {
      throw new Error((body && body.error) || `Request failed (${resp.status})`);
    }
    return body;
  }

  async function apiMutate(method, path, payload) {
    const headers = Object.assign({}, UI_HEADER, { Accept: "application/json" });
    const init = {
      method,
      credentials: "same-origin",
      headers,
    };
    if (payload !== undefined) {
      headers["Content-Type"] = "application/json";
      init.body = JSON.stringify(payload);
    }
    const resp = await fetch(path, init);
    const text = await resp.text();
    let body = null;
    try {
      body = text ? JSON.parse(text) : null;
    } catch {
      body = { error: text || `HTTP ${resp.status}` };
    }
    if (!resp.ok) {
      throw new Error((body && body.error) || `Request failed (${resp.status})`);
    }
    return body;
  }

  function fmtUsd(val) {
    if (typeof val !== "number" || !Number.isFinite(val)) return "—";
    const sign = val < 0 ? "-" : "";
    return `${sign}$${Math.abs(val).toLocaleString("en-US", {
      minimumFractionDigits: 2,
      maximumFractionDigits: 2,
    })}`;
  }

  function fmtSignedUsd(val) {
    if (typeof val !== "number" || !Number.isFinite(val)) return "—";
    const sign = val > 0 ? "+" : val < 0 ? "-" : "";
    return `${sign}$${Math.abs(val).toLocaleString("en-US", {
      minimumFractionDigits: 2,
      maximumFractionDigits: 2,
    })}`;
  }

  function fmtPct(val) {
    if (typeof val !== "number" || !Number.isFinite(val)) return "—";
    return `${val.toFixed(1)}%`;
  }

  function fmtNum(val, decimals) {
    if (typeof val !== "number" || !Number.isFinite(val)) return "—";
    return val.toLocaleString("en-US", {
      minimumFractionDigits: decimals,
      maximumFractionDigits: decimals,
    });
  }

  const LOCAL_TIME_FMT = (() => {
    if (typeof Intl === "undefined" || typeof Intl.DateTimeFormat !== "function") {
      return null;
    }
    try {
      return new Intl.DateTimeFormat(undefined, {
        calendar: "gregory",
        year: "numeric",
        month: "2-digit",
        day: "2-digit",
        hour: "2-digit",
        minute: "2-digit",
        hourCycle: "h23",
        timeZoneName: "short",
        numberingSystem: "latn",
      });
    } catch {
      return null;
    }
  })();

  function parseUtcTimestamp(iso) {
    if (!iso || typeof iso !== "string") return null;
    const trimmed = iso.trim();
    if (!trimmed) return null;
    let normalized = trimmed;
    if (/^\d{4}-\d{2}-\d{2} \d{2}:\d{2}/.test(normalized)) {
      normalized = normalized.replace(" ", "T");
    }
    if (/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?$/.test(normalized)) {
      normalized = `${normalized}Z`;
    }
    const date = new Date(normalized);
    return Number.isNaN(date.getTime()) ? null : date;
  }

  function fmtShortTime(iso) {
    if (!iso || typeof iso !== "string") return "—";
    const trimmed = iso.trim();
    if (!trimmed) return "—";
    const date = parseUtcTimestamp(trimmed);
    if (!date) return trimmed;
    if (LOCAL_TIME_FMT) {
      try {
        const parts = {};
        for (const p of LOCAL_TIME_FMT.formatToParts(date)) {
          parts[p.type] = p.value;
        }
        if (parts.year && parts.month && parts.day && parts.hour && parts.minute) {
          const yyyy = parts.year.padStart(4, "0");
          const mm = parts.month.padStart(2, "0");
          const dd = parts.day.padStart(2, "0");
          const hh = (parts.hour === "24" ? "00" : parts.hour).padStart(2, "0");
          const min = parts.minute.padStart(2, "0");
          const tz = parts.timeZoneName ? ` ${parts.timeZoneName}` : "";
          return `${yyyy}-${mm}-${dd} ${hh}:${min}${tz}`;
        }
      } catch {
        // Fall back to local Date getters below.
      }
    }
    const pad = (n) => String(n).padStart(2, "0");
    return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())} ${pad(
      date.getHours()
    )}:${pad(date.getMinutes())}`;
  }

  function fmtScheduleMode(raw) {
    const key = String(raw || "23_5").trim().toLowerCase();
    if (key === "23_5") return "Extended (23/5)";
    if (key === "24_5_ats") return "Continuous (24/5 ATS)";
    if (key === "legacy_16h") return "Extended (16h)";
    return key.replace(/_/g, " ");
  }

  function setTab(tabName, moveFocus) {
    const buttons = document.querySelectorAll(".tab-btn");
    const panels = document.querySelectorAll(".tab-panel");
    buttons.forEach((btn) => {
      const selected = btn.dataset.tab === tabName;
      btn.setAttribute("aria-selected", selected ? "true" : "false");
      btn.setAttribute("tabindex", selected ? "0" : "-1");
      if (selected && moveFocus) {
        btn.focus();
      }
    });
    panels.forEach((panel) => {
      const match = panel.id === `panel-${tabName}`;
      panel.classList.toggle("hidden", !match);
    });
  }

  function isSafeHttpUrl(raw) {
    if (!raw || typeof raw !== "string") return false;
    try {
      const u = new URL(raw);
      return u.protocol === "http:" || u.protocol === "https:";
    } catch {
      return false;
    }
  }

  function isSafeSignOutUrl(raw) {
    if (!raw || typeof raw !== "string") return false;
    const trimmed = raw.trim();
    if (!trimmed || trimmed.length > 2048 || /[\u0000-\u0020\u007f]/.test(trimmed)) return false;
    if (trimmed.startsWith("/")) {
      return !trimmed.startsWith("//") && !trimmed.includes("\\");
    }
    try {
      const u = new URL(trimmed);
      return u.protocol === "https:";
    } catch {
      return false;
    }
  }

  function makeCell(text, className) {
    const td = document.createElement("td");
    if (className) td.className = className;
    td.textContent = text;
    return td;
  }

  function renderHeader(state) {
    const envBadge = $("env-badge");
    const isLive = state.config.execution_env === "live";
    envBadge.textContent = isLive ? "LIVE REAL-MONEY" : "PAPER";
    envBadge.className = isLive ? "pill pill-live" : "pill pill-paper";

    const autonomyBadge = $("autonomy-badge");
    if (autonomyBadge) {
      const mode = String(state.autonomy_mode || "");
      if (mode === "FULL_AGENT_CONTROL") {
        autonomyBadge.textContent = "FULL AGENT CONTROL";
        autonomyBadge.className = "pill pill-live";
      } else if (mode === "LIMITED_TURBO") {
        autonomyBadge.textContent = "SCOPED TURBO";
        autonomyBadge.className = "pill pill-accent";
      } else if (mode === "PAPER_AUTONOMOUS") {
        autonomyBadge.textContent = "PAPER AUTO";
        autonomyBadge.className = "pill pill-paper";
      } else {
        autonomyBadge.textContent = "HUMAN REVIEW";
        autonomyBadge.className = "pill pill-warn";
      }
    }

    const statusBadge = $("status-badge");
    const rt = state.runtime || {};
    if (state.kill_switch_active) {
      statusBadge.textContent = "KILL SWITCH ACTIVE";
      statusBadge.className = "pill pill-danger";
    } else if (state.paused) {
      statusBadge.textContent = "PAUSED";
      statusBadge.className = "pill pill-warn";
    } else if (rt.state === "running_cycle") {
      statusBadge.textContent = "RUNNING CYCLE";
      statusBadge.className = "pill pill-accent";
    } else if (rt.state === "awaiting_credentials") {
      statusBadge.textContent = "AWAITING KEYS";
      statusBadge.className = "pill pill-warn";
    } else {
      statusBadge.textContent = "ACTIVE";
      statusBadge.className = "pill pill-ok";
    }

    const msBadge = $("market-session-badge");
    if (msBadge) {
      const ms = state.market_session || null;
      if (ms && ms.session_phase) {
        const phase = String(ms.session_phase).toLowerCase();
        const mode = fmtScheduleMode(ms.schedule_mode || (state.config && state.config.schedule_mode) || "23_5");
        if (phase === "regular") {
          msBadge.textContent = `REGULAR (${mode})`;
          msBadge.className = "pill pill-ok";
        } else if (phase === "pre_market" || phase === "after_hours" || phase === "overnight") {
          const pretty = phase === "pre_market" ? "PRE-MARKET" : phase === "after_hours" ? "AFTER-HOURS" : "OVERNIGHT";
          msBadge.textContent = `${pretty} (${mode})`;
          msBadge.className = ms.allow_extended_hours === false ? "pill pill-warn" : "pill pill-accent";
        } else if (phase === "maintenance_break") {
          msBadge.textContent = `MAINTENANCE BREAK (${mode})`;
          msBadge.className = "pill pill-warn";
        } else {
          msBadge.textContent = `MARKET CLOSED (${mode})`;
          msBadge.className = "pill pill-neutral";
        }
      } else {
        msBadge.textContent = "SESSION: —";
        msBadge.className = "pill pill-neutral";
      }
    }

    const pauseBtn = $("btn-pause-toggle");
    pauseBtn.textContent = state.paused ? "Resume Scheduler" : "Pause";

    const killBtn = $("btn-kill-toggle");
    killBtn.textContent = state.kill_switch_active ? "Clear Kill Switch" : "Engage Kill Switch";
    killBtn.className = state.kill_switch_active ? "btn btn-secondary" : "btn btn-danger";

    const signOutLink = $("btn-sign-out");
    if (signOutLink) {
      const signOutUrl = state.sign_out_url;
      if (isSafeSignOutUrl(signOutUrl)) {
        signOutLink.href = signOutUrl.trim();
        signOutLink.classList.remove("hidden");
      } else {
        signOutLink.removeAttribute("href");
        signOutLink.classList.add("hidden");
      }
    }

    const banner = $("setup-banner");
    const needsSetup =
      rt.state === "awaiting_credentials" ||
      !state.config.trade_gateway_url ||
      !hasSecret(state, "TRADE_GATEWAY_TOKEN");
    banner.classList.toggle("hidden", !needsSetup);
    if (needsSetup && rt.last_error) {
      $("setup-banner-text").textContent = rt.last_error;
    }

    const gwHealth = state.gateway_health || {};
    const gwPill = $("gateway-health-pill");
    const gwDetail = $("gateway-health-detail");
    const gwLink = $("gateway-console-link");
    if (gwPill && gwDetail) {
      if (gwHealth.reachable) {
        gwPill.textContent = "GATEWAY CONNECTED";
        gwPill.className = "pill pill-ok";
      } else if (gwHealth.configured) {
        gwPill.textContent = "GATEWAY UNREACHABLE";
        gwPill.className = "pill pill-warn";
      } else {
        gwPill.textContent = "GATEWAY NOT SET";
        gwPill.className = "pill pill-neutral";
      }
      gwDetail.textContent = gwHealth.summary || "";
    }
    if (gwLink) {
      const consoleUrl = gwHealth.console_url || (state.gateway_governance && state.gateway_governance.console_url);
      if (isSafeHttpUrl(consoleUrl)) {
        gwLink.href = consoleUrl;
        gwLink.classList.remove("hidden");
      } else {
        gwLink.removeAttribute("href");
        gwLink.classList.add("hidden");
      }
    }

    const snap = state.account_snapshot;
    const snapNote = snap && snap.as_of_utc ? ` • Snapshot: ${fmtShortTime(snap.as_of_utc)}` : "";
    $("footer-meta").textContent = `Agent: ${state.config.agent_id} • UI: ${state.ui_bind || "127.0.0.1:8787"}${snapNote}`;
  }

  function renderGatewayGovernance(state) {
    const gov = state.gateway_governance || {};
    const prefsEl = $("gw-prefs-summary");
    const alertsCountEl = $("gw-alerts-count");
    const alertsEmpty = $("gw-alerts-empty");
    const alertsTable = $("gw-alerts-table");
    const alertsTbody = $("gw-alerts-tbody");
    if (!prefsEl || !alertsCountEl || !alertsEmpty || !alertsTable || !alertsTbody) return;

    const prefs = gov.preferences;
    const alerts = gov.alerts || [];
    const approvals = (gov.approvals || []).filter((a) => String(a.status || "").toLowerCase() === "pending");
    alertsCountEl.textContent = `${alerts.length} alerts${approvals.length > 0 ? ` • ${approvals.length} pending` : ""}`;

    if (prefs) {
      const flags = [
        prefs.allow_equities ? "Equities" : null,
        prefs.allow_options ? "Options" : null,
        prefs.allow_short_equity ? "Short Equity" : null,
        prefs.allow_extended_hours ? "Extended Hours" : null,
        prefs.allow_fractional_shares ? "Fractional" : null,
        prefs.require_bracket_on_entry !== false ? "Mandatory GTC Bracket" : null,
      ].filter(Boolean);
      const blocked = (prefs.blocked_symbols || []).length > 0 ? ` • Blocked: ${prefs.blocked_symbols.join(", ")}` : "";
      const allowed = (prefs.allowed_symbols || []).length > 0 ? ` • Allowed: ${prefs.allowed_symbols.join(", ")}` : "";
      const approvalNote = prefs.require_approval
        ? "Approval: ALL orders"
        : prefs.approval_threshold_usd != null
        ? `Approval > ${fmtUsd(prefs.approval_threshold_usd)}`
        : "Approval: Policy-gated";
      const washSaleLabel = String(prefs.wash_sale_policy || "block").toLowerCase() === "warn"
        ? "Wash-Sale: WARN"
        : String(prefs.wash_sale_policy || "block").toLowerCase() === "off"
        ? "Wash-Sale: OFF"
        : "Wash-Sale: BLOCK (30d)";
      prefsEl.textContent = `Max Order: ${fmtUsd(prefs.max_order_notional)} • Max Pos: ${fmtPct(
        prefs.max_single_position_pct * 100
      )} • Max Daily Loss: ${fmtUsd(prefs.max_daily_loss)} • Max Orders/Day: ${
        prefs.max_orders_per_day
      } • ${washSaleLabel} • ${approvalNote} • Enabled: ${flags.join(", ") || "None"}${allowed}${blocked}`;
      if (!dirtyForms) {
        const setVal = (id, v) => {
          const el = $(id);
          if (el && v != null) el.value = String(v);
        };
        const setChk = (id, v) => {
          const el = $(id);
          if (el) el.checked = Boolean(v);
        };
        setVal("gw-pref-max-notional", prefs.max_order_notional);
        setVal("gw-pref-max-pos-pct", Math.round((prefs.max_single_position_pct || 0) * 100));
        setVal("gw-pref-max-daily-loss", prefs.max_daily_loss);
        setVal("gw-pref-max-orders-day", prefs.max_orders_per_day);
        setVal("gw-pref-wash-sale-policy", String(prefs.wash_sale_policy || "block").toLowerCase() === "warn" ? "warn" : "block");
        setChk("gw-pref-allow-short", prefs.allow_short_equity);
        setChk("gw-pref-allow-options", prefs.allow_options);
        setChk("gw-pref-allow-extended", prefs.allow_extended_hours);
        setChk("gw-pref-require-bracket", prefs.require_bracket_on_entry !== false);
        setChk("gw-pref-require-approval", prefs.require_approval);
      }
    } else {
      prefsEl.textContent = gov.error || "Gateway preferences unavailable (connect quantvibe-trade-gateway).";
    }

    if (alerts.length === 0) {
      alertsEmpty.classList.remove("hidden");
      alertsTable.classList.add("hidden");
      alertsTbody.replaceChildren();
      return;
    }

    alertsEmpty.classList.add("hidden");
    alertsTable.classList.remove("hidden");
    const rows = alerts.slice(0, 25).map((a) => {
      const tr = document.createElement("tr");
      tr.appendChild(makeCell(fmtShortTime(a.occurred_at_utc), "time-cell"));
      tr.appendChild(makeCell(a.kind || "alert"));
      tr.appendChild(makeCell(a.symbol || "—"));
      tr.appendChild(makeCell(a.notional != null ? fmtUsd(a.notional) : "—", "num"));
      tr.appendChild(makeCell(a.detail || "—"));
      return tr;
    });
    alertsTbody.replaceChildren(...rows);
  }

  function hasSecret(state, key) {
    return (state.secrets || []).some((s) => s.key === key && s.configured);
  }

  function renderKpis(state) {
    const cfg = state.config;
    const snap = state.account_snapshot;
    const latestRun = (state.recent_runs && state.recent_runs[0]) || null;

    $("kpi-strategy").textContent = cfg.template_slug || "system-long-term-player";
    $("kpi-adapter-broker").textContent = `${cfg.adapter} → ${cfg.broker}`;

    if (snap) {
      $("kpi-equity").textContent = fmtUsd(snap.equity_nav);
      $("kpi-cash").textContent = `Cash: ${fmtUsd(snap.cash)}`;
      $("kpi-invested").textContent = `${fmtPct(snap.invested_pct)} invested`;
      $("kpi-posture").textContent = `Cash: ${fmtPct(snap.cash_pct)} • ${
        (latestRun && latestRun.posture) || "Ready"
      }`;
      const rEl = $("kpi-realized");
      rEl.textContent = fmtSignedUsd(snap.realized_pnl);
      rEl.className = `kpi-value tabular-nums ${
        snap.realized_pnl > 0 ? "pos-val" : snap.realized_pnl < 0 ? "neg-val" : ""
      }`;
      $("kpi-unrealized").textContent = `Unrealized: ${fmtSignedUsd(snap.unrealized_pnl)}`;
    } else if (latestRun) {
      $("kpi-equity").textContent = fmtUsd(latestRun.equity_nav);
      $("kpi-cash").textContent = `Cash: ${fmtUsd(latestRun.cash)}`;
      $("kpi-invested").textContent = `${fmtPct(latestRun.invested_pct)} invested`;
      $("kpi-posture").textContent = `Posture: ${latestRun.posture || "—"}`;
      $("kpi-realized").textContent = fmtSignedUsd(latestRun.realized_pnl);
      $("kpi-unrealized").textContent = `Unrealized: ${fmtSignedUsd(latestRun.unrealized_pnl)}`;
    } else {
      $("kpi-equity").textContent = "—";
      $("kpi-cash").textContent = "Connect broker credentials";
      $("kpi-invested").textContent = "—";
      $("kpi-posture").textContent = "Posture: Waiting";
      $("kpi-realized").textContent = "—";
      $("kpi-unrealized").textContent = "Unrealized: —";
    }

    if (latestRun) {
      const scorePct = `${(latestRun.grounding_score * 100).toFixed(1)}%`;
      $("kpi-grounding").textContent = `${scorePct} (${latestRun.dexter_passed ? "PASS" : "BLOCKED"})`;
      $("kpi-last-run").textContent = `Last: ${fmtShortTime(latestRun.completed_at_utc)}`;
    } else {
      $("kpi-grounding").textContent = "—";
      const rtLast = state.runtime && state.runtime.last_cycle_utc;
      $("kpi-last-run").textContent = rtLast ? `Last: ${fmtShortTime(rtLast)}` : "No cycles yet";
    }

    const msEl = $("kpi-market-session");
    const msSubEl = $("kpi-market-session-sub");
    if (msEl && msSubEl) {
      const ms = state.market_session || null;
      if (ms && ms.session_phase) {
        msEl.textContent = ms.label || String(ms.session_phase).toUpperCase();
        const mode = fmtScheduleMode(ms.schedule_mode || cfg.schedule_mode || "23_5");
        const caps = [];
        if (ms.can_trade_equities) caps.push("Equities");
        if (ms.can_trade_options) caps.push("Options");
        const capsText = caps.length > 0 ? caps.join(" + ") : "Orders Paused";
        const nextNote = ms.next_open_utc ? ` • Next: ${fmtShortTime(ms.next_open_utc)}` : "";
        msSubEl.textContent = `Mode: ${mode} • ${capsText}${nextNote}`;
      } else {
        msEl.textContent = "—";
        msSubEl.textContent = `Mode: ${fmtScheduleMode(cfg.schedule_mode || "23_5")}`;
      }
    }
  }

  function renderApprovals(state) {
    const pending = (state.pending_approvals || []).filter((r) => r.status === "PENDING");
    $("approvals-count").textContent = String(pending.length);
    const empty = $("approvals-empty");
    const table = $("approvals-table");
    const tbody = $("approvals-tbody");

    if (pending.length === 0) {
      empty.classList.remove("hidden");
      table.classList.add("hidden");
      tbody.replaceChildren();
      return;
    }

    empty.classList.add("hidden");
    table.classList.remove("hidden");
    const rows = pending.map((rec) => {
      const tr = document.createElement("tr");
      tr.appendChild(makeCell(rec.intent_id));
      const ord = rec.order || {};
      const limitStr = ord.limit_price ? ` @ ${ord.limit_price}` : "";
      tr.appendChild(makeCell(`${ord.side} ${ord.quantity} ${ord.symbol} (${ord.order_type}${limitStr})`));
      tr.appendChild(makeCell(fmtUsd(Number(rec.notional_usd)), "num"));
      tr.appendChild(makeCell(rec.explanation || "Requires review"));
      tr.appendChild(makeCell(fmtShortTime(rec.expires_at_utc), "time-cell"));

      const actTd = document.createElement("td");
      actTd.className = "action-cell";
      const approveBtn = document.createElement("button");
      approveBtn.type = "button";
      approveBtn.className = "btn btn-primary btn-sm";
      approveBtn.textContent = "Approve";
      approveBtn.addEventListener("click", () => openApproveDialog(rec));

      const rejectBtn = document.createElement("button");
      rejectBtn.type = "button";
      rejectBtn.className = "btn btn-danger btn-sm";
      rejectBtn.textContent = "Reject";
      rejectBtn.addEventListener("click", () => handleRejectApproval(rec.intent_id));

      actTd.appendChild(approveBtn);
      actTd.appendChild(rejectBtn);
      tr.appendChild(actTd);
      return tr;
    });
    tbody.replaceChildren(...rows);
  }

  function renderPositions(state) {
    const positions = (state.account_snapshot && state.account_snapshot.positions) || [];
    $("positions-count").textContent = String(positions.length);
    const empty = $("positions-empty");
    const table = $("positions-table");
    const tbody = $("positions-tbody");

    if (positions.length === 0) {
      empty.classList.remove("hidden");
      table.classList.add("hidden");
      tbody.replaceChildren();
      return;
    }

    empty.classList.add("hidden");
    table.classList.remove("hidden");
    const rows = positions.map((pos) => {
      const tr = document.createElement("tr");
      tr.appendChild(makeCell(pos.symbol));
      tr.appendChild(makeCell(pos.asset_type));
      tr.appendChild(makeCell(fmtNum(pos.quantity, 4), "num"));
      tr.appendChild(makeCell(fmtUsd(pos.avg_cost), "num"));
      tr.appendChild(makeCell(fmtUsd(pos.mark_price), "num"));
      tr.appendChild(makeCell(fmtUsd(pos.market_value), "num"));
      const uplClass = pos.unrealized_pnl > 0 ? "num pos-val" : pos.unrealized_pnl < 0 ? "num neg-val" : "num";
      tr.appendChild(makeCell(fmtSignedUsd(pos.unrealized_pnl), uplClass));
      return tr;
    });
    tbody.replaceChildren(...rows);
  }

  function renderRuns(state) {
    const runs = state.recent_runs || [];
    $("runs-count").textContent = String(runs.length);
    const empty = $("runs-empty");
    const table = $("runs-table");
    const tbody = $("runs-tbody");

    if (runs.length === 0) {
      empty.classList.remove("hidden");
      table.classList.add("hidden");
      tbody.replaceChildren();
      return;
    }

    empty.classList.add("hidden");
    table.classList.remove("hidden");
    const rows = runs.slice(0, 25).map((r) => {
      const tr = document.createElement("tr");
      tr.appendChild(makeCell(fmtShortTime(r.completed_at_utc), "time-cell"));
      tr.appendChild(makeCell(`${r.template_slug} (${r.adapter})`));
      tr.appendChild(makeCell(r.posture || "—"));
      tr.appendChild(makeCell(`${r.orders_approved}/${r.orders_proposed} (rej ${r.orders_rejected})`, "num"));
      tr.appendChild(makeCell(`${r.fills_executed} (+${r.delayed_fills_synced} sync)`, "num"));
      const gText = `${(r.grounding_score * 100).toFixed(0)}% (${r.checked_metrics}m)`;
      tr.appendChild(makeCell(gText, r.dexter_passed ? "num pos-val" : "num neg-val"));
      const syms = (r.reviewed_symbols || [])
        .map((s) => `${s.symbol}:${s.verdict}`)
        .join(", ");
      tr.appendChild(makeCell(syms || "—"));
      return tr;
    });
    tbody.replaceChildren(...rows);
  }

  function renderFills(state) {
    const fills = state.recent_fills || [];
    $("fills-count").textContent = String(fills.length);
    const empty = $("fills-empty");
    const table = $("fills-table");
    const tbody = $("fills-tbody");

    if (fills.length === 0) {
      empty.classList.remove("hidden");
      table.classList.add("hidden");
      tbody.replaceChildren();
      return;
    }

    empty.classList.add("hidden");
    table.classList.remove("hidden");
    const rows = fills.slice(0, 40).map((f) => {
      const tr = document.createElement("tr");
      tr.appendChild(makeCell(fmtShortTime(f.executed_at_utc), "time-cell"));
      tr.appendChild(makeCell(f.symbol));
      tr.appendChild(makeCell(f.side));
      tr.appendChild(makeCell(fmtNum(f.quantity, 4), "num"));
      tr.appendChild(makeCell(fmtUsd(f.fill_price), "num"));
      tr.appendChild(makeCell(fmtUsd(f.notional), "num"));
      const pnlClass = f.realized_pnl > 0 ? "num pos-val" : f.realized_pnl < 0 ? "num neg-val" : "num";
      tr.appendChild(makeCell(fmtSignedUsd(f.realized_pnl), pnlClass));
      const rationaleText = typeof f.rationale === "string" && f.rationale.trim() ? f.rationale.trim() : "—";
      tr.appendChild(makeCell(rationaleText, "rationale-cell"));
      return tr;
    });
    tbody.replaceChildren(...rows);
  }

  function renderStrategyAndExecutionForms(state) {
    if (dirtyForms) return;
    const cfg = state.config;
    const templates = state.bundled_templates || [];
    const tplSelect = $("cfg-template");
    tplSelect.replaceChildren(
      ...templates.map((t) => {
        const opt = document.createElement("option");
        opt.value = t.slug;
        const defaultTag = t.slug === "system-long-term-player" ? " (Default)" : "";
        opt.textContent = `${t.name}${defaultTag} — ${t.slug}`;
        return opt;
      })
    );
    if (templates.some((t) => t.slug === cfg.template_slug)) {
      tplSelect.value = cfg.template_slug;
    } else if (cfg.template_slug) {
      const customOpt = document.createElement("option");
      customOpt.value = cfg.template_slug;
      customOpt.textContent = `Custom — ${cfg.template_slug}`;
      tplSelect.appendChild(customOpt);
      tplSelect.value = cfg.template_slug;
    }
    updateTemplateDesc(state, tplSelect.value);

    $("cfg-prompt-mode").value = cfg.prompt_mode || "bundled_plus_modules";
    $("cfg-custom-prompt").value = cfg.custom_system_prompt || "";
    $("cfg-symbols").value = (cfg.symbols || []).join(", ");
    $("cfg-benchmark").value = cfg.benchmark_symbol || "SPY";
    $("cfg-interval").value = String(cfg.interval_seconds || 900);
    $("cfg-manage-only").checked = Boolean(cfg.manage_only_configured_symbols);
    $("cfg-sync-all-fills").checked = Boolean(cfg.sync_all_account_fills);
    $("effective-prompt-preview").textContent = state.effective_prompt_markdown || "";

    const enabledSet = new Set(cfg.enabled_prompt_modules || []);
    const modList = $("prompt-modules-list");
    modList.replaceChildren(
      ...(state.prompt_modules || []).map((mod) => {
        const label = document.createElement("label");
        label.className = "module-card";
        const cb = document.createElement("input");
        cb.type = "checkbox";
        cb.name = "prompt_module";
        cb.value = mod.id;
        cb.checked = enabledSet.has(mod.id);
        cb.addEventListener("change", () => {
          dirtyForms = true;
        });

        const meta = document.createElement("div");
        meta.className = "module-meta";
        const title = document.createElement("span");
        title.className = "module-title";
        title.textContent = mod.title;
        const desc = document.createElement("span");
        desc.className = "module-desc";
        desc.textContent = mod.description;
        meta.appendChild(title);
        meta.appendChild(desc);

        label.appendChild(cb);
        label.appendChild(meta);
        return label;
      })
    );

    const strictSwarm = Boolean(state.strict_swarm_only);
    const adapterSelect = $("cfg-adapter");
    const openAiOpt = adapterSelect.querySelector('option[value="openai_compatible"]');
    if (openAiOpt) {
      openAiOpt.hidden = strictSwarm;
      openAiOpt.disabled = strictSwarm;
    }
    adapterSelect.value = cfg.adapter || (strictSwarm ? "agent_acp" : "deterministic");
    if ($("cfg-openai-base-url")) {
      $("cfg-openai-base-url").value = cfg.openai_base_url || "";
    }
    if ($("cfg-openai-model")) {
      $("cfg-openai-model").value = cfg.openai_model || "";
    }
    $("cfg-swarm-endpoint").value = cfg.swarm_endpoint || "";
    $("cfg-swarm-model").value = cfg.swarm_model || "";
    const syncAdapterFields = () => {
      const val = adapterSelect.value;
      const isOpenAi = !strictSwarm && val === "openai_compatible";
      const isSwarm = val === "agent_acp" || val === "agent_codex" || val === "agent_swarm";
      if ($("field-openai-base-url")) {
        $("field-openai-base-url").classList.toggle("hidden", !isOpenAi);
      }
      if ($("field-openai-model")) {
        $("field-openai-model").classList.toggle("hidden", !isOpenAi);
      }
      if ($("field-swarm-endpoint")) {
        $("field-swarm-endpoint").classList.toggle("hidden", !isSwarm);
      }
      if ($("field-swarm-model")) {
        $("field-swarm-model").classList.toggle("hidden", !isSwarm);
      }
    };
    syncAdapterFields();
    adapterSelect.onchange = () => {
      dirtyForms = true;
      syncAdapterFields();
    };
    $("cfg-broker").value = "trade_gateway";
    $("cfg-gateway-url").value = cfg.trade_gateway_url || "";
    $("cfg-exec-env").value = cfg.execution_env || "paper";
    $("cfg-api-base").value = cfg.api_base_url || "https://api.quantvibe.app";

    const scheduleSelect = $("cfg-schedule-mode");
    if (scheduleSelect) {
      scheduleSelect.value = cfg.schedule_mode || "23_5";
    }

    const r = cfg.risk_overrides || {};
    $("risk-max-pos").value = r.max_single_position_pct != null ? String(r.max_single_position_pct) : "";
    $("risk-max-orders").value = r.max_orders_per_cycle != null ? String(r.max_orders_per_cycle) : "";
    $("risk-max-notional").value = r.max_order_notional_usd != null ? String(r.max_order_notional_usd) : "";
    $("risk-max-dd").value = r.max_daily_drawdown_pct != null ? String(r.max_daily_drawdown_pct) : "";
    $("risk-max-collar").value = r.max_limit_collar_pct != null ? String(r.max_limit_collar_pct) : "";
    const resolveEffectiveBool = (overrideVal, effectiveVal, fallbackVal) =>
      overrideVal != null
        ? Boolean(overrideVal)
        : effectiveVal != null
        ? Boolean(effectiveVal)
        : Boolean(fallbackVal);
    $("risk-allow-options").checked = resolveEffectiveBool(
      r.allow_options,
      cfg.effective_allow_options,
      false
    );
    $("risk-allow-short").checked = resolveEffectiveBool(
      r.allow_short,
      cfg.effective_allow_short,
      false
    );
    $("risk-allow-market").checked = resolveEffectiveBool(
      r.allow_market_orders,
      cfg.effective_allow_market_orders,
      false
    );
    $("risk-allow-ext").checked = resolveEffectiveBool(
      r.allow_extended_hours,
      cfg.effective_allow_extended_hours,
      true
    );
    $("risk-require-bracket").checked = resolveEffectiveBool(
      r.require_bracket_on_entry,
      cfg.effective_require_bracket_on_entry,
      true
    );
    const wsSel = $("risk-wash-sale-policy");
    if (wsSel) {
      const effWs = String(r.wash_sale_policy || cfg.effective_wash_sale_policy || "block").toLowerCase();
      wsSel.value = effWs === "warn" ? "warn" : "block";
    }
  }

  function updateTemplateDesc(state, slug) {
    const match = (state.bundled_templates || []).find((t) => t.slug === slug);
    $("template-desc").textContent = match ? match.summary : "Custom strategy template.";
  }

  function isSecretInputActive(grid) {
    if (!grid) return false;
    const inputs = grid.querySelectorAll('input[type="password"]');
    for (const inp of inputs) {
      if (document.activeElement === inp || (inp.value && inp.value.length > 0)) {
        return true;
      }
    }
    return false;
  }

  function renderSecrets(state, forceRender) {
    const grid = $("secrets-grid");
    if (!forceRender && isSecretInputActive(grid)) {
      return;
    }
    const items = state.secrets || [];
    const cards = items.map((item) => {
      const card = document.createElement("article");
      card.className = "secret-card";

      const hdr = document.createElement("div");
      hdr.className = "secret-header";
      const titleWrap = document.createElement("div");
      const title = document.createElement("div");
      title.className = "secret-title";
      title.textContent = item.label;
      const env = document.createElement("div");
      env.className = "secret-env";
      env.textContent = item.key;
      titleWrap.appendChild(title);
      titleWrap.appendChild(env);

      const badge = document.createElement("span");
      if (item.configured && item.source === "secret_store") {
        badge.className = "pill pill-ok";
        badge.textContent = "Configured (Local Vault)";
      } else if (item.configured && item.source === "env") {
        badge.className = "pill pill-accent";
        badge.textContent = "Configured (Env)";
      } else {
        badge.className = "pill pill-neutral";
        badge.textContent = "Not Configured";
      }
      hdr.appendChild(titleWrap);
      hdr.appendChild(badge);
      card.appendChild(hdr);

      const meta = document.createElement("div");
      meta.className = "field-hint tabular-nums";
      meta.textContent = item.updated_at_utc
        ? `Last saved in vault: ${fmtShortTime(item.updated_at_utc)} (value is permanently write-only)`
        : "Write-only: saved values can never be viewed again.";
      card.appendChild(meta);

      const form = document.createElement("form");
      form.className = "secret-form";
      form.setAttribute("autocomplete", "off");

      const field = document.createElement("div");
      field.className = "field";
      const label = document.createElement("label");
      const inputId = `secret-input-${item.key}`;
      label.setAttribute("for", inputId);
      label.textContent = item.configured ? "Rotate Key (enter new secret)" : "Save Key (write-only)";

      const input = document.createElement("input");
      input.id = inputId;
      input.type = "password";
      input.autocomplete = "off";
      input.spellcheck = false;
      input.placeholder = "Paste secret value (never revealed after saving)";
      input.required = true;

      field.appendChild(label);
      field.appendChild(input);
      form.appendChild(field);

      const actions = document.createElement("div");
      actions.className = "secret-actions";
      const saveBtn = document.createElement("button");
      saveBtn.type = "submit";
      saveBtn.className = "btn btn-primary btn-sm";
      saveBtn.textContent = item.configured ? "Rotate Key" : "Save Key";
      actions.appendChild(saveBtn);

      if (item.source === "secret_store") {
        const clearBtn = document.createElement("button");
        clearBtn.type = "button";
        clearBtn.className = "btn btn-ghost btn-sm";
        clearBtn.textContent = "Clear Stored Key";
        clearBtn.addEventListener("click", async () => {
          try {
            await apiMutate("DELETE", `/api/secrets/${encodeURIComponent(item.key)}`);
            showToast(`${item.key} cleared from local 0600 vault.`, false);
            await refreshState(false, true);
          } catch (err) {
            showToast(err.message, true);
          }
        });
        actions.appendChild(clearBtn);
      }

      form.appendChild(actions);
      form.addEventListener("submit", async (evt) => {
        evt.preventDefault();
        const raw = input.value;
        // Clear input immediately before network call so secret never lingers in DOM state.
        input.value = "";
        if (!raw || !raw.trim()) {
          showToast("Enter a non-empty key value before saving.", true);
          return;
        }
        try {
          await apiMutate("POST", "/api/secrets", { key: item.key, value: raw.trim() });
          showToast(`${item.key} saved securely to write-only 0600 vault.`, false);
          await refreshState(false, true);
        } catch (err) {
          showToast(err.message, true);
        }
      });

      card.appendChild(form);
      return card;
    });
    grid.replaceChildren(...cards);
  }

  function parseOptionalNumber(id) {
    const raw = $(id).value.trim();
    if (!raw) return null;
    const n = Number(raw);
    return Number.isFinite(n) ? n : null;
  }

  async function saveStrategyForm(evt) {
    evt.preventDefault();
    const modules = Array.from(document.querySelectorAll('input[name="prompt_module"]:checked')).map(
      (cb) => cb.value
    );
    const symbolsRaw = $("cfg-symbols").value.trim();
    const symbols = symbolsRaw
      ? symbolsRaw
          .split(/[\s,;]+/)
          .map((s) => s.trim().toUpperCase())
          .filter(Boolean)
      : [];
    const interval = parseInt($("cfg-interval").value, 10);

    const payload = {
      template_slug: $("cfg-template").value,
      prompt_mode: $("cfg-prompt-mode").value,
      enabled_prompt_modules: modules,
      custom_system_prompt: $("cfg-custom-prompt").value,
      symbols,
      benchmark_symbol: $("cfg-benchmark").value.trim().toUpperCase() || "SPY",
      interval_seconds: Number.isFinite(interval) && interval > 0 ? interval : 900,
      manage_only_configured_symbols: $("cfg-manage-only").checked,
      sync_all_account_fills: $("cfg-sync-all-fills").checked,
    };

    try {
      await apiMutate("POST", "/api/config", payload);
      dirtyForms = false;
      showToast("Strategy & prompt configuration saved locally.", false);
      await refreshState(true);
    } catch (err) {
      showToast(err.message, true);
    }
  }

  function buildExecutionPayload() {
    const execEnv = $("cfg-exec-env").value;
    const risk = {
      max_single_position_pct: parseOptionalNumber("risk-max-pos"),
      max_orders_per_cycle: parseOptionalNumber("risk-max-orders"),
      max_order_notional_usd: parseOptionalNumber("risk-max-notional"),
      max_daily_drawdown_pct: parseOptionalNumber("risk-max-dd"),
      max_limit_collar_pct: parseOptionalNumber("risk-max-collar"),
      allow_options: $("risk-allow-options").checked,
      allow_short: $("risk-allow-short").checked,
      allow_market_orders: $("risk-allow-market").checked,
      allow_extended_hours: $("risk-allow-ext").checked,
      require_bracket_on_entry: $("risk-require-bracket").checked,
      wash_sale_policy: ($("risk-wash-sale-policy") && $("risk-wash-sale-policy").value) || "block",
    };
    const selectedAdapter = $("cfg-adapter").value;
    const payload = {
      adapter: selectedAdapter,
      swarm_endpoint: $("cfg-swarm-endpoint").value.trim(),
      swarm_model: $("cfg-swarm-model").value.trim(),
      broker: "trade_gateway",
      trade_gateway_url: $("cfg-gateway-url").value.trim(),
      execution_env: execEnv,
      alpaca_paper: execEnv !== "live",
      confirm_live_trading: execEnv === "live",
      api_base_url: $("cfg-api-base").value.trim() || "https://api.quantvibe.app",
      schedule_mode: ($("cfg-schedule-mode") && $("cfg-schedule-mode").value) || "23_5",
      risk_overrides: risk,
    };
    if (!currentState || !currentState.strict_swarm_only) {
      if (selectedAdapter === "openai_compatible") {
        if ($("cfg-openai-base-url")) {
          payload.openai_base_url = $("cfg-openai-base-url").value.trim();
        }
        if ($("cfg-openai-model")) {
          payload.openai_model = $("cfg-openai-model").value.trim();
        }
      }
    }
    return payload;
  }

  async function saveExecutionForm(evt) {
    evt.preventDefault();
    const payload = buildExecutionPayload();
    const wasLive = currentState && currentState.config.execution_env === "live";
    if (payload.execution_env === "live" && !wasLive) {
      pendingLivePayload = payload;
      $("live-confirm-input").value = "";
      $("dialog-live-confirm").showModal();
      return;
    }
    try {
      await apiMutate("POST", "/api/config", payload);
      dirtyForms = false;
      showToast("Execution & risk settings saved locally.", false);
      await refreshState(true);
    } catch (err) {
      showToast(err.message, true);
    }
  }

  function openApproveDialog(rec) {
    pendingApprovalRecord = rec;
    const ord = rec.order || {};
    $("approve-dialog-summary").textContent = `${ord.side} ${ord.quantity} ${ord.symbol} (${ord.order_type}) — Est. notional ${fmtUsd(
      Number(rec.notional_usd)
    )}. ${rec.explanation || ""}`;
    $("approve-dialog-sha").textContent = rec.intent_sha256;
    const isLive = rec.execution_env === "LIVE" || rec.execution_env === "live";
    $("approve-live-wrap").classList.toggle("hidden", !isLive);
    $("approve-confirm-live").checked = false;
    $("dialog-approve-order").showModal();
  }

  async function handleRejectApproval(intentId) {
    try {
      await apiMutate("POST", `/api/approvals/${encodeURIComponent(intentId)}/reject`, {
        reason: "Rejected via local agent Web UI",
      });
      showToast(`Order intent ${intentId} rejected.`, false);
      await refreshState(false);
    } catch (err) {
      showToast(err.message, true);
    }
  }

  function renderDiagnostics(state) {
    const diag = state && state.diagnostics;
    const tabPill = $("tab-status-pill");
    const overallBadge = $("status-overall-badge");
    const summaryEl = $("status-summary-text");
    const checkedEl = $("status-checked-at");
    const grid = $("status-checks-grid");
    const strip = $("overview-health-strip");
    const stripTitle = $("overview-health-title");
    const stripSummary = $("overview-health-summary");
    if (!diag) return;

    const overall = String(diag.overall || "unknown").toLowerCase();
    const overallMeta =
      overall === "healthy"
        ? { text: "HEALTHY", short: "OK", cls: "pill pill-ok", stripCls: "callout callout-warn hidden" }
        : overall === "degraded"
        ? { text: "DEGRADED", short: "WARN", cls: "pill pill-warn", stripCls: "callout callout-warn" }
        : overall === "setup_required"
        ? { text: "SETUP REQUIRED", short: "SETUP", cls: "pill pill-warn", stripCls: "callout callout-warn" }
        : { text: "NEEDS ATTENTION", short: "ERR", cls: "pill pill-danger", stripCls: "callout callout-danger" };

    if (tabPill) {
      tabPill.textContent = overallMeta.short;
      tabPill.className = overallMeta.cls;
    }
    if (overallBadge) {
      overallBadge.textContent = overallMeta.text;
      overallBadge.className = overallMeta.cls;
    }
    if (summaryEl) {
      summaryEl.textContent = diag.summary || "Live diagnostics updated.";
    }
    if (checkedEl) {
      checkedEl.textContent = diag.checked_at_utc
        ? `Checked: ${fmtShortTime(diag.checked_at_utc)}`
        : "Checked: just now";
    }
    const cloudSyncEl = $("status-cloud-sync-at");
    if (cloudSyncEl && state && state.cloud_config_sync) {
      const cs = state.cloud_config_sync;
      if (cs.last_synced_at_utc) {
        cloudSyncEl.textContent = `Cloud Config Sync: ${fmtShortTime(cs.last_synced_at_utc)}`;
      } else if (cs.last_error) {
        cloudSyncEl.textContent = "Cloud Config Sync: error (retry)";
      } else {
        cloudSyncEl.textContent = "Cloud Config Sync: pending";
      }
    }
    if (strip) {
      strip.className = overallMeta.stripCls;
      if (stripTitle) stripTitle.textContent = `System Status: ${overallMeta.text}`;
      if (stripSummary) {
        const rawSummary = diag.summary || "";
        stripSummary.textContent = rawSummary.replace(
          /\b(?:see|review) hints below\.?/i,
          "see System Status tab."
        );
      }
    }
    if (!grid) return;

    const checks = Array.isArray(diag.checks) ? diag.checks : [];
    const nodes = checks.map((chk) => {
      const card = document.createElement("article");
      const st = String(chk.status || "info").toLowerCase();
      card.className = `status-check-card status-check-${st}`;

      const head = document.createElement("div");
      head.className = "status-check-head";

      const title = document.createElement("h3");
      title.className = "status-check-title";
      title.textContent = chk.title || chk.id || "Check";

      const badge = document.createElement("span");
      if (st === "ok") {
        badge.className = "pill pill-ok";
        badge.textContent = "OK";
      } else if (st === "warn") {
        badge.className = "pill pill-warn";
        badge.textContent = "WARN";
      } else if (st === "error") {
        badge.className = "pill pill-danger";
        badge.textContent = "ERROR";
      } else {
        badge.className = "pill pill-accent";
        badge.textContent = "INFO";
      }
      head.appendChild(title);
      head.appendChild(badge);
      card.appendChild(head);

      const detail = document.createElement("p");
      detail.className = "status-check-detail";
      detail.textContent = chk.detail || "—";
      card.appendChild(detail);

      if (chk.hint) {
        const hint = document.createElement("p");
        hint.className = "status-check-hint";
        const strong = document.createElement("strong");
        strong.textContent = "Hint: ";
        hint.appendChild(strong);
        hint.appendChild(document.createTextNode(String(chk.hint)));
        card.appendChild(hint);
      }
      return card;
    });
    grid.replaceChildren(...nodes);
  }

  async function refreshState(forceForms, forceSecrets) {
    if (forceForms) dirtyForms = false;
    try {
      const state = await apiGet("/api/state");
      currentState = state;
      renderHeader(state);
      renderDiagnostics(state);
      renderKpis(state);
      renderApprovals(state);
      renderPositions(state);
      renderRuns(state);
      renderFills(state);
      renderStrategyAndExecutionForms(state);
      renderGatewayGovernance(state);
      renderSecrets(state, Boolean(forceSecrets || forceForms));
    } catch (err) {
      showToast(`Failed to load agent state: ${err.message}`, true);
    }
  }

  function bindEvents() {
    const tabButtons = Array.from(document.querySelectorAll(".tab-btn"));
    tabButtons.forEach((btn, idx) => {
      btn.addEventListener("click", () => setTab(btn.dataset.tab, false));
      btn.addEventListener("keydown", (evt) => {
        if (evt.key === "ArrowRight") {
          evt.preventDefault();
          const next = tabButtons[(idx + 1) % tabButtons.length];
          setTab(next.dataset.tab, true);
        } else if (evt.key === "ArrowLeft") {
          evt.preventDefault();
          const prev = tabButtons[(idx - 1 + tabButtons.length) % tabButtons.length];
          setTab(prev.dataset.tab, true);
        } else if (evt.key === "Home") {
          evt.preventDefault();
          setTab(tabButtons[0].dataset.tab, true);
        } else if (evt.key === "End") {
          evt.preventDefault();
          setTab(tabButtons[tabButtons.length - 1].dataset.tab, true);
        }
      });
    });

    $("btn-goto-keys").addEventListener("click", () => setTab("keys", true));
    const openStatusBtn = $("btn-open-status");
    if (openStatusBtn) {
      openStatusBtn.addEventListener("click", () => setTab("status", true));
    }
    const syncCloudBtn = $("btn-sync-config-cloud");
    if (syncCloudBtn) {
      syncCloudBtn.addEventListener("click", async () => {
        syncCloudBtn.disabled = true;
        try {
          const res = await apiMutate("POST", "/api/control/sync-config", {});
          if (res && res.synced) {
            showToast("Local configuration synced to QuantVibe Cloud UI.", false);
          } else {
            showToast((res && res.message) || "Cloud config sync skipped.", false);
          }
          await refreshState(false);
        } catch (err) {
          showToast(`Cloud config sync failed: ${err.message}`, true);
        } finally {
          syncCloudBtn.disabled = false;
        }
      });
    }
    const recheckStatusBtn = $("btn-recheck-status");
    if (recheckStatusBtn) {
      recheckStatusBtn.addEventListener("click", async () => {
        recheckStatusBtn.disabled = true;
        try {
          const diag = await apiGet("/api/status");
          renderDiagnostics({ diagnostics: diag });
          showToast("Health checks refreshed.", false);
        } catch (err) {
          showToast(`Status refresh failed: ${err.message}`, true);
        } finally {
          recheckStatusBtn.disabled = false;
        }
      });
    }
    $("btn-refresh").addEventListener("click", () => refreshState(false));

    $("btn-run-now").addEventListener("click", async () => {
      try {
        const res = await apiMutate("POST", "/api/control/run-now", {});
        showToast(res.message || "Cycle triggered.", false);
        await refreshState(false);
      } catch (err) {
        showToast(err.message, true);
      }
    });

    const pauseBtn = $("btn-pause-toggle");
    pauseBtn.addEventListener("click", async () => {
      if (pauseBtn.disabled) return;
      const paused = currentState && currentState.paused;
      const endpoint = paused ? "/api/control/resume" : "/api/control/pause";
      pauseBtn.disabled = true;
      try {
        await apiMutate("POST", endpoint, {});
        showToast(paused ? "Scheduler resumed." : "Scheduler paused.", false);
        await refreshState(false);
      } catch (err) {
        showToast(err.message, true);
      } finally {
        pauseBtn.disabled = false;
      }
    });

    const killBtn = $("btn-kill-toggle");
    killBtn.addEventListener("click", async () => {
      if (killBtn.disabled) return;
      const active = currentState && currentState.kill_switch_active;
      killBtn.disabled = true;
      try {
        const res = await apiMutate("POST", "/api/control/kill-switch", { active: !active });
        const gwNote = res.gateway_synced ? " (synced to gateway)" : "";
        showToast((!active ? "Emergency kill switch ENGAGED" : "Emergency kill switch cleared") + gwNote + ".", false);
        await refreshState(false);
      } catch (err) {
        showToast(err.message, true);
      } finally {
        killBtn.disabled = false;
      }
    });

    const testNotifyBtn = $("btn-test-notify");
    if (testNotifyBtn) {
      testNotifyBtn.addEventListener("click", async () => {
        try {
          const res = await apiMutate("POST", "/api/control/test-notification", {});
          if (res.ok) {
            showToast("Test push notification delivered via NotifyHub.", false);
          } else {
            const detail =
              (res.agent_receipt && res.agent_receipt.detail) ||
              (res.gateway_receipt && res.gateway_receipt.receipt && res.gateway_receipt.receipt.detail) ||
              "NotifyHub not configured or delivery failed.";
            showToast(`Push test failed: ${detail}`, true);
          }
        } catch (err) {
          showToast(err.message, true);
        }
      });
    }

    const saveGwPrefsBtn = $("btn-save-gw-prefs");
    if (saveGwPrefsBtn) {
      saveGwPrefsBtn.addEventListener("click", async () => {
        const cur = (currentState && currentState.gateway_governance && currentState.gateway_governance.preferences) || {};
        const maxPosPctNum = Number($("gw-pref-max-pos-pct").value);
        const payload = {
          allowed_symbols: cur.allowed_symbols || [],
          blocked_symbols: cur.blocked_symbols || [],
          allow_equities: cur.allow_equities !== false,
          allow_options: $("gw-pref-allow-options").checked,
          allow_short_equity: $("gw-pref-allow-short").checked,
          allow_extended_hours: $("gw-pref-allow-extended").checked,
          allow_fractional_shares: cur.allow_fractional_shares !== false,
          allow_naked_short_calls: Boolean(cur.allow_naked_short_calls),
          max_order_notional: String(Number($("gw-pref-max-notional").value) || cur.max_order_notional || 25000),
          max_single_position_pct: String(
            Number.isFinite(maxPosPctNum) && maxPosPctNum > 0
              ? Math.min(1, maxPosPctNum / 100)
              : cur.max_single_position_pct || 0.25
          ),
          max_daily_loss: String(Number($("gw-pref-max-daily-loss").value) || cur.max_daily_loss || 2500),
          max_drawdown_pct: String(cur.max_drawdown_pct != null ? cur.max_drawdown_pct : 0.15),
          max_orders_per_day: Number($("gw-pref-max-orders-day").value) || cur.max_orders_per_day || 100,
          require_approval: $("gw-pref-require-approval").checked,
          require_bracket_on_entry: $("gw-pref-require-bracket").checked,
          wash_sale_policy: ($("gw-pref-wash-sale-policy") && $("gw-pref-wash-sale-policy").value) || cur.wash_sale_policy || "block",
          approval_threshold_usd: cur.approval_threshold_usd != null ? String(cur.approval_threshold_usd) : null,
        };
        try {
          await apiMutate("PUT", "/api/gateway/preferences", payload);
          dirtyForms = false;
          showToast("Saved Trade Gateway preferences.", false);
          await refreshState(true);
        } catch (err) {
          showToast(err.message, true);
        }
      });
    }

    $("cfg-template").addEventListener("change", () => {
      dirtyForms = true;
      if (currentState) {
        updateTemplateDesc(currentState, $("cfg-template").value);
      }
    });

    ["form-strategy", "form-execution"].forEach((formId) => {
      const form = $(formId);
      form.addEventListener("input", () => {
        dirtyForms = true;
      });
    });

    $("form-strategy").addEventListener("submit", saveStrategyForm);
    $("form-execution").addEventListener("submit", saveExecutionForm);

    function cancelLiveConfirmDialog() {
      pendingLivePayload = null;
      const savedEnv =
        (currentState && currentState.config && currentState.config.execution_env) || "paper";
      const execSelect = $("cfg-exec-env");
      if (execSelect) execSelect.value = savedEnv;
      const dlg = $("dialog-live-confirm");
      if (dlg && dlg.open) dlg.close();
    }

    $("btn-live-cancel").addEventListener("click", cancelLiveConfirmDialog);
    $("dialog-live-confirm").addEventListener("cancel", () => {
      pendingLivePayload = null;
      const savedEnv =
        (currentState && currentState.config && currentState.config.execution_env) || "paper";
      const execSelect = $("cfg-exec-env");
      if (execSelect) execSelect.value = savedEnv;
    });

    $("form-live-confirm").addEventListener("submit", async (evt) => {
      evt.preventDefault();
      if (!pendingLivePayload) {
        $("dialog-live-confirm").close();
        return;
      }
      const phrase = $("live-confirm-input").value.trim();
      if (phrase !== "ENABLE LIVE TRADING") {
        showToast('Type "ENABLE LIVE TRADING" exactly to unlock live trading.', true);
        return;
      }
      const payload = Object.assign({}, pendingLivePayload, { confirm_live_phrase: phrase });
      pendingLivePayload = null;
      $("dialog-live-confirm").close();
      try {
        await apiMutate("POST", "/api/config", payload);
        dirtyForms = false;
        showToast("Live mode saved. Ensure container/CLI is started with --allow-live.", false);
        await refreshState(true);
      } catch (err) {
        showToast(err.message, true);
      }
    });

    $("btn-approve-cancel").addEventListener("click", () => {
      pendingApprovalRecord = null;
      $("dialog-approve-order").close();
    });

    $("form-approve-order").addEventListener("submit", async (evt) => {
      evt.preventDefault();
      if (!pendingApprovalRecord) {
        $("dialog-approve-order").close();
        return;
      }
      const rec = pendingApprovalRecord;
      const confirmLive = $("approve-confirm-live").checked;
      pendingApprovalRecord = null;
      $("dialog-approve-order").close();
      try {
        await apiMutate("POST", `/api/approvals/${encodeURIComponent(rec.intent_id)}/approve`, {
          sha256: rec.intent_sha256,
          confirm_live: confirmLive,
        });
        showToast(`Order ${rec.intent_id} approved and submitted.`, false);
        await refreshState(false);
      } catch (err) {
        showToast(err.message, true);
      }
    });
  }

  document.addEventListener("DOMContentLoaded", () => {
    bindEvents();
    refreshState(true);
    window.setInterval(() => {
      if (!document.hidden) {
        refreshState(false);
      }
    }, 15000);
  });
})();
