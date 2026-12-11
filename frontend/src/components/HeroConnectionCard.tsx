import { useEffect, useId, useMemo, useState } from "react";
import type { ProfileView, TUNCapsDTO, TunnelStatusDTO } from "../api/bridge";
import { formatBytes, formatDuration, formatRate } from "../utils/format";
import {
  AlertTriangleIcon,
  EditIcon,
  PowerIcon,
} from "./Icons";

export interface ThroughputPoint {
  rx: number;
  tx: number;
}

interface HeroConnectionCardProps {
  status: TunnelStatusDTO;
  tunCaps: TUNCapsDTO;
  activeProfile: ProfileView | null;
  busy: boolean;
  throughputHistory: readonly ThroughputPoint[];
  onConnect: () => void;
  onDisconnect: () => void;
  onEditProfile: () => void;
  onCreateProfile: () => void;
}

const PROFILE_FIXABLE_ERROR_CODES = new Set([
  "ERR_PORT22_TIMEOUT",
  "ERR_DPI_RESET",
  "ERR_CONN_REFUSED",
  "ERR_AUTH_FAILED",
  "ERR_KEY_INVALID",
  "ERR_VLESS_CONFIG",
  "ERR_REALITY_HANDSHAKE",
  "ERR_VLESS_AUTH",
]);

function buildSparklinePaths(points: readonly ThroughputPoint[]): {
  rxArea: string;
  rxLine: string;
  txLine: string;
} {
  const width = 420;
  const height = 96;
  const padTop = 10;
  const baseline = height - 6;

  if (points.length < 2) {
    const flat = `M0 ${baseline} L${width} ${baseline}`;
    return {
      rxArea: `${flat} L${width} ${height} L0 ${height} Z`,
      rxLine: flat,
      txLine: flat,
    };
  }

  let peak = 64 * 1024;
  for (const pt of points) {
    if (pt.rx > peak) peak = pt.rx;
    if (pt.tx > peak) peak = pt.tx;
  }

  const usableHeight = baseline - padTop;
  const stepX = width / Math.max(1, points.length - 1);

  const toY = (val: number) =>
    Number((baseline - Math.min(1, Math.max(0, val / peak)) * usableHeight).toFixed(1));

  const rxCoords = points.map((p, idx) => `${(idx * stepX).toFixed(1)} ${toY(p.rx)}`);
  const txCoords = points.map((p, idx) => `${(idx * stepX).toFixed(1)} ${toY(p.tx)}`);

  const rxLine = `M${rxCoords.join(" L")}`;
  const txLine = `M${txCoords.join(" L")}`;
  const rxArea = `${rxLine} L${width} ${height} L0 ${height} Z`;

  return { rxArea, rxLine, txLine };
}

export function HeroConnectionCard({
  status,
  tunCaps,
  activeProfile,
  busy,
  throughputHistory,
  onConnect,
  onDisconnect,
  onEditProfile,
  onCreateProfile,
}: HeroConnectionCardProps) {
  const [elapsedSeconds, setElapsedSeconds] = useState(0);
  const gradId = useId();

  useEffect(() => {
    if (status.state !== "connected" || !status.connected_at_unix) {
      setElapsedSeconds(0);
      return undefined;
    }

    const updateElapsed = () => {
      const nowSec = Math.floor(Date.now() / 1000);
      setElapsedSeconds(Math.max(0, nowSec - status.connected_at_unix));
    };

    updateElapsed();
    const timer = window.setInterval(updateElapsed, 1000);
    return () => window.clearInterval(timer);
  }, [status.state, status.connected_at_unix]);

  const isConnected = status.state === "connected";
  const isTransitioning =
    status.state === "connecting" || status.state === "reconnecting";
  const isError = status.state === "error";

  const statusMeta = (() => {
    switch (status.state) {
      case "connected":
        return { label: "Connected & Encrypted", tone: "connected", pulse: false };
      case "connecting":
        return { label: "Connecting...", tone: "connecting", pulse: true };
      case "reconnecting":
        return {
          label: `Reconnecting (attempt #${Math.max(1, status.attempt)})...`,
          tone: "connecting",
          pulse: true,
        };
      case "error":
        return { label: "Action Required", tone: "error", pulse: false };
      case "disconnected":
      default:
        return { label: "Disconnected", tone: "disconnected", pulse: false };
    }
  })();

  const handlePrimaryClick = () => {
    if (!activeProfile) {
      onCreateProfile();
      return;
    }
    if (isConnected || isTransitioning) {
      onDisconnect();
      return;
    }
    onConnect();
  };

  const buttonLabel = (() => {
    if (!activeProfile) {
      return "Create First Profile";
    }
    if (status.state === "connecting") {
      return "Cancel Connection";
    }
    if (status.state === "reconnecting") {
      return "Cancel Reconnect";
    }
    if (isConnected) {
      return "Disconnect";
    }
    return "Connect";
  })();

  const buttonClass = (() => {
    if (!activeProfile) {
      return "connect-btn connect-btn--primary";
    }
    if (isConnected) {
      return "connect-btn connect-btn--disconnect";
    }
    if (isTransitioning) {
      return "connect-btn connect-btn--cancel";
    }
    return "connect-btn connect-btn--primary";
  })();

  const showProfileQuickFix = Boolean(
    activeProfile &&
      status.last_error &&
      PROFILE_FIXABLE_ERROR_CODES.has(status.last_error.code),
  );

  const protocolLabel = (() => {
    if (!activeProfile) {
      return "Add an SSH or VLESS profile from the sidebar to get started";
    }
    const proto =
      (activeProfile.protocol ?? "ssh") === "vless"
        ? `VLESS + ${(activeProfile.vless?.security ?? "none").toUpperCase()}`
        : `SSH (${activeProfile.auth_type === "key" ? "Key" : "Password"})`;

    if (isConnected) {
      return status.mode === "tun"
        ? `${proto} · ${tunCaps.iface_name || "tunssh0"} (${tunCaps.tun_ipv4 || "198.18.0.1"})`
        : `${proto} · SOCKS5 :${status.socks_port || 10808} · HTTP :${status.http_port || 10809}`;
    }
    return `${proto} · ${activeProfile.host}:${activeProfile.port}`;
  })();

  const sparkline = useMemo(
    () => buildSparklinePaths(isConnected ? throughputHistory : []),
    [isConnected, throughputHistory],
  );

  return (
    <section className="hero-panel" aria-label="Tunnel connection">
      <div className="hero-top">
        <div className="hero-top__identity">
          <div
            className={`status-pill status-pill--${statusMeta.tone}`}
            role="status"
            aria-live="polite"
          >
            <span
              className={`status-dot ${statusMeta.pulse ? "status-dot--pulse" : ""}`}
              aria-hidden="true"
            />
            <span className="status-pill__label">{statusMeta.label}</span>
          </div>

          <h1 className="hero-profile-title">
            {activeProfile ? activeProfile.name : "No Profile Selected"}
          </h1>
          <p className="hero-profile-sub" dir="ltr">
            {protocolLabel}
          </p>
        </div>

        <div className="hero-top__action">
          <button
            type="button"
            className={buttonClass}
            onClick={handlePrimaryClick}
            disabled={busy}
            aria-keyshortcuts="Control+Enter"
          >
            <PowerIcon size={17} />
            <span>{buttonLabel}</span>
            {activeProfile && (
              <kbd className="kbd-hint" aria-hidden="true">
                Ctrl+↵
              </kbd>
            )}
          </button>
        </div>
      </div>

      {status.last_error && (
        <div
          className={`error-callout ${isError ? "is-critical" : ""}`}
          role="alert"
        >
          <div className="error-callout__header">
            <span className="error-callout__title">
              <AlertTriangleIcon size={14} />
              <code className="error-code" dir="ltr">
                {status.last_error.code}
              </code>
            </span>
            {showProfileQuickFix && (
              <button
                type="button"
                className="link-btn"
                onClick={onEditProfile}
              >
                <EditIcon size={12} />
                <span>Edit Profile</span>
              </button>
            )}
          </div>
          <p className="error-callout__message">{status.last_error.message}</p>
          {status.last_error.action_hint && (
            <p className="error-callout__hint">
              {status.last_error.action_hint}
            </p>
          )}
        </div>
      )}

      <div className="telemetry-deck" aria-label="Live telemetry">
        <div className="sparkline-card">
          <div className="sparkline-card__head">
            <span className="sparkline-card__title">Live Throughput (60s)</span>
            <div className="sparkline-card__rates" dir="ltr">
              <span className="rate-down">
                ↓ {isConnected ? formatRate(status.rx_rate_bps) : "0 B/s"}
              </span>
              <span className="rate-up">
                ↑ {isConnected ? formatRate(status.tx_rate_bps) : "0 B/s"}
              </span>
            </div>
          </div>

          <svg
            className="sparkline-svg"
            viewBox="0 0 420 96"
            preserveAspectRatio="none"
            aria-hidden="true"
          >
            <defs>
              <linearGradient id={gradId} x1="0" y1="0" x2="0" y2="1">
                <stop offset="0%" stopColor="var(--status-connected)" stopOpacity="0.28" />
                <stop offset="100%" stopColor="var(--status-connected)" stopOpacity="0" />
              </linearGradient>
            </defs>
            <path d={sparkline.rxArea} fill={`url(#${gradId})`} />
            <path
              d={sparkline.rxLine}
              fill="none"
              stroke="var(--status-connected)"
              strokeWidth="2.2"
              strokeLinejoin="round"
              strokeLinecap="round"
            />
            <path
              d={sparkline.txLine}
              fill="none"
              stroke="var(--action-primary)"
              strokeWidth="1.8"
              strokeLinejoin="round"
              strokeLinecap="round"
            />
          </svg>
        </div>

        <div className="kpi-grid">
          <div className="kpi-card">
            <span className="kpi-card__label">Round-Trip Ping</span>
            <span
              className={`kpi-card__value ${isConnected && status.rtt_ms > 0 ? "is-ok" : ""}`}
              dir="ltr"
            >
              {isConnected && status.rtt_ms > 0 ? `${status.rtt_ms} ms` : "—"}
            </span>
          </div>

          <div className="kpi-card">
            <span className="kpi-card__label">Uptime</span>
            <span className="kpi-card__value" dir="ltr">
              {formatDuration(elapsedSeconds)}
            </span>
          </div>

          <div className="kpi-card">
            <span className="kpi-card__label">Downloaded</span>
            <span className="kpi-card__value" dir="ltr">
              {formatBytes(status.rx_bytes)}
            </span>
          </div>

          <div className="kpi-card">
            <span className="kpi-card__label">Uploaded</span>
            <span className="kpi-card__value kpi-card__value--accent" dir="ltr">
              {formatBytes(status.tx_bytes)}
            </span>
          </div>
        </div>
      </div>
    </section>
  );
}
