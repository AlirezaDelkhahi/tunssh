import { useEffect, useState } from "react";
import type {
  ProfileView,
  ProxyCapabilitiesDTO,
  TUNCapsDTO,
} from "../api/bridge";
import { copyToClipboard } from "../utils/format";
import {
  CheckIcon,
  ChevronDownIcon,
  ChevronUpIcon,
  CopyIcon,
  LockIcon,
  ShieldCheckIcon,
  ShieldIcon,
  TerminalIcon,
} from "./Icons";

interface ModeRoutingCardProps {
  mode: "proxy" | "tun";
  tunEnabled: boolean;
  tunCaps: TUNCapsDTO;
  isTunnelActive: boolean;
  activeProfile: ProfileView | null;
  proxyCaps: ProxyCapabilitiesDTO;
  envSnippet: string;
  bypassBusy: boolean;
  persistentCapBusy: boolean;
  onModeChange: (mode: "proxy" | "tun") => void;
  onToggleBypass: (bypass: boolean) => void;
  onEnablePersistentTUNAccess: () => void;
}

export function ModeRoutingCard({
  mode,
  tunEnabled,
  tunCaps,
  isTunnelActive,
  activeProfile,
  proxyCaps,
  envSnippet,
  bypassBusy,
  persistentCapBusy,
  onModeChange,
  onToggleBypass,
  onEnablePersistentTUNAccess,
}: ModeRoutingCardProps) {
  const [envExpanded, setEnvExpanded] = useState(false);
  const [copied, setCopied] = useState(false);

  useEffect(() => {
    if (!proxyCaps.auto_supported) {
      setEnvExpanded(true);
    }
  }, [proxyCaps.auto_supported]);

  useEffect(() => {
    if (!copied) {
      return undefined;
    }
    const timer = window.setTimeout(() => setCopied(false), 1800);
    return () => window.clearTimeout(timer);
  }, [copied]);

  const handleCopyEnv = async () => {
    const ok = await copyToClipboard(envSnippet);
    if (ok) {
      setCopied(true);
    }
  };

  const bypassChecked = activeProfile?.bypass_iran_lan ?? true;
  const tunIface = tunCaps.iface_name || "tunssh0";
  const tunIPv4 = tunCaps.tun_ipv4 || "198.18.0.1";
  const tunDNS = tunCaps.tun_dns || "198.18.0.2";

  const tunTitle = isTunnelActive
    ? "Disconnect before switching tunnel mode"
    : !tunEnabled
      ? "Available in Milestone 2 (Full TUN + DNS mode)"
      : tunCaps.requires_elevation
        ? tunCaps.has_persistent_cap
          ? "Route all OS traffic through TUN (persistent capability applies on next launch)"
          : "Route all OS traffic through TUN (requires Admin / pkexec elevation)"
        : "Route all OS traffic through TUN directly (no elevation needed)";

  return (
    <section className="controls-grid" aria-label="Mode and routing controls">
      <div className="card ctrl-card">
        <div className="ctrl-card__head">
          <span className="ctrl-card__label">Tunnel Mode</span>
          {mode === "tun" ? (
            <code className="ctrl-card__spec" dir="ltr">
              {tunIface} · DNS {tunDNS}
            </code>
          ) : (
            <code className="ctrl-card__spec" dir="ltr">
              SOCKS5 :10808 · HTTP :10809
            </code>
          )}
        </div>

        <div
          className={`segmented ${isTunnelActive ? "is-locked" : ""}`}
          role="radiogroup"
          aria-label="Tunnel mode"
          title={
            isTunnelActive
              ? "Disconnect before switching tunnel mode"
              : undefined
          }
        >
          <button
            type="button"
            role="radio"
            aria-checked={mode === "proxy"}
            aria-disabled={isTunnelActive}
            disabled={isTunnelActive}
            className={`segmented__btn ${mode === "proxy" ? "is-active" : ""}`}
            onClick={() => {
              if (!isTunnelActive) {
                onModeChange("proxy");
              }
            }}
            title={
              isTunnelActive
                ? "Disconnect before switching tunnel mode"
                : "Use local SOCKS5/HTTP system proxy without admin privileges"
            }
          >
            <span>System Proxy</span>
          </button>

          <button
            type="button"
            role="radio"
            aria-checked={mode === "tun"}
            aria-disabled={isTunnelActive || !tunEnabled}
            disabled={isTunnelActive || !tunEnabled}
            className={`segmented__btn ${mode === "tun" ? "is-active" : ""} ${!tunEnabled ? "is-m2-locked" : ""}`}
            onClick={() => {
              if (tunEnabled && !isTunnelActive) {
                onModeChange("tun");
              }
            }}
            title={tunTitle}
          >
            <span className="segmented__tun-label">
              {!tunEnabled && <ShieldCheckIcon size={13} />}
              <span>Full TUN + DNS</span>
            </span>
            {!tunEnabled ? (
              <span className="m2-pill">M2</span>
            ) : tunCaps.requires_elevation ? (
              <span
                className="tun-cap-badge tun-cap-badge--elevated"
                title={
                  tunCaps.has_persistent_cap
                    ? "Elevation still required until app restart"
                    : "Admin / pkexec elevation required"
                }
              >
                <ShieldIcon size={10} />
                <span>Admin</span>
              </span>
            ) : (
              <span
                className="tun-cap-badge tun-cap-badge--direct"
                title="Direct TUN access active (no elevation prompt)"
              >
                <CheckIcon size={10} />
                <span>Direct</span>
              </span>
            )}
          </button>
        </div>

        {isTunnelActive ? (
          <p className="mode-locked-hint" role="note">
            <LockIcon size={12} />
            <span>Disconnect before switching tunnel mode</span>
          </p>
        ) : mode === "tun" ? (
          <div className="ctrl-card__foot">
            <span className="ctrl-card__subnote" dir="ltr">
              {tunIPv4}/15 · DNS-over-TCP :53
              {tunCaps.supported === false ? " (unavailable on host)" : ""}
            </span>
            {tunCaps.can_enable_persistent_cap && !tunCaps.has_persistent_cap && (
              <button
                type="button"
                className="btn btn--xs btn--surface"
                onClick={onEnablePersistentTUNAccess}
                disabled={persistentCapBusy}
                title="Grant one-time CAP_NET_ADMIN access via pkexec"
              >
                <ShieldIcon size={12} />
                <span>
                  {persistentCapBusy ? "Enabling..." : "Enable Persistent TUN"}
                </span>
              </button>
            )}
          </div>
        ) : (
          <div className="env-bar">
            <div className="env-bar__header">
              <button
                type="button"
                className="env-bar__toggle"
                onClick={() => setEnvExpanded((v) => !v)}
                aria-expanded={envExpanded}
                aria-controls="cli-env-snippet-panel"
              >
                <TerminalIcon size={13} />
                <span>Shell Proxy Snippet</span>
                {!proxyCaps.auto_supported && (
                  <span className="env-tag">manual-env</span>
                )}
                {envExpanded ? (
                  <ChevronUpIcon size={13} />
                ) : (
                  <ChevronDownIcon size={13} />
                )}
              </button>

              <button
                type="button"
                className={`copy-pill ${copied ? "is-copied" : ""}`}
                onClick={handleCopyEnv}
                aria-label="Copy shell proxy environment variables"
              >
                {copied ? <CheckIcon size={12} /> : <CopyIcon size={12} />}
                <span>{copied ? "Copied" : "Copy"}</span>
              </button>
            </div>

            {envExpanded && (
              <div id="cli-env-snippet-panel" className="env-bar__body">
                <pre className="env-bar__code" dir="ltr">
                  <code>{envSnippet}</code>
                </pre>
              </div>
            )}
          </div>
        )}
      </div>

      <div className="card ctrl-card ctrl-card--between">
        <div className="routing-row">
          <div className="routing-row__info">
            <span id="bypass-iran-label" className="routing-row__title">
              Bypass Iran &amp; LAN
            </span>
            <span className="routing-row__desc">
              Direct domestic routes (<code dir="ltr">*.ir</code>) &amp;{" "}
              <code dir="ltr">RFC1918</code> subnets
            </span>
          </div>
          <button
            type="button"
            role="switch"
            aria-checked={bypassChecked}
            aria-labelledby="bypass-iran-label"
            className={`switch ${bypassChecked ? "is-checked" : ""}`}
            disabled={!activeProfile || bypassBusy}
            onClick={() => onToggleBypass(!bypassChecked)}
          >
            <span className="switch__thumb" />
          </button>
        </div>

        <div className="ctrl-card__meta">
          <span>
            {mode === "tun"
              ? `Persistent TUN: ${tunCaps.has_persistent_cap ? "Enabled" : tunCaps.requires_elevation ? "On-demand" : "Direct"}`
              : `Auto-Proxy: ${proxyCaps.auto_supported ? "Active" : "Manual env"}`}
          </span>
          <span className={bypassChecked ? "is-ok" : "is-muted"}>
            {bypassChecked ? "Bypass Active" : "All Traffic Tunnelled"}
          </span>
        </div>
      </div>
    </section>
  );
}
