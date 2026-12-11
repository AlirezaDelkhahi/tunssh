import type { ProfileView, TunnelState } from "../api/bridge";
import {
  EditIcon,
  PlusIcon,
  ShareIcon,
} from "./Icons";

interface SidebarRailProps {
  profiles: ProfileView[];
  activeProfile: ProfileView | null;
  tunnelState: TunnelState;
  activeRttMs: number;
  disabled: boolean;
  onSelectProfile: (profileID: string) => void;
  onNewProfile: () => void;
  onEditProfile: () => void;
  onOpenShare: () => void;
}

function getProfileTag(profile: ProfileView): {
  label: string;
  variant: "reality" | "tls" | "vless" | "ssh";
} {
  if ((profile.protocol ?? "ssh") === "vless") {
    const sec = profile.vless?.security ?? "none";
    if (sec === "reality") {
      return { label: "REALITY", variant: "reality" };
    }
    if (sec === "tls") {
      return { label: "VLESS+TLS", variant: "tls" };
    }
    return { label: "VLESS", variant: "vless" };
  }
  return {
    label: profile.auth_type === "key" ? "SSH KEY" : "SSH PAM",
    variant: "ssh",
  };
}

export function SidebarRail({
  profiles,
  activeProfile,
  tunnelState,
  activeRttMs,
  disabled,
  onSelectProfile,
  onNewProfile,
  onEditProfile,
  onOpenShare,
}: SidebarRailProps) {
  const brandDotClass =
    tunnelState === "connected"
      ? "is-connected"
      : tunnelState === "connecting" || tunnelState === "reconnecting"
        ? "is-connecting"
        : tunnelState === "error"
          ? "is-error"
          : "is-idle";

  return (
    <aside className="sidebar-rail" aria-label="Connection profiles">
      <div className="sidebar-rail__top">
        <div className="brand-lockup">
          <span className={`brand-led ${brandDotClass}`} aria-hidden="true" />
          <span className="brand-name">tunssh</span>
        </div>
        <span className="brand-count">{profiles.length} profiles</span>
      </div>

      <div className="sidebar-rail__head">
        <span className="sidebar-rail__label">Profiles</span>
        <button
          type="button"
          className="rail-new-btn"
          onClick={onNewProfile}
          title="Add SSH or VLESS profile"
        >
          <PlusIcon size={13} />
          <span>New</span>
        </button>
      </div>

      <div
        className="rail-list"
        role="listbox"
        aria-label="Saved connection profiles"
      >
        {profiles.length === 0 ? (
          <div className="rail-empty">
            <p className="rail-empty__title">No profiles yet</p>
            <p className="rail-empty__sub">
              Add an SSH server or import a VLESS link to begin.
            </p>
          </div>
        ) : (
          profiles.map((profile) => {
            const isSelected = activeProfile?.id === profile.id;
            const isLiveOnProfile =
              isSelected && tunnelState === "connected" && activeRttMs > 0;
            const tag = getProfileTag(profile);
            const warnLatency = isLiveOnProfile && activeRttMs >= 110;

            return (
              <button
                key={profile.id}
                type="button"
                role="option"
                aria-selected={isSelected}
                disabled={disabled && !isSelected}
                title={
                  disabled && !isSelected
                    ? "Disconnect before switching profiles"
                    : `${profile.name} (${profile.host}:${profile.port})`
                }
                className={`rail-item ${isSelected ? "is-active" : ""}`}
                onClick={() => {
                  if (!disabled && profile.id !== activeProfile?.id) {
                    onSelectProfile(profile.id);
                  }
                }}
              >
                <div className="rail-item__main">
                  <span className="rail-item__name">{profile.name}</span>
                  <span className="rail-item__host" dir="ltr">
                    {profile.host}:{profile.port}
                  </span>
                </div>
                <div className="rail-item__meta">
                  <span className={`rail-proto rail-proto--${tag.variant}`}>
                    {tag.label}
                  </span>
                  <span
                    className={`rail-ping ${isLiveOnProfile ? (warnLatency ? "is-warn" : "is-live") : ""}`}
                    dir="ltr"
                  >
                    {isLiveOnProfile
                      ? `${activeRttMs} ms`
                      : profile.preferred_mode === "tun"
                        ? "TUN"
                        : "Proxy"}
                  </span>
                </div>
              </button>
            );
          })
        )}
      </div>

      <div className="sidebar-rail__foot">
        <button
          type="button"
          className="btn btn--surface rail-foot-btn"
          onClick={onEditProfile}
          disabled={!activeProfile}
          title={
            activeProfile
              ? "Edit active profile"
              : "Select or create a profile first"
          }
        >
          <EditIcon size={14} />
          <span>Edit</span>
        </button>
        <button
          type="button"
          className="btn btn--surface rail-foot-btn"
          onClick={onOpenShare}
          title="Export QR / Share link or import from clipboard"
        >
          <ShareIcon size={14} />
          <span>Share QR</span>
        </button>
      </div>
    </aside>
  );
}
