import { useEffect, useState } from "react";
import type { ThemeId } from "../themes";
import { copyToClipboard } from "../utils/format";
import {
  CheckIcon,
  CopyIcon,
  LockIcon,
  RotateCcwIcon,
  TerminalIcon,
} from "./Icons";
import { ThemePicker } from "./ThemePicker";

interface FooterBarProps {
  logsOpen: boolean;
  unreadSeverity: "none" | "warn" | "error";
  unreadCount: number;
  restoringNetwork: boolean;
  tunEnabled?: boolean;
  envSnippet: string;
  vaultBackend: "keyring" | "encrypted-file";
  vaultLocked: boolean;
  themeId: ThemeId;
  onToggleLogs: () => void;
  onRestoreNetwork: () => void;
  onSelectTheme: (id: ThemeId) => void;
}

export function FooterBar({
  logsOpen,
  unreadSeverity,
  unreadCount,
  restoringNetwork,
  tunEnabled = false,
  envSnippet,
  vaultBackend,
  vaultLocked,
  themeId,
  onToggleLogs,
  onRestoreNetwork,
  onSelectTheme,
}: FooterBarProps) {
  const [copiedEnv, setCopiedEnv] = useState(false);

  useEffect(() => {
    if (!copiedEnv) {
      return undefined;
    }
    const timer = window.setTimeout(() => setCopiedEnv(false), 1800);
    return () => window.clearTimeout(timer);
  }, [copiedEnv]);

  const handleCopyEnv = async () => {
    const ok = await copyToClipboard(envSnippet);
    if (ok) {
      setCopiedEnv(true);
    }
  };

  const vaultLabel = vaultLocked
    ? "Vault Locked"
    : vaultBackend === "keyring"
      ? "Vault: Keyring"
      : "Vault: Unlocked";

  return (
    <footer className="footer-bar">
      <div className="footer-bar__left">
        <button
          type="button"
          className={`btn btn--surface footer-bar__logs-btn ${logsOpen ? "is-open" : ""}`}
          onClick={onToggleLogs}
          aria-expanded={logsOpen}
          aria-controls="diagnostic-log-drawer"
        >
          <TerminalIcon size={14} />
          <span>Diagnostic Logs</span>
          {unreadSeverity !== "none" && (
            <span
              className={`unread-dot unread-dot--${unreadSeverity}`}
              title={`${unreadCount} unread warning/error log${unreadCount === 1 ? "" : "s"}`}
              aria-label={`${unreadCount} unread warnings or errors`}
            />
          )}
        </button>

        <button
          type="button"
          className={`btn btn--surface ${copiedEnv ? "is-copied-btn" : ""}`}
          onClick={() => void handleCopyEnv()}
          title="Copy shell proxy export commands"
        >
          {copiedEnv ? <CheckIcon size={14} /> : <CopyIcon size={14} />}
          <span>{copiedEnv ? "Copied Env" : "Copy Env"}</span>
        </button>

        <span
          className="vault-pill"
          title="Credential storage status"
        >
          <LockIcon size={13} />
          <span>{vaultLabel}</span>
        </span>

        <ThemePicker themeId={themeId} onSelectTheme={onSelectTheme} />
      </div>

      <button
        type="button"
        className="btn btn--panic"
        onClick={onRestoreNetwork}
        disabled={restoringNetwork}
        title={
          tunEnabled
            ? "Idempotently restore OS routes, DNS, and system proxy settings"
            : "Idempotently restore OS system proxy settings"
        }
      >
        <RotateCcwIcon size={14} />
        <span>{restoringNetwork ? "Restoring..." : "Restore Network"}</span>
      </button>
    </footer>
  );
}
