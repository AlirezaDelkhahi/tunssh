import { useEffect, useRef, useState, type ClipboardEvent, type FormEvent, type KeyboardEvent as ReactKeyboardEvent } from "react";
import {
  api,
  formatBridgeError,
  type ProfileView,
  type SaveProfileRequest,
  type TunnelProtocol,
  type VLESSConfig,
} from "../api/bridge";
import {
  CloseIcon,
  EyeIcon,
  EyeOffIcon,
  FolderOpenIcon,
  KeyIcon,
  LockIcon,
  ShieldCheckIcon,
  TrashIcon,
} from "./Icons";

interface ProfileModalProps {
  open: boolean;
  profile: ProfileView | null;
  tunEnabled?: boolean;
  onClose: () => void;
  onSave: (req: SaveProfileRequest) => Promise<void>;
  onDelete: (profileID: string) => Promise<void>;
  onClearHostKey: (profileID: string) => Promise<ProfileView>;
  onPickPrivateKey: () => Promise<string>;
}

const SSH_PORT_PRESETS = [
  { port: 22, label: "22 (Default)" },
  { port: 443, label: "443 (TLS Port)" },
  { port: 2053, label: "2053 (Alt)" },
] as const;

const VLESS_PORT_PRESETS = [
  { port: 443, label: "443 (HTTPS / Reality)" },
  { port: 2053, label: "2053" },
  { port: 8443, label: "8443" },
] as const;

const VLESS_NETWORKS: Array<{
  value: VLESSConfig["network"];
  label: string;
}> = [
  { value: "tcp", label: "TCP" },
  { value: "ws", label: "WS" },
  { value: "grpc", label: "gRPC" },
  { value: "httpupgrade", label: "HTTPUpgrade" },
  { value: "xhttp", label: "XHTTP" },
];

const UTLS_FINGERPRINTS = [
  { value: "chrome", label: "chrome" },
  { value: "firefox", label: "firefox" },
  { value: "safari", label: "safari" },
  { value: "ios", label: "ios" },
  { value: "edge", label: "edge" },
  { value: "random", label: "random" },
  { value: "randomized", label: "randomized" },
  { value: "", label: "Default (None)" },
] as const;

const XHTTP_MODES = ["", "auto", "packet-up", "stream-up", "stream-one"] as const;
const GRPC_MODES = ["", "gun", "multi"] as const;

const UUID_REGEX =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const HEX_REGEX = /^[0-9a-f]+$/i;

function isRealitySupportedNetwork(net: VLESSConfig["network"]): boolean {
  return net === "tcp" || net === "grpc" || net === "xhttp";
}

export function ProfileModal({
  open,
  profile,
  tunEnabled = false,
  onClose,
  onSave,
  onDelete,
  onClearHostKey,
  onPickPrivateKey,
}: ProfileModalProps) {
  const isEdit = Boolean(profile);

  const [protocol, setProtocol] = useState<TunnelProtocol>("ssh");
  const [name, setName] = useState("");
  const [host, setHost] = useState("");
  const [portInput, setPortInput] = useState("22");

  // SSH fields
  const [username, setUsername] = useState("");
  const [authType, setAuthType] = useState<"password" | "key">("password");
  const [password, setPassword] = useState("");
  const [showPassword, setShowPassword] = useState(false);
  const [privateKey, setPrivateKey] = useState("");
  const [keyPassphrase, setKeyPassphrase] = useState("");
  const [showKeyPassphrase, setShowKeyPassphrase] = useState(false);

  // VLESS fields
  const [vlessQuickUri, setVlessQuickUri] = useState("");
  const [parsingUri, setParsingUri] = useState(false);
  const [parseFeedback, setParseFeedback] = useState<{
    tone: "ok" | "error";
    text: string;
  } | null>(null);
  const [vlessUuid, setVlessUuid] = useState("");
  const [showVlessUuid, setShowVlessUuid] = useState(false);
  const [vlessSecurity, setVlessSecurity] =
    useState<VLESSConfig["security"]>("reality");
  const [vlessNetwork, setVlessNetwork] =
    useState<VLESSConfig["network"]>("tcp");
  const [vlessFlow, setVlessFlow] = useState<string>("xtls-rprx-vision");
  const [vlessSni, setVlessSni] = useState("");
  const [vlessFingerprint, setVlessFingerprint] = useState("chrome");
  const [vlessPublicKey, setVlessPublicKey] = useState("");
  const [vlessShortId, setVlessShortId] = useState("");
  const [vlessSpiderX, setVlessSpiderX] = useState("/");
  const [vlessAlpn, setVlessAlpn] = useState("");
  const [vlessHostHeader, setVlessHostHeader] = useState("");
  const [vlessPath, setVlessPath] = useState("");
  const [vlessServiceName, setVlessServiceName] = useState("");
  const [vlessMode, setVlessMode] = useState("");
  const [vlessAllowInsecure, setVlessAllowInsecure] = useState(false);
  const [vlessEnableUdp, setVlessEnableUdp] = useState(true);

  // Shared routing fields
  const [bypassIranLAN, setBypassIranLAN] = useState(true);
  const [preferredMode, setPreferredMode] = useState<"proxy" | "tun">("proxy");

  const [saving, setSaving] = useState(false);
  const [clearingKey, setClearingKey] = useState(false);
  const [confirmDelete, setConfirmDelete] = useState(false);
  const [deleting, setDeleting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const nameRef = useRef<HTMLInputElement>(null);

  const profileId = profile?.id ?? null;

  const resetVlessDefaults = () => {
    setVlessQuickUri("");
    setParsingUri(false);
    setParseFeedback(null);
    setVlessUuid("");
    setShowVlessUuid(false);
    setVlessSecurity("reality");
    setVlessNetwork("tcp");
    setVlessFlow("xtls-rprx-vision");
    setVlessSni("");
    setVlessFingerprint("chrome");
    setVlessPublicKey("");
    setVlessShortId("");
    setVlessSpiderX("/");
    setVlessAlpn("");
    setVlessHostHeader("");
    setVlessPath("");
    setVlessServiceName("");
    setVlessMode("");
    setVlessAllowInsecure(false);
    setVlessEnableUdp(true);
  };

  useEffect(() => {
    if (!open) {
      return;
    }
    setError(null);
    setConfirmDelete(false);
    setShowPassword(false);
    setShowKeyPassphrase(false);
    setShowVlessUuid(false);
    setPassword("");
    setPrivateKey("");
    setKeyPassphrase("");
    setVlessQuickUri("");
    setParsingUri(false);
    setParseFeedback(null);

    if (profile) {
      const profProto: TunnelProtocol =
        profile.protocol === "vless" ? "vless" : "ssh";
      setProtocol(profProto);
      setName(profile.name);
      setHost(profile.host);
      setPortInput(
        String(profile.port || (profProto === "vless" ? 443 : 22)),
      );
      setUsername(profile.username);
      setAuthType(profile.auth_type);
      setBypassIranLAN(profile.bypass_iran_lan);
      setPreferredMode(profile.preferred_mode === "tun" ? "tun" : "proxy");

      if (profProto === "vless" && profile.vless) {
        const v = profile.vless;
        setVlessUuid("");
        setVlessSecurity(v.security || "none");
        setVlessNetwork(v.network || "tcp");
        setVlessFlow(v.flow ?? "");
        setVlessSni(v.sni ?? "");
        setVlessFingerprint(v.fingerprint ?? "");
        setVlessPublicKey(v.public_key ?? "");
        setVlessShortId(v.short_id ?? "");
        setVlessSpiderX(v.spider_x ?? "");
        setVlessAlpn((v.alpn ?? []).join(", "));
        setVlessHostHeader(v.host ?? "");
        setVlessPath(v.path ?? "");
        setVlessServiceName(v.service_name ?? "");
        setVlessMode(v.mode ?? "");
        setVlessAllowInsecure(Boolean(v.allow_insecure));
        setVlessEnableUdp(v.enable_udp ?? true);
      } else {
        resetVlessDefaults();
      }
    } else {
      setProtocol("ssh");
      setName("");
      setHost("");
      setPortInput("22");
      setUsername("");
      setAuthType("password");
      setBypassIranLAN(true);
      setPreferredMode("proxy");
      resetVlessDefaults();
    }

    const id = window.setTimeout(() => nameRef.current?.focus(), 20);
    return () => window.clearTimeout(id);
    // Intentionally re-initialize form only when modal opens or switches profile ID.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open, profileId]);

  useEffect(() => {
    if (!open) {
      return undefined;
    }
    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape" && !saving && !deleting) {
        onClose();
      }
    };
    document.addEventListener("keydown", handleKeyDown);
    return () => document.removeEventListener("keydown", handleKeyDown);
  }, [open, saving, deleting, onClose]);

  if (!open) {
    return null;
  }

  const handleProtocolSwitch = (next: TunnelProtocol) => {
    if (isEdit || next === protocol) {
      return;
    }
    setError(null);
    setParseFeedback(null);
    setProtocol(next);
    if (next === "vless") {
      if (!portInput.trim() || portInput.trim() === "22") {
        setPortInput("443");
      }
      if (!vlessSecurity) {
        setVlessSecurity("reality");
      }
      if (!vlessNetwork) {
        setVlessNetwork("tcp");
      }
    } else if (!portInput.trim() || portInput.trim() === "443") {
      setPortInput("22");
    }
  };

  const handleParseVlessUri = async (rawInput?: string) => {
    const uri = (rawInput ?? vlessQuickUri).trim();
    if (!uri) {
      setParseFeedback({
        tone: "error",
        text: "Paste a vless:// link first.",
      });
      return;
    }
    setParsingUri(true);
    setParseFeedback(null);
    setError(null);
    try {
      const parsed = await api.ParseVLESSURI(uri);
      const v = parsed.vless;
      setName(parsed.name || `${parsed.host}:${parsed.port}`);
      setHost(parsed.host);
      setPortInput(String(parsed.port || 443));
      setVlessUuid(parsed.vless_uuid || "");
      setVlessSecurity(v.security || "none");
      setVlessNetwork(v.network || "tcp");
      setVlessFlow(v.flow ?? "");
      setVlessSni(v.sni ?? "");
      setVlessFingerprint(v.fingerprint ?? "");
      setVlessPublicKey(v.public_key ?? "");
      setVlessShortId(v.short_id ?? "");
      setVlessSpiderX(v.spider_x ?? "");
      setVlessAlpn((v.alpn ?? []).join(", "));
      setVlessHostHeader(v.host ?? "");
      setVlessPath(v.path ?? "");
      setVlessServiceName(v.service_name ?? "");
      setVlessMode(v.mode ?? "");
      setVlessAllowInsecure(Boolean(v.allow_insecure));
      setVlessEnableUdp(v.enable_udp ?? true);
      setParseFeedback({
        tone: "ok",
        text: `Parsed VLESS ${v.security.toUpperCase()} (${v.network.toUpperCase()}) link — review fields and save.`,
      });
    } catch (err) {
      setParseFeedback({
        tone: "error",
        text: formatBridgeError(err),
      });
    } finally {
      setParsingUri(false);
    }
  };

  const handleQuickUriPaste = (e: ClipboardEvent<HTMLInputElement>) => {
    const pasted = e.clipboardData.getData("text");
    if (pasted && pasted.trim().toLowerCase().startsWith("vless://")) {
      e.preventDefault();
      const trimmed = pasted.trim();
      setVlessQuickUri(trimmed);
      void handleParseVlessUri(trimmed);
    }
  };

  const handleQuickUriKeyDown = (e: ReactKeyboardEvent<HTMLInputElement>) => {
    if (e.key === "Enter") {
      e.preventDefault();
      void handleParseVlessUri();
    }
  };

  const handleSecurityChange = (nextSec: VLESSConfig["security"]) => {
    setVlessSecurity(nextSec);
    if (nextSec === "reality") {
      if (!isRealitySupportedNetwork(vlessNetwork)) {
        setVlessNetwork("tcp");
      }
      if (!vlessFingerprint) {
        setVlessFingerprint("chrome");
      }
      if (!vlessSpiderX) {
        setVlessSpiderX("/");
      }
    }
    if (nextSec === "none") {
      setVlessFlow("");
    }
  };

  const handleNetworkChange = (nextNet: VLESSConfig["network"]) => {
    if (vlessSecurity === "reality" && !isRealitySupportedNetwork(nextNet)) {
      return;
    }
    setVlessNetwork(nextNet);
    if (nextNet !== "tcp") {
      setVlessFlow("");
    }
    if (nextNet !== "xhttp" && nextNet !== "grpc") {
      setVlessMode("");
    }
  };

  const handleBrowseKey = async () => {
    setError(null);
    try {
      const pem = await onPickPrivateKey();
      if (pem) {
        setPrivateKey(pem);
      }
    } catch (err) {
      setError(formatBridgeError(err));
    }
  };

  const handleClearHostKey = async () => {
    if (!profile) {
      return;
    }
    setClearingKey(true);
    setError(null);
    try {
      await onClearHostKey(profile.id);
    } catch (err) {
      setError(formatBridgeError(err));
    } finally {
      setClearingKey(false);
    }
  };

  const handleDelete = async () => {
    if (!profile) {
      return;
    }
    if (!confirmDelete) {
      setConfirmDelete(true);
      return;
    }
    setDeleting(true);
    setError(null);
    try {
      await onDelete(profile.id);
      onClose();
    } catch (err) {
      setError(formatBridgeError(err));
    } finally {
      setDeleting(false);
    }
  };

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);

    const trimmedName = name.trim();
    const trimmedHost = host.trim();
    const parsedPort = Number.parseInt(portInput, 10);

    if (!trimmedName) {
      setError("Profile name is required.");
      return;
    }
    if (!trimmedHost) {
      setError("Host or IP address is required.");
      return;
    }
    if (!Number.isInteger(parsedPort) || parsedPort < 1 || parsedPort > 65535) {
      setError("Port must be a number between 1 and 65535.");
      return;
    }

    if (protocol === "vless") {
      const trimmedUuid = vlessUuid.trim();
      const hasExistingVlessSecret = Boolean(
        profile?.has_secret && (profile.protocol ?? "ssh") === "vless",
      );
      let keepExistingSecrets = false;

      if (trimmedUuid.length > 0) {
        if (!UUID_REGEX.test(trimmedUuid)) {
          setError(
            "VLESS UUID must be a valid UUID (e.g. 550e8400-e29b-41d4-a716-446655440000).",
          );
          return;
        }
        keepExistingSecrets = false;
      } else if (isEdit && hasExistingVlessSecret) {
        keepExistingSecrets = true;
      } else {
        setError("VLESS UUID is required.");
        return;
      }

      if (
        vlessSecurity === "reality" &&
        !isRealitySupportedNetwork(vlessNetwork)
      ) {
        setError("Reality security only supports TCP, gRPC, or XHTTP transports.");
        return;
      }

      const trimmedSni = vlessSni.trim();
      const trimmedPbk = vlessPublicKey.trim();
      const trimmedSid = vlessShortId.trim().toLowerCase();
      const trimmedSpx = vlessSpiderX.trim();

      if (vlessSecurity === "reality") {
        if (!trimmedSni) {
          setError("Reality security requires an SNI (Server Name).");
          return;
        }
        if (!trimmedPbk) {
          setError("Reality security requires a Public Key (pbk).");
          return;
        }
        if (trimmedSid) {
          if (
            trimmedSid.length > 16 ||
            trimmedSid.length % 2 !== 0 ||
            !HEX_REGEX.test(trimmedSid)
          ) {
            setError(
              "Reality Short ID (sid) must be an even-length hex string up to 16 characters.",
            );
            return;
          }
        }
        if (trimmedSpx && !trimmedSpx.startsWith("/")) {
          setError("Reality SpiderX must start with '/'.");
          return;
        }
      }

      const alpnList = vlessAlpn
        .split(",")
        .map((s) => s.trim())
        .filter(Boolean);

      const supportsFlow =
        vlessNetwork === "tcp" && vlessSecurity !== "none";
      const supportsHostPath =
        vlessNetwork === "ws" ||
        vlessNetwork === "httpupgrade" ||
        vlessNetwork === "xhttp";
      const supportsMode =
        vlessNetwork === "xhttp" || vlessNetwork === "grpc";

      const vlessConfig: VLESSConfig = {
        flow: supportsFlow ? vlessFlow : "",
        encryption: "none",
        network: vlessNetwork,
        security: vlessSecurity,
        sni: vlessSecurity !== "none" ? trimmedSni : "",
        fingerprint: vlessSecurity !== "none" ? vlessFingerprint.trim() : "",
        public_key: vlessSecurity === "reality" ? trimmedPbk : "",
        short_id: vlessSecurity === "reality" ? trimmedSid : "",
        spider_x: vlessSecurity === "reality" ? trimmedSpx : "",
        alpn:
          vlessSecurity === "tls" && alpnList.length > 0
            ? alpnList
            : undefined,
        host: supportsHostPath ? vlessHostHeader.trim() : "",
        path: supportsHostPath ? vlessPath.trim() : "",
        service_name: vlessNetwork === "grpc" ? vlessServiceName.trim() : "",
        mode: supportsMode ? vlessMode.trim() : "",
        allow_insecure: vlessSecurity === "tls" ? vlessAllowInsecure : false,
        enable_udp: vlessEnableUdp,
      };

      const req: SaveProfileRequest = {
        id: profile?.id,
        name: trimmedName,
        host: trimmedHost,
        port: parsedPort,
        protocol: "vless",
        username: "",
        auth_type: "password",
        bypass_iran_lan: bypassIranLAN,
        preferred_mode: preferredMode,
        vless_uuid: keepExistingSecrets ? "" : trimmedUuid,
        vless: vlessConfig,
        keep_existing_secrets: keepExistingSecrets,
      };

      setSaving(true);
      try {
        await onSave(req);
        onClose();
      } catch (err) {
        setError(formatBridgeError(err));
      } finally {
        setSaving(false);
      }
      return;
    }

    // SSH submission
    const trimmedUser = username.trim();
    if (!trimmedUser) {
      setError("SSH username is required.");
      return;
    }

    const sameAuthType = Boolean(
      profile &&
        (profile.protocol ?? "ssh") === "ssh" &&
        profile.auth_type === authType,
    );
    const hasExistingSecret = Boolean(profile?.has_secret && sameAuthType);

    let keepExistingSecrets = false;

    if (authType === "password") {
      if (password.length > 0) {
        keepExistingSecrets = false;
      } else if (hasExistingSecret) {
        keepExistingSecrets = true;
      } else {
        setError("Password is required for Password / PAM authentication.");
        return;
      }
    } else {
      const hasNewKey = privateKey.trim().length > 0;
      if (hasNewKey) {
        keepExistingSecrets = false;
      } else if (hasExistingSecret && keyPassphrase.length === 0) {
        keepExistingSecrets = true;
      } else if (hasExistingSecret && keyPassphrase.length > 0) {
        setError(
          "Paste the SSH private key when setting a new key passphrase.",
        );
        return;
      } else {
        setError("SSH private key (PEM / OpenSSH format) is required.");
        return;
      }
    }

    const req: SaveProfileRequest = {
      id: profile?.id,
      name: trimmedName,
      host: trimmedHost,
      port: parsedPort,
      protocol: "ssh",
      username: trimmedUser,
      auth_type: authType,
      bypass_iran_lan: bypassIranLAN,
      preferred_mode: preferredMode,
      password: authType === "password" && !keepExistingSecrets ? password : "",
      private_key:
        authType === "key" && !keepExistingSecrets ? privateKey.trim() : "",
      key_passphrase:
        authType === "key" && !keepExistingSecrets ? keyPassphrase : "",
      vless: null,
      keep_existing_secrets: keepExistingSecrets,
    };

    setSaving(true);
    try {
      await onSave(req);
      onClose();
    } catch (err) {
      setError(formatBridgeError(err));
    } finally {
      setSaving(false);
    }
  };

  const currentPortNum = Number.parseInt(portInput, 10);
  const portPresets =
    protocol === "vless" ? VLESS_PORT_PRESETS : SSH_PORT_PRESETS;
  const hasExistingVlessSecret = Boolean(
    isEdit && profile?.has_secret && (profile?.protocol ?? "ssh") === "vless",
  );
  const showHostPathFields =
    vlessNetwork === "ws" ||
    vlessNetwork === "httpupgrade" ||
    vlessNetwork === "xhttp";

  return (
    <div
      className="modal-backdrop"
      role="presentation"
      onMouseDown={(e) => {
        if (e.target === e.currentTarget && !saving && !deleting) {
          onClose();
        }
      }}
    >
      <div
        className="modal-card"
        role="dialog"
        aria-modal="true"
        aria-labelledby="profile-modal-title"
      >
        <div className="modal-header">
          <div className="modal-title-group">
            <span
              className={`badge-icon ${protocol === "vless" ? "badge-icon--emerald" : "badge-icon--blue"}`}
            >
              {protocol === "vless" ? (
                <ShieldCheckIcon size={15} />
              ) : (
                <KeyIcon size={15} />
              )}
            </span>
            <div>
              <h2 id="profile-modal-title" className="modal-title">
                {isEdit
                  ? protocol === "vless"
                    ? "Edit VLESS Profile"
                    : "Edit SSH Profile"
                  : "New Tunnel Profile"}
              </h2>
              <p className="modal-subtitle">
                Credentials stay strictly inside OS Keyring / encrypted vault
              </p>
            </div>
          </div>
          <button
            type="button"
            className="icon-btn icon-btn--ghost"
            onClick={onClose}
            disabled={saving || deleting}
            aria-label="Close modal"
          >
            <CloseIcon size={15} />
          </button>
        </div>

        <form className="modal-body modal-body--scroll" onSubmit={handleSubmit}>
          <div className="field">
            <div className="field__label-row">
              <span className="field__label">Tunnel Protocol</span>
              {isEdit && (
                <span className="mini-tag" title="Protocol cannot be changed on an existing profile">
                  Locked ({protocol.toUpperCase()})
                </span>
              )}
            </div>
            <div
              className={`segmented segmented--sm ${isEdit ? "is-locked" : ""}`}
              role="radiogroup"
              aria-label="Tunnel protocol"
            >
              <button
                type="button"
                role="radio"
                aria-checked={protocol === "ssh"}
                disabled={isEdit}
                className={`segmented__btn ${protocol === "ssh" ? "is-active" : ""}`}
                onClick={() => handleProtocolSwitch("ssh")}
              >
                SSH
              </button>
              <button
                type="button"
                role="radio"
                aria-checked={protocol === "vless"}
                disabled={isEdit}
                className={`segmented__btn ${protocol === "vless" ? "is-active" : ""}`}
                onClick={() => handleProtocolSwitch("vless")}
              >
                VLESS
              </button>
            </div>
          </div>

          {protocol === "vless" && (
            <div className="vless-quick-import">
              <div className="field__label-row">
                <label htmlFor="vless-quick-uri" className="field__label">
                  Quick Import <code dir="ltr">vless://</code> Link
                </label>
                <span className="field__hint">Paste URI to auto-fill</span>
              </div>
              <div className="quick-import-row">
                <input
                  id="vless-quick-uri"
                  type="text"
                  className="input input--mono"
                  dir="ltr"
                  value={vlessQuickUri}
                  onChange={(e) => setVlessQuickUri(e.target.value)}
                  onPaste={handleQuickUriPaste}
                  onKeyDown={handleQuickUriKeyDown}
                  placeholder="vless://uuid@host:443?security=reality&..."
                  autoCapitalize="none"
                  autoCorrect="off"
                  spellCheck={false}
                />
                <button
                  type="button"
                  className="btn btn--sm btn--surface"
                  onClick={() => void handleParseVlessUri()}
                  disabled={parsingUri || !vlessQuickUri.trim()}
                >
                  {parsingUri ? "Parsing..." : "Parse Link"}
                </button>
              </div>
              {parseFeedback && (
                <p
                  className={`quick-import-feedback ${
                    parseFeedback.tone === "ok"
                      ? "quick-import-feedback--ok"
                      : "quick-import-feedback--error"
                  }`}
                  role={parseFeedback.tone === "error" ? "alert" : "status"}
                >
                  {parseFeedback.text}
                </p>
              )}
            </div>
          )}

          <div className="field">
            <label htmlFor="profile-name" className="field__label">
              Profile Name
            </label>
            <input
              ref={nameRef}
              id="profile-name"
              type="text"
              className="input"
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder={protocol === "vless" ? "e.g. NL-Reality" : "e.g. DE-443"}
              maxLength={80}
            />
          </div>

          <div className="field-row">
            <div className="field field--grow">
              <label htmlFor="profile-host" className="field__label">
                Host / IP
              </label>
              <input
                id="profile-host"
                type="text"
                className="input input--mono"
                dir="ltr"
                value={host}
                onChange={(e) => setHost(e.target.value)}
                placeholder="vps.example.com"
                autoCapitalize="none"
                autoCorrect="off"
                spellCheck={false}
              />
            </div>

            <div className="field field--port">
              <label htmlFor="profile-port" className="field__label">
                Port
              </label>
              <input
                id="profile-port"
                type="number"
                className="input input--mono"
                dir="ltr"
                min={1}
                max={65535}
                value={portInput}
                onChange={(e) => setPortInput(e.target.value)}
              />
            </div>
          </div>

          <div className="port-hints">
            <div className="port-hints__chips" role="group" aria-label="Quick port presets">
              {portPresets.map((preset) => (
                <button
                  key={preset.port}
                  type="button"
                  className={`port-chip ${currentPortNum === preset.port ? "is-active" : ""}`}
                  onClick={() => setPortInput(String(preset.port))}
                >
                  {preset.label}
                </button>
              ))}
            </div>
            {protocol === "ssh" && (
              <span className="field__hint">
                Iranian ISPs frequently throttle port 22 — ports 443 or 2053 are recommended.
              </span>
            )}
          </div>

          {protocol === "vless" ? (
            <>
              <div className="field">
                <label htmlFor="vless-uuid" className="field__label">
                  UUID
                </label>
                <div className="input-with-addon">
                  <input
                    id="vless-uuid"
                    type={showVlessUuid ? "text" : "password"}
                    className="input input--mono"
                    dir="ltr"
                    value={vlessUuid}
                    onChange={(e) => setVlessUuid(e.target.value)}
                    placeholder={
                      hasExistingVlessSecret
                        ? "Stored in vault — leave blank to keep existing"
                        : "550e8400-e29b-41d4-a716-446655440000"
                    }
                    autoComplete="off"
                    autoCapitalize="none"
                    autoCorrect="off"
                    spellCheck={false}
                  />
                  <button
                    type="button"
                    className="input-addon-btn"
                    onClick={() => setShowVlessUuid((v) => !v)}
                    aria-label={showVlessUuid ? "Hide UUID" : "Show UUID"}
                  >
                    {showVlessUuid ? <EyeOffIcon size={15} /> : <EyeIcon size={15} />}
                  </button>
                </div>
              </div>

              <div className="field">
                <span className="field__label">Security</span>
                <div
                  className="segmented segmented--sm segmented--3"
                  role="radiogroup"
                  aria-label="VLESS security"
                >
                  {(
                    [
                      { value: "reality", label: "Reality" },
                      { value: "tls", label: "TLS" },
                      { value: "none", label: "None" },
                    ] as const
                  ).map((opt) => (
                    <button
                      key={opt.value}
                      type="button"
                      role="radio"
                      aria-checked={vlessSecurity === opt.value}
                      className={`segmented__btn ${vlessSecurity === opt.value ? "is-active" : ""}`}
                      onClick={() => handleSecurityChange(opt.value)}
                    >
                      {opt.label}
                    </button>
                  ))}
                </div>
              </div>

              <div className="field">
                <span className="field__label">Transport</span>
                <div
                  className="transport-pills"
                  role="radiogroup"
                  aria-label="VLESS transport network"
                >
                  {VLESS_NETWORKS.map((net) => {
                    const unsupportedForReality =
                      vlessSecurity === "reality" &&
                      !isRealitySupportedNetwork(net.value);
                    return (
                      <button
                        key={net.value}
                        type="button"
                        role="radio"
                        aria-checked={vlessNetwork === net.value}
                        disabled={unsupportedForReality}
                        title={
                          unsupportedForReality
                            ? "Reality does not support WS or HTTPUpgrade"
                            : net.label
                        }
                        className={`transport-pill ${vlessNetwork === net.value ? "is-active" : ""}`}
                        onClick={() => handleNetworkChange(net.value)}
                      >
                        {net.label}
                      </button>
                    );
                  })}
                </div>
                {vlessSecurity === "reality" && (
                  <span className="field__hint">
                    Reality supports TCP, gRPC, and XHTTP transports.
                  </span>
                )}
              </div>

              {vlessNetwork === "tcp" && vlessSecurity !== "none" && (
                <div className="field">
                  <span className="field__label">Flow</span>
                  <div
                    className="segmented segmented--sm"
                    role="radiogroup"
                    aria-label="VLESS flow"
                  >
                    <button
                      type="button"
                      role="radio"
                      aria-checked={vlessFlow === "xtls-rprx-vision"}
                      className={`segmented__btn ${vlessFlow === "xtls-rprx-vision" ? "is-active" : ""}`}
                      onClick={() => setVlessFlow("xtls-rprx-vision")}
                    >
                      xtls-rprx-vision
                    </button>
                    <button
                      type="button"
                      role="radio"
                      aria-checked={!vlessFlow}
                      className={`segmented__btn ${!vlessFlow ? "is-active" : ""}`}
                      onClick={() => setVlessFlow("")}
                    >
                      None
                    </button>
                  </div>
                </div>
              )}

              {vlessSecurity === "reality" && (
                <div className="vless-section">
                  <div className="vless-section__title">Reality Settings</div>
                  <div className="field-grid-2">
                    <div className="field">
                      <label htmlFor="vless-reality-sni" className="field__label">
                        SNI (Server Name)
                      </label>
                      <input
                        id="vless-reality-sni"
                        type="text"
                        className="input input--mono"
                        dir="ltr"
                        value={vlessSni}
                        onChange={(e) => setVlessSni(e.target.value)}
                        placeholder="www.google.com"
                        autoCapitalize="none"
                        autoCorrect="off"
                        spellCheck={false}
                      />
                    </div>
                    <div className="field">
                      <label htmlFor="vless-reality-fp" className="field__label">
                        uTLS Fingerprint
                      </label>
                      <select
                        id="vless-reality-fp"
                        className="input input--mono"
                        dir="ltr"
                        value={vlessFingerprint}
                        onChange={(e) => setVlessFingerprint(e.target.value)}
                      >
                        {UTLS_FINGERPRINTS.map((fp) => (
                          <option key={fp.value || "default"} value={fp.value}>
                            {fp.label}
                          </option>
                        ))}
                      </select>
                    </div>
                  </div>

                  <div className="field">
                    <label htmlFor="vless-reality-pbk" className="field__label">
                      Public Key (pbk)
                    </label>
                    <input
                      id="vless-reality-pbk"
                      type="text"
                      className="input input--mono"
                      dir="ltr"
                      value={vlessPublicKey}
                      onChange={(e) => setVlessPublicKey(e.target.value)}
                      placeholder="Base64URL x25519 public key"
                      autoCapitalize="none"
                      autoCorrect="off"
                      spellCheck={false}
                    />
                  </div>

                  <div className="field-grid-2">
                    <div className="field">
                      <label htmlFor="vless-reality-sid" className="field__label">
                        Short ID (sid)
                      </label>
                      <input
                        id="vless-reality-sid"
                        type="text"
                        className="input input--mono"
                        dir="ltr"
                        value={vlessShortId}
                        onChange={(e) => setVlessShortId(e.target.value)}
                        placeholder="e.g. 01ab23cd"
                        maxLength={16}
                        autoCapitalize="none"
                        autoCorrect="off"
                        spellCheck={false}
                      />
                    </div>
                    <div className="field">
                      <label htmlFor="vless-reality-spx" className="field__label">
                        SpiderX
                      </label>
                      <input
                        id="vless-reality-spx"
                        type="text"
                        className="input input--mono"
                        dir="ltr"
                        value={vlessSpiderX}
                        onChange={(e) => setVlessSpiderX(e.target.value)}
                        placeholder="/"
                        autoCapitalize="none"
                        autoCorrect="off"
                        spellCheck={false}
                      />
                    </div>
                  </div>
                </div>
              )}

              {vlessSecurity === "tls" && (
                <div className="vless-section">
                  <div className="vless-section__title">TLS Settings</div>
                  <div className="field-grid-2">
                    <div className="field">
                      <label htmlFor="vless-tls-sni" className="field__label">
                        SNI (Server Name)
                      </label>
                      <input
                        id="vless-tls-sni"
                        type="text"
                        className="input input--mono"
                        dir="ltr"
                        value={vlessSni}
                        onChange={(e) => setVlessSni(e.target.value)}
                        placeholder="cdn.example.com"
                        autoCapitalize="none"
                        autoCorrect="off"
                        spellCheck={false}
                      />
                    </div>
                    <div className="field">
                      <label htmlFor="vless-tls-fp" className="field__label">
                        uTLS Fingerprint
                      </label>
                      <select
                        id="vless-tls-fp"
                        className="input input--mono"
                        dir="ltr"
                        value={vlessFingerprint}
                        onChange={(e) => setVlessFingerprint(e.target.value)}
                      >
                        {UTLS_FINGERPRINTS.map((fp) => (
                          <option key={fp.value || "default"} value={fp.value}>
                            {fp.label}
                          </option>
                        ))}
                      </select>
                    </div>
                  </div>

                  <div className="field">
                    <label htmlFor="vless-tls-alpn" className="field__label">
                      ALPN
                    </label>
                    <input
                      id="vless-tls-alpn"
                      type="text"
                      className="input input--mono"
                      dir="ltr"
                      value={vlessAlpn}
                      onChange={(e) => setVlessAlpn(e.target.value)}
                      placeholder="h2, http/1.1"
                      autoCapitalize="none"
                      autoCorrect="off"
                      spellCheck={false}
                    />
                  </div>

                  <label className="checkbox-row">
                    <input
                      type="checkbox"
                      checked={vlessAllowInsecure}
                      onChange={(e) => setVlessAllowInsecure(e.target.checked)}
                    />
                    <span>
                      Allow Insecure (skip TLS cert verification — self-signed only)
                    </span>
                  </label>
                  {vlessAllowInsecure && (
                    <span className="field__hint field__hint--warn">
                      Warning: disables server TLS certificate verification. Use only for self-signed test servers.
                    </span>
                  )}
                </div>
              )}

              {(showHostPathFields || vlessNetwork === "grpc") && (
                <div className="vless-section">
                  <div className="vless-section__title">
                    {vlessNetwork.toUpperCase()} Transport Options
                  </div>

                  {showHostPathFields && (
                    <div className="field-grid-2">
                      <div className="field">
                        <label htmlFor="vless-transport-host" className="field__label">
                          Host Header
                        </label>
                        <input
                          id="vless-transport-host"
                          type="text"
                          className="input input--mono"
                          dir="ltr"
                          value={vlessHostHeader}
                          onChange={(e) => setVlessHostHeader(e.target.value)}
                          placeholder="cdn.example.com"
                          autoCapitalize="none"
                          autoCorrect="off"
                          spellCheck={false}
                        />
                      </div>
                      <div className="field">
                        <label htmlFor="vless-transport-path" className="field__label">
                          Path
                        </label>
                        <input
                          id="vless-transport-path"
                          type="text"
                          className="input input--mono"
                          dir="ltr"
                          value={vlessPath}
                          onChange={(e) => setVlessPath(e.target.value)}
                          placeholder="/"
                          autoCapitalize="none"
                          autoCorrect="off"
                          spellCheck={false}
                        />
                      </div>
                    </div>
                  )}

                  {vlessNetwork === "xhttp" && (
                    <div className="field">
                      <label htmlFor="vless-xhttp-mode" className="field__label">
                        XHTTP Mode
                      </label>
                      <select
                        id="vless-xhttp-mode"
                        className="input input--mono"
                        dir="ltr"
                        value={vlessMode}
                        onChange={(e) => setVlessMode(e.target.value)}
                      >
                        {XHTTP_MODES.map((m) => (
                          <option key={m || "default"} value={m}>
                            {m || "Default (auto)"}
                          </option>
                        ))}
                      </select>
                    </div>
                  )}

                  {vlessNetwork === "grpc" && (
                    <div className="field-grid-2">
                      <div className="field">
                        <label htmlFor="vless-grpc-service" className="field__label">
                          Service Name
                        </label>
                        <input
                          id="vless-grpc-service"
                          type="text"
                          className="input input--mono"
                          dir="ltr"
                          value={vlessServiceName}
                          onChange={(e) => setVlessServiceName(e.target.value)}
                          placeholder="grpc-tun"
                          autoCapitalize="none"
                          autoCorrect="off"
                          spellCheck={false}
                        />
                      </div>
                      <div className="field">
                        <label htmlFor="vless-grpc-mode" className="field__label">
                          Mode
                        </label>
                        <select
                          id="vless-grpc-mode"
                          className="input input--mono"
                          dir="ltr"
                          value={vlessMode}
                          onChange={(e) => setVlessMode(e.target.value)}
                        >
                          {GRPC_MODES.map((m) => (
                            <option key={m || "default"} value={m}>
                              {m || "Default"}
                            </option>
                          ))}
                        </select>
                      </div>
                    </div>
                  )}
                </div>
              )}

              <label className="checkbox-row">
                <input
                  type="checkbox"
                  checked={vlessEnableUdp}
                  onChange={(e) => setVlessEnableUdp(e.target.checked)}
                />
                <span>
                  Enable UDP forwarding (QUIC, voice calls, gaming)
                </span>
              </label>
            </>
          ) : (
            <>
              <div className="field">
                <label htmlFor="profile-username" className="field__label">
                  Username
                </label>
                <input
                  id="profile-username"
                  type="text"
                  className="input input--mono"
                  dir="ltr"
                  value={username}
                  onChange={(e) => setUsername(e.target.value)}
                  placeholder="ubuntu"
                  autoCapitalize="none"
                  autoCorrect="off"
                  spellCheck={false}
                />
              </div>

              <div className="field">
                <span className="field__label">Auth Type</span>
                <div className="segmented segmented--sm" role="radiogroup" aria-label="Authentication method">
                  <button
                    type="button"
                    role="radio"
                    aria-checked={authType === "password"}
                    className={`segmented__btn ${authType === "password" ? "is-active" : ""}`}
                    onClick={() => setAuthType("password")}
                  >
                    Password / PAM
                  </button>
                  <button
                    type="button"
                    role="radio"
                    aria-checked={authType === "key"}
                    className={`segmented__btn ${authType === "key" ? "is-active" : ""}`}
                    onClick={() => setAuthType("key")}
                  >
                    SSH Key
                  </button>
                </div>
              </div>

              {authType === "password" ? (
                <div className="field">
                  <label htmlFor="profile-password" className="field__label">
                    Password
                  </label>
                  <div className="input-with-addon">
                    <input
                      id="profile-password"
                      type={showPassword ? "text" : "password"}
                      className="input"
                      value={password}
                      onChange={(e) => setPassword(e.target.value)}
                      placeholder={
                        profile?.has_secret &&
                        (profile.protocol ?? "ssh") === "ssh" &&
                        profile.auth_type === "password"
                          ? "Stored in vault — leave blank to keep existing"
                          : "Enter SSH / PAM password"
                      }
                      autoComplete="new-password"
                    />
                    <button
                      type="button"
                      className="input-addon-btn"
                      onClick={() => setShowPassword((v) => !v)}
                      aria-label={showPassword ? "Hide password" : "Show password"}
                    >
                      {showPassword ? <EyeOffIcon size={15} /> : <EyeIcon size={15} />}
                    </button>
                  </div>
                </div>
              ) : (
                <>
                  <div className="field">
                    <div className="field__label-row">
                      <label htmlFor="profile-private-key" className="field__label">
                        Private Key (PEM / OpenSSH)
                      </label>
                      <button
                        type="button"
                        className="btn btn--xs btn--surface"
                        onClick={handleBrowseKey}
                      >
                        <FolderOpenIcon size={12} />
                        <span>Browse File</span>
                      </button>
                    </div>
                    <textarea
                      id="profile-private-key"
                      className="textarea textarea--mono"
                      dir="ltr"
                      rows={4}
                      value={privateKey}
                      onChange={(e) => setPrivateKey(e.target.value)}
                      placeholder={
                        profile?.has_secret &&
                        (profile.protocol ?? "ssh") === "ssh" &&
                        profile.auth_type === "key"
                          ? "Private key stored in vault — paste new key or browse file to replace"
                          : "-----BEGIN OPENSSH PRIVATE KEY-----"
                      }
                      spellCheck={false}
                    />
                  </div>

                  <div className="field">
                    <label htmlFor="profile-key-passphrase" className="field__label">
                      Key Passphrase (Optional)
                    </label>
                    <div className="input-with-addon">
                      <input
                        id="profile-key-passphrase"
                        type={showKeyPassphrase ? "text" : "password"}
                        className="input"
                        value={keyPassphrase}
                        onChange={(e) => setKeyPassphrase(e.target.value)}
                        placeholder={
                          profile?.has_key_passphrase &&
                          (profile.protocol ?? "ssh") === "ssh" &&
                          profile.auth_type === "key"
                            ? "Passphrase stored in vault"
                            : "Leave empty if key is unencrypted"
                        }
                        autoComplete="new-password"
                      />
                      <button
                        type="button"
                        className="input-addon-btn"
                        onClick={() => setShowKeyPassphrase((v) => !v)}
                        aria-label={
                          showKeyPassphrase ? "Hide passphrase" : "Show passphrase"
                        }
                      >
                        {showKeyPassphrase ? (
                          <EyeOffIcon size={15} />
                        ) : (
                          <EyeIcon size={15} />
                        )}
                      </button>
                    </div>
                  </div>
                </>
              )}
            </>
          )}

          {tunEnabled && (
            <div className="field">
              <span className="field__label">Default Tunnel Mode</span>
              <div
                className="segmented segmented--sm"
                role="radiogroup"
                aria-label="Default tunnel mode"
              >
                <button
                  type="button"
                  role="radio"
                  aria-checked={preferredMode === "proxy"}
                  className={`segmented__btn ${preferredMode === "proxy" ? "is-active" : ""}`}
                  onClick={() => setPreferredMode("proxy")}
                >
                  System Proxy
                </button>
                <button
                  type="button"
                  role="radio"
                  aria-checked={preferredMode === "tun"}
                  className={`segmented__btn ${preferredMode === "tun" ? "is-active" : ""}`}
                  onClick={() => setPreferredMode("tun")}
                >
                  Full TUN (All Apps)
                </button>
              </div>
            </div>
          )}

          <label className="checkbox-row">
            <input
              type="checkbox"
              checked={bypassIranLAN}
              onChange={(e) => setBypassIranLAN(e.target.checked)}
            />
            <span>Bypass Iran (<code dir="ltr">*.ir</code>) &amp; LAN subnets</span>
          </label>

          {protocol === "ssh" && profile?.pinned_host_key && (
            <div className="pinned-key-box">
              <div className="pinned-key-box__top">
                <span className="pinned-key-box__title">
                  <ShieldCheckIcon size={14} />
                  <span>Pinned Host Key ({profile.pinned_host_key.algorithm})</span>
                </span>
                <button
                  type="button"
                  className="btn btn--xs btn--danger-outline"
                  onClick={handleClearHostKey}
                  disabled={clearingKey}
                >
                  {clearingKey ? "Clearing..." : "Clear Host Key"}
                </button>
              </div>
              <code className="pinned-key-box__fp" dir="ltr">
                {profile.pinned_host_key.sha256}
              </code>
            </div>
          )}

          {error && (
            <div className="inline-alert inline-alert--error" role="alert">
              {error}
            </div>
          )}

          <div className="modal-footer modal-footer--between">
            <div>
              {isEdit && (
                <div className="delete-group">
                  <button
                    type="button"
                    className={`btn btn--sm ${confirmDelete ? "btn--danger" : "btn--danger-outline"}`}
                    onClick={handleDelete}
                    disabled={deleting || saving}
                  >
                    <TrashIcon size={13} />
                    <span>
                      {deleting
                        ? "Deleting..."
                        : confirmDelete
                          ? "Confirm Delete?"
                          : "Delete"}
                    </span>
                  </button>
                  {confirmDelete && !deleting && (
                    <button
                      type="button"
                      className="btn btn--sm btn--ghost"
                      onClick={() => setConfirmDelete(false)}
                    >
                      Cancel
                    </button>
                  )}
                </div>
              )}
            </div>

            <div className="modal-footer__right">
              <button
                type="button"
                className="btn btn--ghost"
                onClick={onClose}
                disabled={saving || deleting}
              >
                Cancel
              </button>
              <button
                type="submit"
                className="btn btn--primary"
                disabled={saving || deleting}
              >
                <LockIcon size={14} />
                <span>{saving ? "Saving..." : isEdit ? "Save Changes" : "Save Profile"}</span>
              </button>
            </div>
          </div>
        </form>
      </div>
    </div>
  );
}
