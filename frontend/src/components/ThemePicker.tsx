import { useEffect, useRef, useState } from "react";
import { getThemeOption, THEMES, type ThemeId } from "../themes";
import { CheckIcon } from "./Icons";

interface ThemePickerProps {
  themeId: ThemeId;
  onSelectTheme: (id: ThemeId) => void;
}

export function ThemePicker({ themeId, onSelectTheme }: ThemePickerProps) {
  const [open, setOpen] = useState(false);
  const rootRef = useRef<HTMLDivElement>(null);
  const activeTheme = getThemeOption(themeId);

  useEffect(() => {
    if (!open) {
      return undefined;
    }
    const handlePointerDown = (event: MouseEvent) => {
      if (rootRef.current && !rootRef.current.contains(event.target as Node)) {
        setOpen(false);
      }
    };
    const handleKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape") {
        setOpen(false);
      }
    };
    window.addEventListener("mousedown", handlePointerDown);
    window.addEventListener("keydown", handleKeyDown);
    return () => {
      window.removeEventListener("mousedown", handlePointerDown);
      window.removeEventListener("keydown", handleKeyDown);
    };
  }, [open]);

  return (
    <div className="theme-picker" ref={rootRef}>
      <button
        type="button"
        className={`btn btn--surface theme-picker__trigger ${open ? "is-open" : ""}`}
        onClick={() => setOpen((v) => !v)}
        aria-haspopup="listbox"
        aria-expanded={open}
        title="Switch visual theme"
      >
        <span className="theme-swatches" aria-hidden="true">
          {activeTheme.swatches.map((hex, i) => (
            <span
              key={i}
              className="theme-swatch"
              style={{ backgroundColor: hex }}
            />
          ))}
        </span>
        <span className="theme-picker__label">{activeTheme.name}</span>
      </button>

      {open && (
        <div
          className="theme-popover"
          role="listbox"
          aria-label="Color themes"
        >
          <div className="theme-popover__head">
            <span>Theme</span>
            <span className="theme-popover__hint">Saved automatically</span>
          </div>
          <div className="theme-popover__list">
            {THEMES.map((theme) => {
              const selected = theme.id === activeTheme.id;
              return (
                <button
                  key={theme.id}
                  type="button"
                  role="option"
                  aria-selected={selected}
                  className={`theme-option ${selected ? "is-selected" : ""}`}
                  onClick={() => {
                    onSelectTheme(theme.id);
                    setOpen(false);
                  }}
                >
                  <span className="theme-swatches" aria-hidden="true">
                    {theme.swatches.map((hex, i) => (
                      <span
                        key={i}
                        className="theme-swatch"
                        style={{ backgroundColor: hex }}
                      />
                    ))}
                  </span>
                  <span className="theme-option__name">
                    <span className="theme-option__code">{theme.code}</span>
                    <span>{theme.name}</span>
                  </span>
                  {selected && (
                    <span className="theme-option__check">
                      <CheckIcon size={13} />
                    </span>
                  )}
                </button>
              );
            })}
          </div>
        </div>
      )}
    </div>
  );
}
