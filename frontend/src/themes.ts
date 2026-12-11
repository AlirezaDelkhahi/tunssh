export type ThemeId =
  | "warm-copper"
  | "smoked-amber"
  | "espresso-terracotta"
  | "forest-gold"
  | "carbon-coral"
  | "midnight-plum"
  | "arctic-glacier"
  | "titanium-lime"
  | "warm-light";

export interface ThemeOption {
  id: ThemeId;
  code: string;
  name: string;
  swatches: readonly [string, string, string];
  isLight: boolean;
}

export const DEFAULT_THEME_ID: ThemeId = "warm-copper";

const THEME_STORAGE_KEY = "tunssh.theme";

export const THEMES: readonly ThemeOption[] = [
  {
    id: "warm-copper",
    code: "A",
    name: "Warm Copper",
    swatches: ["#12100E", "#E07A38", "#4ADE80"],
    isLight: false,
  },
  {
    id: "smoked-amber",
    code: "B",
    name: "Smoked Amber",
    swatches: ["#111110", "#E5A93B", "#34D399"],
    isLight: false,
  },
  {
    id: "espresso-terracotta",
    code: "C",
    name: "Espresso Terracotta",
    swatches: ["#140F0D", "#D96B43", "#4ADE80"],
    isLight: false,
  },
  {
    id: "forest-gold",
    code: "D",
    name: "Forest & Gold",
    swatches: ["#0D1210", "#C9A45C", "#34D399"],
    isLight: false,
  },
  {
    id: "carbon-coral",
    code: "E",
    name: "Carbon & Coral",
    swatches: ["#101012", "#F06449", "#4ADE80"],
    isLight: false,
  },
  {
    id: "midnight-plum",
    code: "F",
    name: "Midnight Plum",
    swatches: ["#120E14", "#E6A972", "#5EEAD4"],
    isLight: false,
  },
  {
    id: "arctic-glacier",
    code: "G",
    name: "Arctic Glacier",
    swatches: ["#0B1017", "#38BDF8", "#34D399"],
    isLight: false,
  },
  {
    id: "titanium-lime",
    code: "H",
    name: "Titanium & Lime",
    swatches: ["#131413", "#A3E635", "#4ADE80"],
    isLight: false,
  },
  {
    id: "warm-light",
    code: "I",
    name: "Warm Light Paper",
    swatches: ["#FDFBF7", "#C86122", "#15803D"],
    isLight: true,
  },
] as const;

const THEME_ID_SET = new Set<string>(THEMES.map((t) => t.id));

export function getInitialTheme(): ThemeId {
  try {
    const saved = window.localStorage.getItem(THEME_STORAGE_KEY);
    if (saved && THEME_ID_SET.has(saved)) {
      return saved as ThemeId;
    }
  } catch {
    // Ignore storage unavailability in hardened webviews
  }
  return DEFAULT_THEME_ID;
}

export function getThemeOption(id: ThemeId): ThemeOption {
  return THEMES.find((t) => t.id === id) ?? {
    id: "warm-copper",
    code: "A",
    name: "Warm Copper",
    swatches: ["#12100E", "#E07A38", "#4ADE80"],
    isLight: false,
  };
}

export function applyTheme(id: ThemeId): void {
  const theme = getThemeOption(id);
  document.documentElement.dataset.theme = theme.id;
  document.documentElement.style.colorScheme = theme.isLight ? "light" : "dark";
  try {
    window.localStorage.setItem(THEME_STORAGE_KEY, theme.id);
  } catch {
    // Ignore storage write errors
  }
}
