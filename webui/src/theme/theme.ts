/* Colour profile persistence, MD3 roles, theme application. */

import { Hct, hexFromArgb, SchemeContent, SchemeExpressive, SchemeFidelity, SchemeFruitSalad, SchemeMonochrome, SchemeNeutral, SchemeRainbow, SchemeTonalSpot, SchemeVibrant } from "@material/material-color-utilities";
import type { DynamicScheme } from "@material/material-color-utilities";

export const specVersions = ["2021", "2025"] as const;
export const schemes = [
  "expressive",
  "tonalSpot",
  "vibrant",
  "neutral",
  "monochrome",
  "content",
  "fidelity",
  "fruitSalad",
  "rainbow",
] as const;
export const contrasts = ["standard", "medium", "high"] as const;
export const seeds = {
  slate: 0xff506775,
  blue: 0xff3565b1,
  indigo: 0xff6254a6,
  teal: 0xff247a70,
  green: 0xff53743b,
  amber: 0xffa36b19,
  rose: 0xffa64966,
} as const;
export type Seed = keyof typeof seeds;

export type ColorProfile = {
  seed: Seed;
  specVersion: (typeof specVersions)[number];
  scheme: (typeof schemes)[number];
  contrast: (typeof contrasts)[number];
};

export const defaultAppearance = "light";
export const defaultColorScheme = "auto";
export const defaultColorProfile: ColorProfile = {
  seed: "slate",
  specVersion: "2025",
  scheme: "tonalSpot",
  contrast: "standard",
};

const storageKey = "susfs-color-profile";
const version = 3;

export function parseColorProfile(raw: string | null): ColorProfile {
  try {
    const profile = JSON.parse(raw ?? "null");
    if (
      profile?.version !== version &&
      profile?.version !== 2 &&
      profile?.version !== 1
    )
      return defaultColorProfile;
    const specVersion = specVersions.find(
      (value) => value === profile.specVersion,
    );
    const scheme = schemes.find((value) => value === profile.scheme);
    const contrast = contrasts.find((value) => value === profile.contrast);
    if (!specVersion || !scheme || !contrast) return defaultColorProfile;
    if (profile.version === 1) {
      if (
        specVersion === "2025" &&
        scheme === "expressive" &&
        contrast === "standard"
      )
        return defaultColorProfile;
      return { seed: defaultColorProfile.seed, specVersion, scheme, contrast };
    }
    if (
      typeof profile.seed === "string" &&
      Object.hasOwn(seeds, profile.seed)
    ) {
      return { seed: profile.seed as Seed, specVersion, scheme, contrast };
    }
  } catch {
    return defaultColorProfile;
  }
  return defaultColorProfile;
}

export function readColorProfile(): ColorProfile {
  try {
    return parseColorProfile(localStorage.getItem(storageKey));
  } catch {
    return defaultColorProfile;
  }
}

export function saveColorProfile(profile: ColorProfile) {
  try {
    localStorage.setItem(storageKey, JSON.stringify({ version, ...profile }));
  } catch {
    return;
  }
}

/* MD3 role generation, ported from the upstream panel's `theme/theme.ts`.
 *
 * Mantine is gone, so instead of a CSS-variable resolver this writes the same
 * `--md-sys-color-*` custom properties onto a root element, plus the handful of
 * `--mantine-*` aliases the copied stylesheets still reference.
 */


const CONSTRUCTORS = {
  expressive: SchemeExpressive,
  tonalSpot: SchemeTonalSpot,
  vibrant: SchemeVibrant,
  neutral: SchemeNeutral,
  monochrome: SchemeMonochrome,
  content: SchemeContent,
  fidelity: SchemeFidelity,
  fruitSalad: SchemeFruitSalad,
  rainbow: SchemeRainbow,
} satisfies Record<ColorProfile["scheme"], typeof SchemeExpressive>;

const CONTRAST_LEVELS = { standard: 0, medium: 0.5, high: 1 };

export function createColorScheme(profile: ColorProfile, dark: boolean): DynamicScheme {
  const Scheme = CONSTRUCTORS[profile.scheme];
  return new Scheme(
    Hct.fromInt(seeds[profile.seed]),
    dark,
    CONTRAST_LEVELS[profile.contrast],
    profile.specVersion,
    "phone",
  );
}

const ROLES = [
  "background",
  "onBackground",
  "surface",
  "surfaceDim",
  "surfaceBright",
  "surfaceContainerLowest",
  "surfaceContainerLow",
  "surfaceContainer",
  "surfaceContainerHigh",
  "surfaceContainerHighest",
  "onSurface",
  "surfaceVariant",
  "onSurfaceVariant",
  "inverseSurface",
  "inverseOnSurface",
  "outline",
  "outlineVariant",
  "shadow",
  "scrim",
  "surfaceTint",
  "primary",
  "primaryDim",
  "onPrimary",
  "primaryContainer",
  "onPrimaryContainer",
  "primaryFixed",
  "primaryFixedDim",
  "onPrimaryFixed",
  "onPrimaryFixedVariant",
  "inversePrimary",
  "secondary",
  "secondaryDim",
  "onSecondary",
  "secondaryContainer",
  "onSecondaryContainer",
  "secondaryFixed",
  "secondaryFixedDim",
  "onSecondaryFixed",
  "onSecondaryFixedVariant",
  "tertiary",
  "tertiaryDim",
  "onTertiary",
  "tertiaryContainer",
  "onTertiaryContainer",
  "tertiaryFixed",
  "tertiaryFixedDim",
  "onTertiaryFixed",
  "onTertiaryFixedVariant",
  "error",
  "errorDim",
  "onError",
  "errorContainer",
  "onErrorContainer",
] as const satisfies readonly (keyof DynamicScheme)[];

const LEGACY_DIM_ROLES = {
  primaryDim: "primary",
  secondaryDim: "secondary",
  tertiaryDim: "tertiary",
  errorDim: "error",
} as const;

const SEMANTIC_ERRORS = {
  light: {
    error: "#ba1a1a",
    onError: "#ffffff",
    errorContainer: "#ffdad6",
    onErrorContainer: "#410002",
  },
  dark: {
    error: "#ffb4ab",
    onError: "#690005",
    errorContainer: "#93000a",
    onErrorContainer: "#ffdad6",
  },
};

const cssRole = (role: string): string =>
  `--md-sys-color-${role.replace(/[A-Z]/g, (letter) => `-${letter.toLowerCase()}`)}`;

export function materialColors(scheme: DynamicScheme): Record<string, string> {
  const errors: Partial<Record<(typeof ROLES)[number], string>> =
    SEMANTIC_ERRORS[scheme.isDark ? "dark" : "light"];
  return Object.fromEntries(
    ROLES.map((role) => {
      const getter =
        scheme.specVersion === "2021" && role in LEGACY_DIM_ROLES
          ? LEGACY_DIM_ROLES[role as keyof typeof LEGACY_DIM_ROLES]
          : role;
      return [cssRole(role), errors[getter] ?? hexFromArgb(scheme[getter])];
    }),
  );
}

/** Aliases the copied upstream stylesheets read. */
const MANTINE_ALIASES = {
  "--mantine-color-body": "var(--canvas)",
  "--mantine-color-text": "var(--on-surface)",
  "--mantine-color-dimmed": "var(--on-muted)",
  "--mantine-color-placeholder": "var(--on-muted)",
  "--mantine-color-error": "var(--on-error-container)",
  "--mantine-primary-color-filled": "var(--primary)",
  "--mantine-primary-color-filled-hover":
    "color-mix(in srgb, var(--primary), var(--on-primary) 8%)",
  "--mantine-primary-color-contrast": "var(--on-primary)",
};

/** Write one profile's role set onto `root` (the `<html>` element). */

export function applyTheme(
  root: HTMLElement,
  profile: ColorProfile,
  dark: boolean,
): { effectiveSpec: DynamicScheme["specVersion"] } {
  const scheme = createColorScheme(profile, dark);
  const colors = materialColors(scheme);
  for (const [name, value] of Object.entries(colors)) root.style.setProperty(name, value);
  for (const [name, value] of Object.entries(MANTINE_ALIASES)) root.style.setProperty(name, value);
  root.style.colorScheme = dark ? "dark" : "light";
  root.dataset.theme = dark ? "dark" : "light";
  // Mantine's own stylesheet keys its dark variants off this attribute.
  root.dataset.mantineColorScheme = dark ? "dark" : "light";
  return { effectiveSpec: scheme.specVersion };
}

/** Preview colours for the seed swatches, without touching the live theme. */

export function seedPreview(
  profile: ColorProfile,
  dark: boolean,
): { seed: ColorProfile["seed"]; primary: string; secondary: string }[] {
  return (Object.keys(seeds) as ColorProfile["seed"][]).map((seed) => {
    const scheme = createColorScheme({ ...profile, seed }, dark);
    return {
      seed,
      primary: hexFromArgb(scheme.primary),
      secondary: hexFromArgb(scheme.secondaryContainer),
    };
  });
}
