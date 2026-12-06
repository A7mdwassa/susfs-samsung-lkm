/* Settings: colour profile, language, demo scenario. */

import { renderChoiceMenu, renderFlexiblePageHeader } from "../ui/controls";
import { html, raw } from "../dom";
import type { IconName } from "../ui/icons";
import { renderSettingsList, renderSettingsRow } from "../ui/rows";
import type { Locale, Message, Translate } from "../i18n/messages";
import { contrasts, defaultColorProfile, defaultColorScheme, schemes, specVersions, seedPreview } from "../theme/theme";
import type { ColorProfile } from "../theme/theme";
import { scenarios } from "../transport/host";
import type { Scenario } from "../transport/host";
import styles from "./features.module.css";

/* Settings page. Ported from `pages/Settings.tsx` — same lists, same order, same labels. */

const appearances = ["auto", "dark", "light"] as const;
type Appearance = (typeof appearances)[number];
const locales = ["zh", "en"] as const;

function renderChoiceRow<T extends Message>({
  icon,
  label,
  value,
  detail,
  action,
  options,
  opened,
  t,
}: {
  icon: IconName;
  label: Message;
  value: T;
  detail?: string;
  action: string;
  options: readonly T[];
  opened: boolean;
  t: Translate;
}): string {
  // Upstream wraps `SettingsRow` in `ChoiceMenu`: the row is the trigger, the options open as an
  // anchored menu.  Tapping the row again closes it, which is what a menu button is expected to do.
  return renderChoiceMenu({
    label: t(label),
    value,
    options: options.map((option) => ({ value: option, label: t(option) })),
    opened,
    action: "pick-choice",
    body: renderSettingsRow({
      icon,
      title: t(label),
      action,
      trailing: html`<span class="${styles.value}">${detail ?? t(value)}</span>`,
    }),
  });
}

export function renderSettings({
  profile,
  effectiveSpec,
  appearance,
  effective,
  locale,
  demo,
  scenario,
  choice,
  t,
}: {
  profile: ColorProfile;
  effectiveSpec: ColorProfile["specVersion"];
  appearance: Appearance;
  effective: "light" | "dark";
  locale: Locale;
  demo: boolean;
  scenario: Scenario;
  choice: string | null;
  t: Translate;
}): string {
  const previews = seedPreview(profile, effective === "dark");
  const defaults = t("themeDefaults", {
    appearance: t(defaultColorScheme),
    seed: t(defaultColorProfile.seed),
    version: t(defaultColorProfile.specVersion),
    scheme: t(defaultColorProfile.scheme),
    contrast: t(defaultColorProfile.contrast),
  });

  return html`${renderFlexiblePageHeader({ title: t("settings") })}
    ${renderSettingsList({
      label: t("colorPreferences"),
      body: html`${renderChoiceRow({
        icon: "palette",
        label: "theme",
        value: appearance,
        action: "pick-theme",
        options: appearances,
        opened: choice === "pick-theme",
        t,
      })}
      <fieldset class="${styles.seedField}">
        ${renderSettingsRow({ icon: "palette", title: t("colorSeed"), detail: t(profile.seed) })}
        <div class="${styles.swatches}">
          ${previews.map(
            ({ seed, primary, secondary }) => html`<label title="${t(seed)}">
              <input
                type="radio"
                name="seed"
                aria-label="${t(seed)}"
                data-action="pick-seed"
                data-seed="${seed}"
                ${raw(profile.seed === seed ? "checked" : "")}
              />
              <span style="background: linear-gradient(to bottom, ${primary} 50%, ${secondary} 50%)"></span>
            </label>`,
          )}
        </div>
      </fieldset>
      ${renderChoiceRow({
        icon: "palette",
        label: "colorSpec",
        value: profile.specVersion,
        detail: t(effectiveSpec),
        action: "pick-spec",
        options: specVersions,
        opened: choice === "pick-spec",
        t,
      })}
      ${renderChoiceRow({
        icon: "palette",
        label: "colorScheme",
        value: profile.scheme,
        action: "pick-scheme",
        options: schemes,
        opened: choice === "pick-scheme",
        t,
      })}
      ${renderChoiceRow({
        icon: "palette",
        label: "colorContrast",
        value: profile.contrast,
        action: "pick-contrast",
        options: contrasts,
        opened: choice === "pick-contrast",
        t,
      })}
      ${renderSettingsRow({
        icon: "restore",
        title: t("resetTheme"),
        detail: defaults,
        action: "reset-theme",
      })}`,
    })}
    ${renderSettingsList({
      label: t("preferences"),
      body: renderChoiceRow({
        icon: "language",
        label: "language",
        value: locale,
        action: "pick-locale",
        options: locales,
        opened: choice === "pick-locale",
        t,
      }),
    })}
    ${
      demo
        ? renderSettingsList({
            label: t("demo"),
            body: renderChoiceRow({
              icon: "status",
              label: "scenario",
              value: scenario,
              action: "pick-scenario",
              options: scenarios,
              opened: choice === "pick-scenario",
              t,
            }),
          })
        : ""
    }
`;
}
