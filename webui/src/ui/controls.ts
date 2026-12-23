/* Reusable controls: choice menu, switch, segmented section, page header. */

import { escapeHtml, html, raw } from "../dom";
import { renderIcon } from "./icons";
import styles from "./ui.module.css";
import { renderSettingsList } from "./rows";

/* Expressive switch: the pill-shaped toggle with the tick/cross thumb.
 * Ported from `atoms/ExpressiveSwitch.tsx` — same label, same input, same track and thumb.
 *
 * The upstream `onChange(checked)` is the shell's job now: `action` names the change the checkbox
 * raises, and the shell reads `target.checked` to get the value it would have received.
 */

export function renderExpressiveSwitch({
  label,
  checked,
  disabled = false,
  action,
}: {
  label: string;
  checked: boolean;
  disabled?: boolean;
  action?: string;
}): string {
  return html`<label class="${styles.root}" ${raw(disabled ? ' data-disabled="true"' : "")}>
    <input
      type="checkbox"
      role="switch"
      aria-checked="${String(checked)}"
      aria-label="${label}"
      ${raw(checked ? " checked" : "")}
      ${raw(disabled ? " disabled" : "")}
      ${raw(action ? ` data-action="${escapeHtml(action)}"` : "")}
    />
    <span class="${styles.track}" aria-hidden="true">
      <span class="${styles.thumb}">${raw(renderIcon({ name: checked ? "check" : "close" }))}</span>
    </span>
  </label>`;
}

/* Choice menu: the anchored radio-style menu used to pick a scaling profile or demo app.
 * Ported from `atoms/ChoiceMenu.tsx` — same trigger, same dismiss layer, same dropdown and items.
 *
 * Upstream let Mantine place the floating dropdown and computed an anchor before opening it. The
 * port renders the same dropdown anchored under its trigger (block layout, `styles.menu`), and
 * `action` names the choice so the shell can persist the picked `data-value`.
 */

export function renderChoiceMenu<T extends string>({
  label,
  value,
  options,
  body,
  opened,
  action,
}: {
  label: string;
  value: T;
  options: readonly { value: T; label: string }[];
  body: string;
  opened: boolean;
  action: string;
}): string {
  return html`<div class="${styles.anchor}">${raw(body)}${opened
    ? html`<div class="${styles.dismiss}" aria-hidden="true" data-action="close-menu"></div>
        <div
          class="${styles.menu} mantine-Menu-dropdown"
          role="menu"
          aria-label="${label}"
        >
          ${options.map((option) => {
            const checked = option.value === value;
            return html`<button
              class="${styles.item} mantine-Menu-item"
              type="button"
              role="menuitemradio"
              aria-checked="${String(checked)}"
              ${raw(checked ? ' data-autofocus="true" data-checked="true"' : "")}
              data-action="${action}"
              data-value="${escapeHtml(option.value)}"
            >${checked ? raw(renderIcon({ name: "check" })) : ""}<span
                class="${styles.label} mantine-Menu-itemLabel"
              ><span>${option.label}</span></span></button>`;
          })}
        </div>`
    : ""}</div>`;
}

/* Segmented section: a titled block of settings rows.
 * Ported from `molecules/SegmentedSection.tsx` — same section, same heading, same inner list.
 */

export function renderSegmentedSection({
  title,
  body,
}: {
  title: string;
  body: string;
}): string {
  return html`<section class="${styles.section}">
    <h2 data-testid="segmented-section-title">${title}</h2>
    ${raw(renderSettingsList({ label: title, body }))}
  </section>`;
}

/* Flexible page header: the collapsing app bar that shrinks its title as the page scrolls.
 * Ported from `molecules/FlexiblePageHeader.tsx` — same header, same title, same aside slot.
 *
 * The four custom properties below are copied verbatim from upstream; the stylesheet does the rest.
 */

export function syncAppBar(element: HTMLElement, scrollTop: number): void {
  const progress = Math.min(1, Math.max(0, scrollTop / 56));
  const style = element.style;
  // Skip a write when the property already holds that value: on the root's chrome every write
  // invalidates the cascade for an answer that usually has not moved.  Reading the inline value
  // (not a shadow cache) keeps this correct after a morph patch dropped the style attribute.
  const put = (name: string, value: string): void => {
    if (style.getPropertyValue(name) !== value) style.setProperty(name, value);
  };
  put("--top-app-bar-height", `${120 - 56 * progress}px`);
  put("--top-app-bar-title-top", `${48 - 32 * progress}px`);
  put("--top-app-bar-title-size", `${36 - 14 * progress}px`);
  put("--top-app-bar-title-line", `${44 - 16 * progress}px`);
}

export function renderFlexiblePageHeader({
  title,
  aside,
}: {
  title: string;
  aside?: string;
}): string {
  return html`<header class="${styles.pageHeader}" data-testid="flexible-page-header">
    <h1>${title}</h1>
    ${aside ? html`<span class="${styles.aside}">${raw(aside)}</span>` : ""}
  </header>`;
}
