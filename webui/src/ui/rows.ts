/* Settings rows: the list row and the two-column fact row. */

import { escapeHtml, html, raw } from "../dom";
import { renderIcon } from "./icons";
import type { IconName } from "./icons";
import styles from "./ui.module.css";

/* Settings list: the grouped, card-like rows used by the Settings page and the capability panels.
 * Ported from `molecules/SettingsList.tsx` — same group, same split rows, same row shapes.
 *
 * Upstream passed a real `onClick`; the port passes `action`, the name the shell dispatches, and
 * keeps the aria passthroughs under their upstream attribute names so callers read the same.
 */

type RowAria = {
  "aria-haspopup"?: boolean | "menu" | "listbox" | "tree" | "grid" | "dialog";
  "aria-expanded"?: boolean | "true" | "false";
  "aria-controls"?: string;
  "aria-description"?: string;
};

function ariaMarkup(props: RowAria): string {
  let out = "";
  if (props["aria-haspopup"] !== undefined) {
    out += ` aria-haspopup="${String(props["aria-haspopup"])}"`;
  }
  if (props["aria-expanded"] !== undefined) {
    out += ` aria-expanded="${String(props["aria-expanded"])}"`;
  }
  if (props["aria-controls"]) {
    out += ` aria-controls="${escapeHtml(props["aria-controls"])}"`;
  }
  if (props["aria-description"]) {
    out += ` aria-description="${escapeHtml(props["aria-description"])}"`;
  }
  return out;
}

export function renderSettingsList({ label, body }: { label: string; body: string }): string {
  return html`<section
    class="${styles.group}"
    aria-label="${label}"
    data-testid="segmented-list"
  >
    ${raw(body)}
  </section>`;
}

export function renderSettingsRow({
  icon,
  title,
  id,
  detail,
  trailing,
  endAction,
  action,
  disabled,
  dataAvailability,
  role,
  className,
  ...aria
}: {
  icon?: IconName;
  title: string;
  id?: string;
  detail?: string;
  trailing?: string;
  endAction?: string;
  action?: string;
  disabled?: boolean;
  dataAvailability?: "available" | "unavailable" | "unknown" | "loading";
  role?: "alert" | "status";
  className?: string;
} & RowAria): string {
  const content = html`${icon
      ? html`<span class="${styles.rowIcon}">${raw(renderIcon({ name: icon }))}</span>`
      : ""}<span class="${styles.copy}"
      ><span ${raw(id ? ` id="${escapeHtml(id)}"` : "")}>${title}</span>${detail
        ? html`<span class="${styles.detail}" data-testid="settings-row-detail">${detail}</span>`
        : ""}</span
    >${raw(trailing ?? "")}`;

  if (action || disabled) {
    const button = html`<button
      class="${styles.row} ${styles.action} ${icon ? "" : styles.noIcon} ${className ?? ""}"
      type="button"
      ${raw(action ? ` data-action="${escapeHtml(action)}"` : "")}
      ${raw(disabled ? " disabled" : "")}
      aria-label="${title}"
      ${raw(
        dataAvailability ? ` data-availability="${escapeHtml(dataAvailability)}"` : "",
      )}
      ${raw(role ? ` role="${escapeHtml(role)}"` : "")}
      data-testid="settings-row"
      ${raw(ariaMarkup(aria))}
    >${content}</button>`;
    return endAction
      ? html`<div class="${styles.split}">${button}${raw(endAction)}</div>`
      : button;
  }

  return html`<div
    class="${styles.row} ${icon ? "" : styles.noIcon}"
    ${raw(dataAvailability ? ` data-availability="${escapeHtml(dataAvailability)}"` : "")}
    ${raw(role ? ` role="${escapeHtml(role)}"` : "")}
    data-testid="settings-row"
  >${content}</div>`;
}

/* Fact row: one icon + label + detail line, as a plain fact or as an action that opens a drawer.
 * Ported from `molecules/FactRow.tsx` — same icon slot, same label/detail pair, same two shapes.
 *
 * Upstream chose the shape from `onClick || interactive`; the port keeps that and carries the click
 * as a `data-action` name, so `interactive` alone still renders the button without a handler.
 */

export function renderFactRow({
  icon,
  label,
  detail,
  action,
  interactive = false,
}: {
  icon: IconName;
  label: string;
  detail: string;
  action?: string;
  interactive?: boolean;
}): string {
  const iconSlot = html`<span class="${styles.factIcon}">${raw(renderIcon({ name: icon }))}</span>`;
  if (action || interactive) {
    return html`<button
      type="button"
      class="${styles.factRow} ${styles.factAction} ${interactive ? styles.connected : styles.standalone}"
      ${raw(action ? ` data-action="${escapeHtml(action)}"` : "")}
    >${iconSlot}<span>
        <span class="${styles.factLabel}">${label}</span>
        <span class="${styles.factDetail}">${detail}</span>
      </span></button>`;
  }
  return html`<div class="${styles.factRow} ${styles.fact}">
    <dt class="${styles.factLabel}">${iconSlot}${label}</dt>
    <dd class="${styles.factDetail}">${detail}</dd>
  </div>`;
}
