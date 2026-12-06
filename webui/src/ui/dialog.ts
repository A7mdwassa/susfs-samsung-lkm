/* The M3 dialog shell and the controls it hosts. */

import type { Translate } from "../i18n/messages";
import { escapeHtml, html, raw } from "../dom";
import { renderExpressiveSwitch } from "./controls";
import styles from "./ui.module.css";

/* Material 3 Expressive dialog: the centred modal, its action bar, switches, tabs and choices.
 * Ported from `molecules/M3eDialog.tsx` — same parts under the same names, same classes.
 *
 * Upstream let Mantine mount and portal the Modal; the port renders the same root > overlay >
 * inner > dialog tree itself, so `opened` decides whether any markup exists at all. Dismissal is
 * data-actions: the scrim closes on click, and the shell honours `data-close-on-escape`.
 */

const ACTIONS_MARK = 'data-testid="dialog-actions"';
let dialogFormId = 0;

/* The action row is part of the body markup every ported component renders, but a dialog footer
 * has to sit outside the scrolling body: content that scrolls under a transparent bar reads as a
 * second sheet.  So the dialog hoists the row out, and when the body turned out to be a `<form>`,
 * the hoisted submit button keeps a form owner through the `form=` attribute. */

function hoistActions(body: string): { content: string; footer: string } {
  const at = body.indexOf(ACTIONS_MARK);
  if (at < 0) {
    return { content: body, footer: "" };
  }
  const open = body.lastIndexOf("<div", at);
  let depth = 1;
  let end = -1;
  const tags = /<div\b|<\/div>/g;
  tags.lastIndex = at;
  for (let match = tags.exec(body); match; match = tags.exec(body)) {
    depth += match[0] === "</div>" ? -1 : 1;
    if (depth === 0) {
      end = match.index + match[0].length;
      break;
    }
  }
  if (open < 0 || end < 0) {
    return { content: body, footer: "" };
  }
  let content = body.slice(0, open) + body.slice(end);
  let footer = body.slice(open, end);
  if (/<form\b/.test(content)) {
    const id = `m3e-dialog-form-${++dialogFormId}`;
    content = content.replace(/<form\b([^>]*)>/, `<form$1 id="${id}">`);
    footer = footer.replace(/type="submit"/g, `type="submit" form="${id}"`);
  }
  return { content, footer };
}

export function renderM3eDialog({
  opened,
  title,
  body,
  t,
  closeOnClickOutside = true,
  closeOnEscape = true,
}: {
  opened: boolean;
  title: string;
  body: string;
  t: Translate;
  closeOnClickOutside?: boolean;
  closeOnEscape?: boolean;
}): string {
  if (!opened) {
    return "";
  }
  const { content, footer } = hoistActions(body);
  return html`<div
    class="${styles.dialogRoot} mantine-Modal-root"
    data-close-on-click-outside="${String(closeOnClickOutside)}"
    data-close-on-escape="${String(closeOnEscape)}"
  >
    <div
      class="${styles.overlay} mantine-Modal-overlay"
      ${raw(
        closeOnClickOutside
          ? ` data-action="close-dialog" role="button" tabindex="-1" aria-label="${escapeHtml(t("close"))}"`
          : ' aria-hidden="true"',
      )}
    ></div>
    <div class="${styles.inner} mantine-Modal-inner">
      <div
        class="${styles.dialog} mantine-Modal-content"
        role="dialog"
        aria-modal="true"
        aria-labelledby="m3e-dialog-title"
        tabindex="-1"
      >
        <div class="${styles.header} mantine-Modal-header">
          <h2 class="mantine-Modal-title" id="m3e-dialog-title">${raw(title)}</h2>
        </div>
        <div class="${styles.body} mantine-Modal-body">
          <div class="${styles.content}" data-testid="m3e-dialog">${raw(content)}</div>
        </div>
        ${footer ? html`<div class="${styles.footer}">${raw(footer)}</div>` : ""}
      </div>
    </div>
  </div>`;
}

export function renderDialogActions({
  body,
  justify = "end",
}: {
  body: string;
  justify?: "end" | "space-between";
}): string {
  return html`<div
    class="${styles.actions}"
    data-justify="${justify}"
    data-testid="dialog-actions"
  >
    ${raw(body)}
  </div>`;
}

export function renderDialogSwitch({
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
  return html`<div class="${styles.toggle}">
    <span>${label}</span>
    ${raw(renderExpressiveSwitch({ label, checked, disabled, action }))}
  </div>`;
}

export function renderDialogTabs({
  value,
  tabs,
  action,
}: {
  value: string;
  tabs: readonly { value: string; label: string }[];
  action: string;
}): string {
  return html`<div class="${styles.tabs}" role="tablist">
    ${tabs.map(
      (tab) =>
        html`<button
          class="${styles.tab}"
          type="button"
          role="tab"
          aria-selected="${String(value === tab.value)}"
          data-action="${action}"
          data-value="${escapeHtml(tab.value)}"
        >${tab.label}</button>`,
    )}
  </div>`;
}

export function renderDialogChoiceGroup({
  label,
  value,
  options,
  name = "dialog-choice",
  disabled = false,
  action,
}: {
  label?: string;
  value: string;
  options: readonly { value: string; label: string }[];
  name?: string;
  disabled?: boolean;
  action: string;
}): string {
  return html`<div
    class="${styles.choices}"
    role="radiogroup"
    ${raw(label ? ` aria-label="${escapeHtml(label)}"` : "")}
  >
    ${options.map(
      (option) =>
        html`<label
          class="${styles.choice}"
          data-selected="${String(value === option.value)}"
          data-testid="dialog-choice"
        >
          <span>${option.label}</span>
          <input
            type="radio"
            name="${name}"
            value="${option.value}"
            ${raw(value === option.value ? " checked" : "")}
            ${raw(disabled ? " disabled" : "")}
            data-action="${action}"
          />
          <span class="${styles.radio}" aria-hidden="true"></span>
        </label>`,
    )}
  </div>`;
}
