/* Rule and batch-rule dialogs. */

import { html, raw } from "../../dom";
import { object, path, staticFields, validStaticField } from "../../core/archive";
import type { Rule, RuleGroup } from "../../core/rules";
import { redirectSchemeLabels } from "../../i18n/messages";
import type { Message, Translate } from "../../i18n/messages";
import type { Provider } from "../../transport/host";
import { renderDialogActions, renderDialogChoiceGroup, renderDialogSwitch } from "../../ui/dialog";

/* Rule form: the add/edit body of the rules dialog.
 * Ported from `molecules/RuleForm.tsx` — same field order, same validity rules, same strings.
 * The draft lives in the shell (`useState` upstream), so the renderer takes it as props and every
 * control names the `data-action` the shell has to dispatch.  Mantine primitives keep their public
 * class names (`mantine-Button-root`, `mantine-InputWrapper-*`), which is what the copied
 * `M3eDialog.module.css` selects on.
 */


export const modeLabels = {
  normal: "ruleNormal",
  fullClone: "ruleClone",
  static: "ruleStatic",
} as const;

/** The draft the shell starts from when it opens the dialog (upstream's `useState(() => …)`). */

export function ruleFormDraft({
  rule,
  staticMode,
}: {
  rule?: Rule;
  staticMode?: boolean;
}): Record<string, string> {
  return {
    path: rule?.path ?? "",
    looping: String(rule?.looping ?? false),
    mode: String(rule?.mode ?? (staticMode ? "static" : "normal")),
    destination: String(rule?.destination ?? ""),
    uidScheme: String(rule?.uidScheme ?? "0"),
    ...Object.fromEntries(
      staticFields.map((key) => [
        key,
        object(rule?.static) ? String(rule.static[key] ?? "") : "",
      ]),
    ),
  };
}

/** One Mantine `TextInput`, label + error included. */

function textField({
  id,
  label,
  value,
  readOnly,
  error,
  action,
  field,
  autofocus = false,
}: {
  id: string;
  label: string;
  value: string;
  readOnly: boolean;
  error?: string;
  action: string;
  field: string;
  autofocus?: boolean;
}): string {
  // data-action="rule-field" data-field="<name>" — the shell reads `input.value`, stores it in the
  // draft under `data-field`, and clears the error flag.
  return html`<div class="mantine-TextInput-root" data-size="md">
    <label class="mantine-InputWrapper-label" for="${id}">${label}</label>
    <input
      class="mantine-TextInput-input"
      id="${id}"
      type="text"
      value="${value}"
      ${raw(readOnly ? 'readonly aria-readonly="true"' : "")}
      ${raw(autofocus ? "data-autofocus" : "")}
      ${raw(error ? `aria-invalid="true" aria-describedby="${id}-error"` : "")}
      data-action="${action}"
      data-field="${field}"
    />
    ${error
      ? html`<div
          class="mantine-InputWrapper-error"
          id="${id}-error"
          role="alert"
        >
          ${error}
        </div>`
      : ""}
  </div>`;
}

/** One Mantine `Button variant="subtle"`. */

function button({
  label,
  action,
  submit = false,
  disabled = false,
  color,
}: {
  label: string;
  action?: string;
  submit?: boolean;
  disabled?: boolean;
  color?: "danger";
}): string {
  return html`<button
    class="mantine-Button-root"
    type="${submit ? "submit" : "button"}"
    data-variant="subtle"
    ${raw(color ? `data-color="${color}"` : "")}
    ${raw(action ? `data-action="${action}"` : "")}
    ${raw(disabled ? "disabled" : "")}
  >
    <span class="mantine-Button-label">${label}</span>
  </button>`;
}

export type RuleFormState = {
  group: RuleGroup;
  rule?: Rule;
  fields: Record<string, string>;
  error?: boolean;
};

export function renderRuleForm({
  group,
  fields,
  error,
  readOnly,
  provider,
  t,
}: {
  group: RuleGroup;
  rule?: Rule;
  staticMode?: boolean;
  fields: Record<string, string>;
  error: boolean;
  readOnly: boolean;
  provider?: Provider;
  t: Translate;
}): string {
  const field = (name: string) => fields[name] ?? "";
  const isStatic = group === "kstats" && fields.mode === "static";
  const schemes = provider?.redirectUidSchemes;
  const reportedFields = provider?.staticKstatFields;
  const editableStaticFields =
    reportedFields === undefined
      ? staticFields
      : staticFields.filter((key) => reportedFields.includes(key));
  const redirect = group === "redirects";
  const validDestination =
    path(fields.destination) && fields.destination !== fields.path;
  const valid =
    path(fields.path) &&
    (!redirect || validDestination) &&
    (!isStatic ||
      (editableStaticFields.some((key) => field(key) !== "") &&
        editableStaticFields.every(
          (key) => !field(key) || validStaticField(key, field(key)),
        )));
  // data-action="rule-form-submit" on the <form>: the shell listens for `submit` (Enter included),
  // re-runs `editRule(group, rule, fields)` and closes the dialog when `state.edit` accepts it.
  return html`<form data-action="rule-form-submit">
    <div class="mantine-Stack-root">
      ${textField({
        id: "rule-form-path",
        label: t("rulePath"),
        value: field("path"),
        readOnly,
        error:
          field("path") && !path(fields.path) ? t("rulePathInvalid") : undefined,
        action: "rule-field",
        field: "path",
        autofocus: true,
      })}
      ${group === "paths"
        ? renderDialogSwitch({
            label: t("ruleLooping"),
            checked: fields.looping === "true",
            disabled: readOnly,
            // data-action="rule-toggle-looping" — shell writes String(input.checked) to `looping`.
            action: "rule-toggle-looping",
          })
        : ""}
      ${redirect
        ? html`${textField({
              id: "rule-form-destination",
              label: t("ruleDestination"),
              value: field("destination"),
              readOnly,
              error:
                field("destination") && !validDestination
                  ? t("rulePathInvalid")
                  : undefined,
              action: "rule-field",
              field: "destination",
            })}
            ${renderDialogChoiceGroup({
              label: t("ruleUid"),
              value: field("uidScheme"),
              disabled: readOnly,
              // data-action="rule-uid" — shell writes the radio's `value` to `uidScheme`.
              action: "rule-uid",
              options: redirectSchemeLabels.map((label, value) => ({
                value: String(value),
                label: `${value} · ${t(label)}`,
              })),
            })}
            <p>${t("controlArchiveSchemes")}</p>
            <p>
              ${schemes
                ? t("controlReportedSchemes", {
                    values: schemes.join(", ") || t("archiveNoKeys"),
                  })
                : t("controlUnreportedSchemes")}
            </p>`
        : ""}
      ${group === "kstats" && !isStatic
        ? renderDialogSwitch({
            label: t("ruleClone"),
            checked: field("mode") === "fullClone",
            disabled: readOnly,
            // data-action="rule-toggle-mode" — shell writes `fullClone`/`normal` to `mode`.
            action: "rule-toggle-mode",
          })
        : ""}
      ${isStatic
        ? html`<p>${t("ruleStaticHint")} ${t("controlArchiveFields")}</p>
            <p>
              ${reportedFields
                ? t("controlReportedFields", {
                    values: reportedFields.join(", ") || t("archiveNoKeys"),
                  })
                : t("controlUnreportedFields")}
            </p>
            <div class="mantine-SimpleGrid-root" data-cols="base:1 xs:2">
              ${editableStaticFields.map((key) =>
                textField({
                  id: `rule-form-static-${key}`,
                  label: t(key as Message),
                  value: field(key),
                  readOnly,
                  error:
                    field(key) && !validStaticField(key, field(key))
                      ? t("ruleStaticInvalid")
                      : undefined,
                  action: "rule-field",
                  field: key,
                }),
              )}
            </div>`
        : ""}
      ${error ? html`<p role="alert">${t("ruleEditInvalid")}</p>` : ""}
      ${renderDialogActions({
        body: html`${button({
          label: t(readOnly ? "close" : "ruleCancel"),
          // data-action="rule-form-cancel" — shell closes the dialog.
          action: "rule-form-cancel",
        })}
        ${readOnly
          ? ""
          : button({
              label: t("ruleDraftApply"),
              submit: true,
              disabled: !valid,
            })}`,
      })}
    </div>
  </form>`;
}

/* Batch rule form: paste many paths (or `from -> to` redirects) at once.
 * Ported from `molecules/BatchRuleForm.tsx` — same line parsing, same limits, same strings.
 * The draft (`text`, `looping`, `uid`, `rejected`) lives in the shell; each control names the
 * `data-action` it dispatches.
 */


/** Everything upstream kept in `useState` for this form; the shell feeds it back in. */
export interface BatchRuleFormState {
  text: string;
  looping: boolean;
  uid: string;
  rejected: boolean;
}

/** The draft the shell starts from when it opens the dialog. */

export function batchRuleDraft(): BatchRuleFormState {
  return { text: "", looping: false, uid: "0", rejected: false };
}

export function renderBatchRuleForm({
  group,
  text,
  looping,
  uid,
  rejected,
  provider,
  t,
}: {
  group: RuleGroup;
  text: string;
  looping: boolean;
  uid: string;
  rejected: boolean;
  provider?: Provider;
  t: Translate;
}): string {
  const schemes = provider?.redirectUidSchemes;
  const redirect = group === "redirects";
  const seen = new Set<string>();
  let invalid = 0;
  const rows = text.split(/\r?\n/).flatMap((rawLine, index) => {
    const line = rawLine.trim();
    if (!line) return [];
    const parts = redirect ? line.split(/\s+->\s+/) : [line];
    const [source = "", destination = ""] = parts;
    if (
      !path(source) ||
      seen.has(source) ||
      (redirect &&
        (parts.length !== 2 || !path(destination) || destination === source))
    )
      invalid ||= index + 1;
    seen.add(source);
    return [
      { path: source, destination, uidScheme: uid, looping: String(looping) },
    ];
  });
  const valid = rows.length > 0 && rows.length <= 128 && !invalid;
  const id = "batch-rule-text";
  const error = invalid
    ? t("ruleBatchInvalid", { line: invalid })
    : rows.length > 128
      ? t("ruleBatchLimit")
      : undefined;
  // data-action="batch-form-submit" on the <form>: the shell maps the parsed rows through
  // `editRule(group, undefined, row)` and closes the dialog when `state.edit(edits)` accepts them.
  return html`<form data-action="batch-form-submit">
    <div class="mantine-Stack-root">
      <div class="mantine-Textarea-root" data-size="md">
        <label class="mantine-InputWrapper-label" for="${id}">
          ${t("ruleBatchInput")}
        </label>
        <div class="mantine-InputWrapper-description">
          ${t(redirect ? "ruleBatchRedirects" : "ruleBatchPaths")}
        </div>
        <!-- data-action="batch-field" data-field="text" — shell stores textarea.value. -->
        <textarea
          class="mantine-Textarea-input"
          id="${id}"
          rows="5"
          maxlength="65536"
          data-autofocus
          data-action="batch-field"
          data-field="text"
          ${raw(error ? `aria-invalid="true" aria-describedby="${id}-error"` : "")}
        >
${raw(text)}</textarea
        >
        ${error
          ? html`<div
              class="mantine-InputWrapper-error"
              id="${id}-error"
              role="alert"
            >
              ${error}
            </div>`
          : ""}
      </div>
      ${group === "paths"
        ? renderDialogSwitch({
            label: t("ruleLooping"),
            checked: looping,
            // data-action="batch-toggle-looping" — shell stores `input.checked`.
            action: "batch-toggle-looping",
          })
        : ""}
      ${redirect
        ? html`${renderDialogChoiceGroup({
              label: t("ruleUid"),
              value: uid,
              // data-action="batch-uid" — shell stores the radio's `value`.
              action: "batch-uid",
              options: redirectSchemeLabels.map((label, value) => ({
                value: String(value),
                label: `${value} · ${t(label)}`,
              })),
            })}
            <p>${t("controlArchiveSchemes")}</p>
            <p>
              ${schemes
                ? t("controlReportedSchemes", {
                    values: schemes.join(", ") || t("archiveNoKeys"),
                  })
                : t("controlUnreportedSchemes")}
            </p>`
        : ""}
      ${valid ? html`<p>${t("ruleBatchCount", { count: rows.length })}</p>` : ""}
      ${rejected ? html`<p role="alert">${t("ruleEditInvalid")}</p>` : ""}
      ${renderDialogActions({
        body: html`<button
            class="mantine-Button-root"
            type="button"
            data-variant="subtle"
            data-action="batch-form-cancel"
          >
            <span class="mantine-Button-label">${t("ruleCancel")}</span>
          </button>
          <button
            class="mantine-Button-root"
            type="submit"
            data-variant="subtle"
            ${raw(valid ? "" : "disabled")}
          >
            <span class="mantine-Button-label">${t("ruleDraftApply")}</span>
          </button>`,
      })}
    </div>
  </form>`;
}
