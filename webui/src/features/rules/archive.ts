/* Rule archive: grouping, drafts, review dialog. */

import { html, raw } from "../../dom";
import { compareArchives } from "../../core/archive";
import { readRules } from "../../core/rules";
import type { Rule, RuleGroup, RuleArchiveState } from "../../core/rules";
import { redirectSchemeLabels } from "../../i18n/messages";
import type { Message, Translate } from "../../i18n/messages";
import type { Provider } from "../../transport/host";
import { renderBatchRuleForm, modeLabels, renderRuleForm } from "./forms";
import type { BatchRuleFormState, RuleFormState } from "./forms";
import { renderDialogActions, renderM3eDialog } from "../../ui/dialog";
import { renderSegmentedSection } from "../../ui/controls";
import { renderSettingsRow } from "../../ui/rows";
import { renderArchiveDifference } from "../archive";
import styles from "./rules.module.css";
import uiStyles from "../../ui/ui.module.css";

/* Rule archive: the overview block plus one section per rule group, and the dialogs they open.
 * Ported from `organisms/RuleArchive.tsx` — same sections, same row order, same strings, same
 * class names (`panels.module.css` for the diff/change lines, `RuleArchive.module.css` for the
 * source blocks and the group spacing).
 *
 * The upstream component owned its dialog state in `useState`.  Here that state is passed in
 * (`dialog`, `review`, `removeError`) together with the two form drafts (`form`, `batch`), and every
 * control carries the `data-action` the shell dispatches.  Row-level targets are encoded in the
 * action name because `SettingsRow` has one action slot: `name:<group>:<rule id>`.
 */

type State = RuleArchiveState;

const groupLabels = {
  paths: "pathRules",
  maps: "mapRules",
  kstats: "kstatRules",
  redirects: "redirectRules",
} satisfies Record<RuleGroup, Message>;
const groupHints = {
  paths: "rulePathHint",
  maps: "ruleMapHint",
  kstats: "ruleKstatHint",
  redirects: "ruleRedirectHint",
} satisfies Record<RuleGroup, Message>;

/** The dialog the archive currently shows (upstream's `useState<Dialog>`). */
export type RuleArchiveDialog =
  | {
      kind: "edit" | "remove" | "batch";
      group: RuleGroup;
      rule?: Rule;
      staticMode?: boolean;
    }
  | { kind: "discard" };

/** The pending "review and save" body (upstream's `review` state). */
export type RuleArchiveReview = {
  draft: NonNullable<State["draft"]>;
  saved: NonNullable<State["saved"]>;
};

/** Mantine `Button variant="subtle"`, the two colours this file uses. */

function button({
  label,
  action,
  disabled = false,
  loading = false,
  color,
  ariaLabel,
}: {
  label: string;
  action: string;
  disabled?: boolean;
  loading?: boolean;
  color?: "danger";
  ariaLabel?: string;
}): string {
  return html`<button
    type="button"
    class="mantine-Button-root"
    data-variant="subtle"
    data-action="${action}"
    ${raw(disabled ? "disabled" : "")}
    ${raw(loading ? 'data-loading="true"' : "")}
    ${raw(color === "danger" ? 'data-color="danger"' : "")}
    ${raw(ariaLabel ? `aria-label="${ariaLabel}"` : "")}
  >
    <span class="mantine-Button-label">${label}</span>
  </button>`;
}

export function renderRuleArchive({
  groups,
  state,
  demo,
  connected,
  provider,
  leading,
  mode = "rules",
  body,
  dialog,
  review,
  removeError = false,
  form,
  batch,
  t,
}: {
  groups: RuleGroup[];
  state: State;
  demo: boolean;
  connected: boolean;
  provider?: Provider;
  /** Pre-rendered lead block (`leading` children upstream). */
  leading?: string;
  mode?: "overview" | "rules";
  /** Pre-rendered page body (`children` upstream). */
  body?: string;
  dialog?: RuleArchiveDialog;
  review?: RuleArchiveReview;
  removeError?: boolean;
  form?: RuleFormState;
  batch?: BatchRuleFormState;
  t: Translate;
}): string {
  const { current, base, draft, saved, loading, saving, canEdit, error } = state;
  const diff =
    base?.formatStatus === "valid" && current?.formatStatus === "valid" && draft
      ? compareArchives(base.value, current.value)
      : undefined;
  const empty = saved?.kind === "empty";
  const exposeSource =
    Boolean(error) || (base !== undefined && base.formatStatus !== "valid");
  const reason: Message | undefined = !connected
    ? demo
      ? "ruleLocalOnly"
      : "archiveHostUnavailable"
    : loading
      ? "loading"
      : error
        ? "ruleWaitForRefresh"
        : !base
          ? "archiveUnavailable"
          : base.formatStatus !== "valid"
            ? base.formatStatus === "unknown"
              ? "archiveSchemaNote"
              : "archiveFormatInvalid"
            : !state.writable
              ? "archiveStreamUnavailable"
              : base.unrepresentable
                ? "ruleDiffBlocked"
                : undefined;
  const title: Message =
    dialog?.kind === "discard"
      ? "ruleDiscard"
      : dialog?.kind === "batch"
        ? "ruleBatchAdd"
        : dialog?.kind === "remove"
          ? "ruleDelete"
          : dialog?.rule
            ? canEdit
              ? "ruleEdit"
              : "ruleView"
            : dialog?.staticMode
              ? "ruleAddStatic"
              : "ruleAdd";
  const receipt = saved?.receipt;

  const overviewBlock =
    mode === "overview"
      ? html`${raw(leading ?? "")}
        ${renderSegmentedSection({
          title: t("archiveDeviceState"),
          body: html`${renderSettingsRow({
            icon: "archive",
            title: loading
              ? t("loading")
              : empty
                ? t("archiveNoSaved")
                : saved
                  ? t("archiveSaved")
                  : t("archiveUnavailable"),
            detail: t("ruleArchiveOnly"),
          })}
          ${saved?.kind === "saved" && base?.formatStatus === "valid"
            ? renderSettingsRow({
                icon: "archive",
                title: t("archiveRuleCount", { count: base.ruleCount ?? 0 }),
              })
            : ""}
          ${reason
            ? renderSettingsRow({
                icon: "notice",
                title: t("archiveAvailability"),
                detail: t(reason),
              })
            : ""}
          ${draft
            ? renderSettingsRow({ icon: "notice", title: t("ruleDraft") })
            : ""}
          ${error
            ? renderSettingsRow({
                icon: "notice",
                title: t("archiveOperationFailed"),
                detail: t(error),
                role: "alert",
              })
            : ""}
          ${state.verified && receipt
            ? renderSettingsRow({
                icon: "active",
                title: t("archiveSaved"),
                detail: t("ruleSaved", {
                  revision: receipt.revision,
                  bytes: receipt.bytes,
                }),
                role: "status",
              })
            : ""}
          ${!state.verified && saved?.kind === "saved" && !receipt
            ? renderSettingsRow({
                icon: "notice",
                title: t("archiveReceiptMissing"),
              })
            : ""}
          ${renderSettingsRow({
            icon: "restore",
            title: t("archiveRefresh"),
            disabled: !connected || loading || saving,
            action: "archive-refresh",
          })}`,
        })}
        ${renderSegmentedSection({
          title: t("saveDraft"),
          body: html`${renderSettingsRow({
            icon: "save",
            title: t("archiveReviewSave"),
            detail: t(reason ?? "ruleNoEdits"),
            disabled:
              !canEdit ||
              !draft ||
              !saved ||
              !diff?.changes.length ||
              diff.truncated,
            // Opens the review dialog with the current draft/saved pair.
            action: "archive-review",
          })}
          ${draft
            ? html`${renderSettingsRow({
                  icon: "restore",
                  title: t("ruleDiscard"),
                  disabled: loading || saving,
                  action: "rules-discard",
                })}
                ${exposeSource
                  ? html`<details class="${styles.sourceBlock}">
                      <summary>${t("ruleDraftText")}</summary>
                      <pre class="${styles.source}">${draft.text}</pre>
                    </details>`
                  : ""}`
            : ""}
          ${exposeSource && saved?.text !== undefined
            ? html`<details class="${styles.sourceBlock}">
                <summary>${t("ruleSourceText")}</summary>
                <pre class="${styles.source}">${saved.text}</pre>
              </details>`
            : ""}`,
        })}`
      : "";

  const groupBlocks = groups.map((group) => {
    const entries = current ? readRules(current, group) : [];
    return html`<div class="${styles.group}">
      ${renderSegmentedSection({
        title: t(groupLabels[group]),
        body: html`${group === "kstats"
            ? renderSettingsRow({
                icon: "add",
                title: t("ruleAddStatic"),
                detail: t("ruleStaticAddHint"),
                disabled: !canEdit,
                action: `rules-add-static:${group}`,
              })
            : ""}
          ${renderSettingsRow({
            icon: "add",
            title: t("ruleAdd"),
            detail: t(groupHints[group]),
            disabled: !canEdit,
            action: `rules-add:${group}`,
          })}
          ${group !== "kstats"
            ? renderSettingsRow({
                icon: "batch",
                title: t("ruleBatchAdd"),
                detail: t(
                  group === "redirects"
                    ? "ruleBatchRedirects"
                    : "ruleBatchPaths",
                ),
                disabled: !canEdit,
                action: `rules-batch:${group}`,
              })
            : ""}
          ${entries.map((rule) => {
            const detail =
              group === "paths"
                ? t(rule.looping ? "ruleLooping" : "ruleOnce")
                : group === "kstats"
                  ? t(modeLabels[rule.mode as keyof typeof modeLabels])
                  : group === "redirects"
                    ? `→ ${rule.destination}\n${String(rule.uidScheme)} · ${t(
                        redirectSchemeLabels[Number(rule.uidScheme)] ?? "unknown",
                      )}`
                    : t("ruleMapHint");
            return renderSettingsRow({
              icon: group,
              title: rule.path,
              detail,
              action: `rules-edit:${group}:${rule.id}`,
              endAction: canEdit
                ? button({
                    label: t("ruleRemoveEntry"),
                    color: "danger",
                    ariaLabel: t("ruleRemoveNamed", { path: rule.path }),
                    action: `rules-remove:${group}:${rule.id}`,
                  })
                : undefined,
            });
          })}
          ${!entries.length && !loading && !error && current?.formatStatus === "valid"
            ? renderSettingsRow({ icon: group, title: t("rulesEmpty") })
            : ""}`,
      })}
      ${entries.length > 0
        ? html`<p class="${styles.removalHint}">${t("ruleRemovalArchiveOnly")}</p>`
        : ""}
    </div>`;
  });

  const draftFooter =
    mode === "rules" && draft
      ? renderSegmentedSection({
          title: t("ruleDraft"),
          body: renderSettingsRow({
            icon: "notice",
            title: t("rulesDraftOverview"),
            // Sends the page to `#/rules/overview`.
            action: "rules-open-draft-overview",
          }),
        })
      : "";

  const dialogBody = html`${review && base && current
      ? html`<div class="mantine-Stack-root">
          <p>${t("archiveConfirmWarning")}</p>
          <p class="${uiStyles.change}">
            ${empty
              ? t("archiveNoSaved")
              : t("ruleCurrentRevision", {
                  revision: review.saved.revision ?? "",
                })}
          </p>
          <p>${t("archiveConfirmDiff")}</p>
          ${raw(renderArchiveDifference({ base, candidate: current, t }))}
          ${review.saved.text !== undefined
            ? html`<details>
                <summary>${t("ruleSourceText")}</summary>
                <pre class="${styles.source}">${review.saved.text}</pre>
              </details>`
            : ""}
          <details>
            <summary>${t("ruleDraftText")}</summary>
            <pre class="${styles.source}">${review.draft.text}</pre>
          </details>
          <div class="mantine-Alert-root" data-color="info">
            <div class="mantine-Alert-body">
              <div class="mantine-Alert-label">${t("archiveSaveEffect")}</div>
            </div>
          </div>
          ${renderDialogActions({
            body: html`${button({
                label: t("ruleCancel"),
                disabled: saving,
                action: "rules-close-dialog",
              })}
              ${button({
                label: t("archiveConfirmSaveAction"),
                loading: saving,
                disabled:
                  !canEdit ||
                  review.saved !== saved ||
                  review.draft !== draft ||
                  Boolean(diff?.truncated),
                // The shell writes `review.draft` over `review.saved`.
                action: "archive-save",
              })}`,
          })}
        </div>`
      : ""}
    ${dialog?.kind === "edit"
      ? html`<div class="mantine-Stack-root">
          ${raw(
            renderRuleForm({
              group: dialog.group,
              rule: dialog.rule,
              staticMode: dialog.staticMode,
              fields: form?.fields ?? {},
              error: form?.error ?? false,
              readOnly: !canEdit,
              provider,
              t,
            }),
          )}
          ${dialog.rule && canEdit
            ? button({
                label: t("ruleDelete"),
                color: "danger",
                action: `rules-remove:${dialog.group}:${dialog.rule.id}`,
              })
            : ""}
        </div>`
      : ""}
    ${dialog?.kind === "batch" && canEdit
      ? raw(
          renderBatchRuleForm({
            group: dialog.group,
            text: batch?.text ?? "",
            looping: batch?.looping ?? false,
            uid: batch?.uid ?? "0",
            rejected: batch?.rejected ?? false,
            provider,
            t,
          }),
        )
      : ""}
    ${dialog && (dialog.kind === "remove" || dialog.kind === "discard")
      ? html`<div class="mantine-Stack-root">
          <p class="${uiStyles.change}">
            ${dialog.kind === "discard"
              ? t("ruleDiscardNote")
              : t("ruleDeleteNote", { path: dialog.rule?.path ?? "" })}
          </p>
          ${removeError ? html`<p role="alert">${t("ruleWaitForRefresh")}</p>` : ""}
          ${renderDialogActions({
            body: html`${button({
                label: t("ruleCancel"),
                action: "rules-close-dialog",
              })}
              ${button({
                label: t(dialog.kind === "discard" ? "ruleDiscard" : "ruleDelete"),
                color: "danger",
                disabled: dialog.kind === "remove" && !canEdit,
                // `rules-confirm-remove:<group>:<id>` runs `state.edit({group, before})`;
                // `archive-discard` runs `state.discard()`.
                action:
                  dialog.kind === "discard"
                    ? "archive-discard"
                    : `rules-confirm-remove:${dialog.group}:${dialog.rule?.id ?? ""}`,
              })}`,
          })}
        </div>`
      : ""}`;

  const dialogMarkup = raw(
    renderM3eDialog({
      opened: Boolean(dialog || review),
      title: t(review ? "archiveConfirmSave" : title),
      body: dialogBody,
      t,
    }),
  );

  return html`${raw(overviewBlock)}${raw(body ?? "")}${groupBlocks}${raw(
    draftFooter,
  )}${dialogMarkup}`;
}
