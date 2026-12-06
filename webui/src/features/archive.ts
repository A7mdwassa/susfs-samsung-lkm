/* Archive panel: preview, save/review, import/export, restore. */

import { html, raw } from "../dom";
import { hasArchiveWriter, compareArchives, previewArchive, archiveErrorMessage, writeArchive, inspectArchive, exportConfig, importConfig, sameArchiveText } from "../core/archive";
import { upgradeArchive } from "../core/rules";
import type { Message, Translate } from "../i18n/messages";
import { ArchiveCommandError } from "../transport/archive";
import type { ArchiveBackup, ArchiveBridge, ArchiveReceipt, SavedArchive } from "../transport/archive";
import type { OperationPlan } from "../transport/protocol";
import { renderIcon } from "../ui/icons";
import { renderDialogActions, renderM3eDialog } from "../ui/dialog";
import { renderSettingsList, renderSettingsRow } from "../ui/rows";
import uiStyles from "../ui/ui.module.css";

/* Archive panel: preview / save / export / restore / interchange rows plus the one dialog they
 * all open.  Ported from `organisms/ArchivePanel.tsx` — same rows, same dialog sections in the
 * same order, same strings and class names.
 *
 * The upstream component owned the whole async workflow (preview a file, list backups, commit a
 * staged archive, verify the receipt).  Here the renderer is pure: the shell that owns the state
 * passes it in as `state`, calls `features/config/*` and `transport/archiveBridge` itself, and
 * reacts to the `data-action`s documented on each interactive element below.  Local state became
 * props for the same reason (`opened`, `confirming`, `restoring`, `source`, …); nothing in this
 * file touches the device.
 */

type Preview = Awaited<ReturnType<typeof previewArchive>>;

/** Everything upstream kept in `useState`/`useRef` for this panel, fed back in by the shell. */
export type ArchivePanelState = {
  opened: boolean;
  result?: Preview;
  savedResult?: Preview;
  saved?: SavedArchive;
  comparison?: Preview;
  source?: string;
  confirming: boolean;
  restoring: boolean;
  importing: boolean;
  original?: string;
  upgradeBase?: string;
  saving: boolean;
  needsVerification: boolean;
  loadingSaved: boolean;
  operationError?: Message;
  receipt?: ArchiveReceipt;
  plan?: OperationPlan;
  backups?: ArchiveBackup[];
  backupListError: boolean;
  backupId: string;
  /** `FileInput`'s chosen file; its name is what Mantine would show in the field. */
  file: File | null;
};

/** Mantine's `InputWrapper` chrome, kept so the copied `*.module.css` selectors still match. */

function inputWrapper({
  label,
  htmlFor,
  description,
  error,
  control,
}: {
  label: string;
  htmlFor?: string;
  description?: string;
  error?: string;
  control: string;
}): string {
  return html`<div class="mantine-InputWrapper-root">
    <label class="mantine-InputWrapper-label" ${raw(htmlFor ? `for="${htmlFor}"` : "")}>${label}</label>
    <div class="mantine-Input-wrapper">${raw(control)}</div>
    ${description
      ? html`<div class="mantine-InputWrapper-description">${description}</div>`
      : ""}
    ${error ? html`<div class="mantine-InputWrapper-error">${error}</div>` : ""}
  </div>`;
}

/** Mantine `Alert` stand-in: same root class, same colour attribute, same child label. */

function alert({
  color,
  role,
  body,
}: {
  color: "info" | "warning" | "danger" | "success";
  role?: "alert" | "status";
  body: string;
}): string {
  return html`<div
    class="mantine-Alert-root"
    data-color="${color}"
    ${raw(role ? `role="${role}"` : "")}
  >
    <div class="mantine-Alert-body">
      <div class="mantine-Alert-label">${raw(body)}</div>
    </div>
  </div>`;
}

/** Mantine `Button` stand-in; `data-variant`/`data-loading` are the attributes Mantine emits. */

function button({
  label,
  action,
  variant = "subtle",
  disabled = false,
  loading = false,
  color,
  ariaLabel,
}: {
  label: string;
  action: string;
  variant?: "subtle";
  disabled?: boolean;
  loading?: boolean;
  color?: "danger";
  ariaLabel?: string;
}): string {
  return html`<button
    type="button"
    class="mantine-Button-root"
    data-variant="${variant}"
    data-action="${action}"
    ${raw(disabled ? "disabled" : "")}
    ${raw(loading ? 'data-loading="true"' : "")}
    ${raw(color === "danger" ? 'data-color="danger"' : "")}
    ${raw(ariaLabel ? `aria-label="${ariaLabel}"` : "")}
  >${label}</button>`;
}

/** The diff block shared with `RuleArchive`: added/removed/changed paths and the truncation note. */

export function renderArchiveDifference({
  base,
  candidate,
  t,
}: {
  base: Preview | undefined;
  candidate: Preview;
  t: Translate;
}): string {
  if (candidate.error || !candidate.value) return "";
  let result: ReturnType<typeof compareArchives> | undefined;
  if (base && !base.error && base.value)
    result = compareArchives(base.value, candidate.value);
  return html`${result && result.changes.length === 0 && !result.truncated
      ? html`<p>${t("archiveNoChanges")}</p>`
      : ""}
    ${result?.changes.map(
      (change) => html`<p class="${uiStyles.change}">
        <strong
          >${t(
            change.kind === "added"
              ? "archiveAdded"
              : change.kind === "removed"
                ? "archiveRemoved"
                : "archiveChanged",
          )}:</strong
        >
        <code>${change.path || "/"}</code>
      </p>`,
    )}
    ${result?.truncated ? html`<output>${t("archiveDiffTruncated")}</output>` : ""}`;
}

export function renderArchivePanel({
  t,
  archive,
  archiveImport,
  workflow,
  state,
}: {
  t: Translate;
  archive?: ArchiveBridge;
  archiveImport: boolean;
  workflow: boolean;
  state: ArchivePanelState;
}): string {
  const {
    opened,
    result,
    savedResult,
    saved,
    comparison,
    source,
    confirming,
    restoring,
    importing,
    original,
    upgradeBase,
    saving,
    needsVerification,
    loadingSaved,
    operationError,
    receipt,
    plan,
    backups,
    backupListError,
    backupId,
    file,
  } = state;

  /* `completeDiff`/`canConfirm` are pure: they only read state the shell already holds. */
  const completeDiff =
    result?.formatStatus === "valid" &&
    !result.unrepresentable &&
    savedResult?.value !== undefined &&
    !savedResult.unrepresentable &&
    !compareArchives(savedResult.value, result.value).truncated;
  const hasWriter = hasArchiveWriter(archive);
  const canConfirm =
    hasWriter &&
    completeDiff &&
    !needsVerification &&
    !loadingSaved &&
    (saved?.kind === "empty" || savedResult?.formatStatus === "valid") &&
    (upgradeBase === undefined || saved?.text === upgradeBase) &&
    (!importing || (archiveImport && !!archive?.import)) &&
    (!restoring || (saved?.kind === "saved" && !!archive?.restore));
  const upgrade =
    !restoring && !importing && !result && saved?.text
      ? upgradeArchive(saved.text)
      : undefined;

  const rows = renderSettingsList({
    label: t("archive"),
    body: html`${renderSettingsRow({
        icon: "archive",
        title: t("preview"),
        detail: archive ? t("archiveHostNote") : t("archivePreviewOnly"),
        action: "archive-open",
        trailing: renderIcon({ name: "chevron" }),
      })}
      ${renderSettingsRow({
        icon: "save",
        title: t(workflow ? "workflowSaveArchive" : "save"),
        detail: workflow
          ? t("workflowNotice")
          : hasWriter
            ? t("archiveSaveDetail")
            : archive
              ? t("archiveStreamUnavailable")
              : t("archiveHostUnavailable"),
        disabled: !hasWriter,
        action: hasWriter ? "archive-open-save" : undefined,
      })}
      ${renderSettingsRow({
        icon: "export",
        title: t(workflow ? "workflowExportArchive" : "export"),
        detail: workflow
          ? t("workflowNotice")
          : archive
            ? t("archiveExportDetail")
            : t("archiveHostUnavailable"),
        disabled: !archive,
        action: archive ? "archive-open-export" : undefined,
      })}
      ${renderSettingsRow({
        icon: "restore",
        title: t("restore"),
        detail: t("archiveRestoreDetail"),
        disabled: !hasWriter || !archive?.restore,
        action:
          hasWriter && archive?.restore ? "archive-open-restore" : undefined,
      })}
      ${renderSettingsRow({
        icon: "archive",
        title: t("archiveInterchange"),
        detail: t("archiveInterchangeNote"),
        action: "archive-open-import",
        trailing: renderIcon({ name: "chevron" }),
      })}`,
  });

  /* Preview pane: device state, file/backup pickers, then the parsed result and the diff. */
  const previewPane = html`<p>${t(restoring ? "archiveRestoreDetail" : "previewPending")}</p>
    ${importing && (!archiveImport || !archive?.import)
      ? html`<p>${t("archiveImportUnavailable")}</p>`
      : ""}
    <section aria-label="${t("archiveDeviceState")}">
      <strong>${t("archiveDeviceState")}:</strong>
      ${loadingSaved
        ? t("loading")
        : saved?.kind === "saved"
          ? t("archiveSaved")
          : saved?.kind === "empty"
            ? t("archiveNoSaved")
            : t("archiveUnavailable")}
      ${saved?.receipt
        ? html`<p class="${uiStyles.muted}">
            ${t("archiveReceipt", {
              revision: saved.receipt.revision.slice(0, 12),
              bytes: saved.receipt.bytes,
            })}
          </p>`
        : ""}
      ${saved?.kind === "saved" && saved.receiptStatus === "missing"
        ? alert({ color: "warning", body: t("archiveReceiptMissing") })
        : ""}
    </section>
    ${upgrade
      ? button({
          label: t("archiveUpgrade"),
          action: "archive-upgrade",
          variant: "subtle",
        })
      : ""}
    ${restoring
      ? inputWrapper({
          label: t("archiveBackupList"),
          htmlFor: "archive-backup",
          description: t(
            backupListError
              ? "archiveBackupsUnavailable"
              : backups?.length
                ? "archiveBackupChoice"
                : backups
                  ? "archiveBackupsEmpty"
                  : "loading",
          ),
          control: html`<select
            id="archive-backup"
            class="${uiStyles.file}"
            data-action="archive-backup-select"
            ${raw(!backups?.length || backupListError ? "disabled" : "")}
          >
            <option value="" ${raw(backupId === "" ? "selected" : "")}>
              ${t("archiveBackupChoice")}
            </option>
            ${(backups ?? []).map(
              (backup) => html`<option
                value="${backup.id}"
                ${raw(backup.id === backupId ? "selected" : "")}
                ${raw(backup.valid ? "" : "disabled")}
              >
                ${t(
                  backup.valid ? "archiveBackupEntry" : "archiveBackupInvalid",
                  {
                    time: new Date(backup.modifiedAt * 1000).toLocaleString(),
                    bytes: backup.bytes,
                    revision:
                      backup.revision?.slice(0, 12) ?? backup.id.slice(0, 8),
                  },
                )}
              </option>`,
            )}
          </select>`,
        })
      : ""}
    ${inputWrapper({
      label: t(importing ? "archiveImportFile" : "archiveFile"),
      htmlFor: "archive-file",
      control: html`<input
          id="archive-file"
          type="file"
          class="${uiStyles.file}"
          accept=".json,application/json"
          data-action="archive-file"
        />
        <label class="mantine-FileInput-trigger" for="archive-file">${t("archiveFile")}</label>
        ${file
          ? html`<span class="mantine-FileInput-placeholder">${file.name}</span>
              <button
                type="button"
                class="mantine-FileInput-clear"
                data-action="archive-clear-file"
                aria-label="${t("clearFile")}"
              >${raw(renderIcon({ name: "close" }))}</button>`
          : ""}`,
    })}
    ${result?.error ? html`<p role="alert">${t(result.error)}</p>` : ""}
    ${original !== undefined
      ? html`<details>
          <summary>${t("archiveImportOriginal")}</summary>
          <pre class="${uiStyles.preview}">${original}</pre>
        </details>`
      : ""}
    ${result && !result.error
      ? html`<section aria-label="${t("archiveSource")}">
            <p>
              <strong>${t("archiveSource")}:</strong> ${source}
            </p>
            <p>
              <strong>${t("archiveSchema")}:</strong>
              ${result.schema ?? t("archiveSchemaUnknown")}
            </p>
            <p class="${uiStyles.muted}">
              ${t(
                result.formatStatus === "valid"
                  ? "archiveFormatValid"
                  : result.formatStatus === "invalid"
                    ? "archiveFormatInvalid"
                    : "archiveSchemaNote",
              )}
            </p>
            ${result.ambiguous
              ? html`<p role="alert">${t("archiveAmbiguous")}</p>`
              : ""}
            ${result.ruleCount !== undefined
              ? html`<p>${t("archiveRuleCount", { count: result.ruleCount })}</p>`
              : ""}
            ${result.unknownFields.length > 0
              ? alert({
                  color: "info",
                  body: t("archiveUnknownFields", {
                    fields: result.unknownFields.slice(0, 20).join(", "),
                  }),
                })
              : ""}
            <p>
              <strong>${t("archiveExpectedEffect")}:</strong>
              ${t("archiveSaveEffect")}
            </p>
          </section>
          <section aria-label="${t("archiveDeviceDiff")}">
            <strong>${t("archiveDeviceDiff")}</strong>
            ${raw(
              renderArchiveDifference({
                base: savedResult,
                candidate: result,
                t,
              }),
            )}
            ${saved?.text !== undefined
              ? html`<details>
                  <summary>${t("controlSavedOriginal")}</summary>
                  <pre class="${uiStyles.preview}">${saved.text}</pre>
                </details>`
              : ""}
          </section>
          ${inputWrapper({
            label: t("archiveCompare"),
            htmlFor: "archive-compare",
            control: html`<input
                id="archive-compare"
                type="file"
                class="${uiStyles.file}"
                accept=".json,application/json"
                data-action="archive-compare-file"
              />
              <label class="mantine-FileInput-trigger" for="archive-compare"
                >${t("archiveFile")}</label
              >
              ${comparison
                ? html`<button
                      type="button"
                      class="mantine-FileInput-clear"
                      data-action="archive-clear-compare"
                      aria-label="${t("clearFile")}"
                    >${raw(renderIcon({ name: "close" }))}</button>`
                : ""}`,
          })}
          ${comparison?.error
            ? html`<p role="alert">${t(comparison.error)}</p>`
            : ""}
          ${comparison?.text !== undefined
            ? html`<p class="${uiStyles.muted}">${t("archiveCompareNote")}</p>
                ${comparison.ambiguous
                  ? html`<p role="alert">${t("archiveAmbiguous")}</p>`
                  : ""}
                ${raw(
                  renderArchiveDifference({
                    base: result,
                    candidate: comparison,
                    t,
                  }),
                )}
                <p>
                  <strong
                    >${t("archiveCandidate")} · ${t("archiveSchema")}:</strong
                  >
                  ${comparison.schema ?? t("archiveSchemaUnknown")}
                </p>
                <pre class="${uiStyles.preview}">${comparison.text}</pre>`
            : ""}
          <p>
            <strong>${t("archiveBaseline")}</strong>
          </p>
          <pre class="${uiStyles.preview}">${result.text}</pre>`
      : ""}
    ${operationError
      ? alert({ color: "danger", role: "alert", body: t(operationError) })
      : ""}
    ${upgradeBase !== undefined &&
    saved?.text !== upgradeBase &&
    !receipt
      ? html`<p role="alert">${t("archiveUpgradeStale")}</p>`
      : ""}
    ${result?.formatStatus === "valid" && savedResult && !completeDiff
      ? html`<p role="alert">${t("ruleDiffBlocked")}</p>`
      : ""}
    ${receipt
      ? alert({
          color: "success",
          role: "status",
          body: t(
            restoring ? "archiveRestoredReceipt" : "archiveSavedReceipt",
            {
              revision: receipt.revision.slice(0, 12),
              bytes: receipt.bytes,
            },
          ),
        })
      : ""}
    ${plan
      ? alert({
          color: plan.status === "blocked" ? "warning" : "info",
          body: t("operationPlanSummary", {
            count: plan.items.length,
            eligible: plan.items.filter((item) => item.eligibility === "eligible")
              .length,
            blocked: plan.items.filter((item) => item.eligibility !== "eligible")
              .length,
          }),
        })
      : ""}
    ${renderDialogActions({
      justify: "space-between",
      body: html`${button({
          label: t("archiveRefresh"),
          action: "archive-refresh",
          variant: "subtle",
        })}
        <div class="mantine-Group-root">
          ${button({
            label: t(
              importing
                ? "archiveExportConfig"
                : workflow
                  ? "workflowExportArchive"
                  : "export",
            ),
            action: "archive-export-saved",
            variant: "subtle",
            disabled: saved?.kind !== "saved",
          })}
          ${button({
            label: t(restoring ? "archiveReviewRestore" : "archiveReviewSave"),
            action: "archive-review",
            variant: "subtle",
            disabled: !canConfirm,
          })}
        </div>`,
    })}`;

  /* Confirmation pane: what will be written, the diff against the device, then the commit. */
  const confirmPane = html`<p>
      ${t(restoring ? "archiveRestoreWarning" : "archiveConfirmWarning")}
    </p>
    ${result && !result.error
      ? html`<section
          aria-label="${t(
            restoring ? "archiveConfirmRestore" : "archiveConfirmSave",
          )}"
        >
          <p>
            <strong>${t("archiveSource")}:</strong> ${source}
          </p>
          <p>
            <strong>${t("archiveSchema")}:</strong>
            ${result.schema ?? t("archiveSchemaUnknown")}
          </p>
          <p>${t("archiveRuleCount", { count: result.ruleCount ?? 0 })}</p>
          <p>${t("archiveConfirmDiff")}</p>
          ${raw(
            renderArchiveDifference({ base: savedResult, candidate: result, t }),
          )}
          ${saved?.text !== undefined
            ? html`<details>
                <summary>${t("controlSavedOriginal")}</summary>
                <pre class="${uiStyles.preview}">${saved.text}</pre>
              </details>`
            : ""}
          <details>
            <summary>${t("controlCandidateOriginal")}</summary>
            <pre class="${uiStyles.preview}">${result.text}</pre>
          </details>
        </section>`
      : ""}
    ${alert({ color: "info", body: t("archiveSaveEffect") })}
    ${operationError
      ? alert({ color: "danger", role: "alert", body: t(operationError) })
      : ""}
    ${renderDialogActions({
      body: html`${button({
          label: t("archiveBack"),
          action: "archive-back",
          variant: "subtle",
          disabled: saving,
        })}
        ${button({
          label: t("archiveRefresh"),
          action: "archive-refresh",
          variant: "subtle",
          loading: loadingSaved,
          disabled: saving,
        })}
        ${button({
          label: t(
            restoring ? "archiveRestoreAction" : "archiveConfirmSaveAction",
          ),
          action: "archive-confirm",
          variant: "subtle",
          loading: saving,
          disabled: !canConfirm,
        })}`,
    })}`;

  const dialogBody = html`<div class="mantine-Stack-root">
    ${workflow ? html`<p>${t("workflowNotice")}</p>` : ""}
    ${confirming ? confirmPane : previewPane}
  </div>`;

  const dialog = renderM3eDialog({
    opened,
    title: t(
      confirming
        ? restoring
          ? "archiveConfirmRestore"
          : "archiveConfirmSave"
        : importing
          ? "archiveInterchange"
          : "preview",
    ),
    body: dialogBody,
    t,
    closeOnClickOutside: !saving,
    closeOnEscape: !saving,
  });

  return html`${rows}${raw(dialog)}`;
}

// Shell half of `organisms/ArchivePanel.tsx`: the useStates, refs and handlers the renderer
// (`components/organisms/ArchivePanel.ts`) no longer owns after becoming a pure HTML function.

type PanelPreview = NonNullable<ArchivePanelState["result"]>;

export interface ArchivePanelShellDeps {
  /** `rulesState.panel`; the class mutates it in place. */
  panel: ArchivePanelState;
  /** Current page archive store; call for a fresh snapshot after a write. */
  archive: () => import("../core/rules").RuleArchiveState;
  bridge?: ArchiveBridge;
  render(): void;
  t: import("../i18n/messages").Translate;
}

export class ArchivePanelShell {
  /** Request tokens mirror the upstream refs so late async results are dropped. */
  private request = 0;
  private compareRequest = 0;
  private savedRequest = 0;
  private listRequest = 0;
  private committing = false;

  constructor(private readonly deps: ArchivePanelShellDeps) {}

  /** Handles one data-action click; true when it belonged to this panel. */
  handle(action: string, _el: HTMLElement): boolean {
    // Row-level actions also work while the dialog is closed.
    switch (action) {
      case "archive-open":
      case "archive-open-save":
      case "archive-open-export":
        this.open();
        return true;
      case "archive-open-restore":
        this.open({ restore: true });
        return true;
      case "archive-open-import":
        this.open({ importing: true });
        return true;
      case "close-dialog":
        if (!this.panel.opened) return false;
        this.close();
        return true;
      default:
        break;
    }
    if (!this.panel.opened) return false;
    switch (action) {
      case "archive-upgrade":
        this.upgrade();
        return true;
      case "archive-refresh":
        void this.refreshSaved();
        if (this.panel.restoring) void this.refreshBackups();
        return true;
      case "archive-export-saved":
        void this.exportSaved(this.panel.importing);
        return true;
      case "archive-review":
        // Owned while this dialog is open; rules.ts keeps it for the RuleArchive dialog.
        if (this.panel.confirming || this.panel.saving) return true;
        this.panel.operationError = undefined;
        this.panel.confirming = true;
        this.render();
        return true;
      case "archive-back":
        this.panel.confirming = false;
        this.render();
        return true;
      case "archive-confirm":
        void this.save();
        return true;
      case "archive-clear-file":
        void this.importFile(null);
        return true;
      case "archive-clear-compare":
        void this.compareFile(null);
        return true;
      default:
        return false;
    }
  }

  /** `<input type="file">` change (`archive-file`) and `<select>` change (`archive-backup-select`). */
  handleChange(
    action: string,
    el: HTMLInputElement | HTMLSelectElement,
  ): boolean {
    switch (action) {
      case "archive-file":
        void this.importFile(selectedFile(el));
        return true;
      case "archive-compare-file":
        void this.compareFile(selectedFile(el));
        return true;
      case "archive-backup-select": {
        const backup = this.panel.backups?.find(
          (entry) => entry.id === el.value,
        );
        void this.selectBackup(backup);
        return true;
      }
      // The renderer emits these as clicks; accepting the change event too is harmless.
      case "archive-clear-file":
        void this.importFile(null);
        return true;
      case "archive-clear-compare":
        void this.compareFile(null);
        return true;
      default:
        return false;
    }
  }

  /** Opens the dialog (`archive-open` row) and starts the load it needs. */
  open(options: { restore?: boolean; importing?: boolean } = {}): void {
    const state = this.panel;
    state.restoring = options.restore === true;
    state.importing = options.importing === true;
    state.opened = true;
    state.operationError = undefined;
    state.receipt = undefined;
    state.plan = undefined;
    state.needsVerification = false;
    this.render();
    void this.refreshSaved();
    if (state.restoring) void this.refreshBackups();
  }

  private get panel(): ArchivePanelState {
    return this.deps.panel;
  }

  private render(): void {
    this.deps.render();
  }

  private close(): void {
    if (this.committing) return;
    this.request += 1;
    this.compareRequest += 1;
    this.savedRequest += 1;
    this.listRequest += 1;
    const state = this.panel;
    state.opened = false;
    state.backups = undefined;
    state.backupId = "";
    state.file = null;
    state.result = undefined;
    state.savedResult = undefined;
    state.saved = undefined;
    state.comparison = undefined;
    state.source = undefined;
    state.original = undefined;
    state.upgradeBase = undefined;
    state.confirming = false;
    state.operationError = undefined;
    state.receipt = undefined;
    state.plan = undefined;
    state.needsVerification = false;
    this.render();
  }

  private async refreshBackups(): Promise<void> {
    const archive = this.deps.bridge;
    if (!archive) return;
    const id = ++this.listRequest;
    this.panel.backupListError = false;
    this.render();
    try {
      const list = await archive.backups();
      if (id !== this.listRequest) return;
      this.panel.backups = list;
      this.render();
    } catch {
      if (id !== this.listRequest) return;
      this.panel.backupListError = true;
      this.render();
    }
  }

  private async selectBackup(backup: ArchiveBackup | undefined): Promise<void> {
    const id = ++this.request;
    this.compareRequest += 1;
    const state = this.panel;
    state.comparison = undefined;
    state.backupId = backup?.id ?? "";
    state.file = null;
    state.result = undefined;
    state.source = undefined;
    state.operationError = undefined;
    state.receipt = undefined;
    state.plan = undefined;
    this.render();
    const archive = this.deps.bridge;
    if (!backup?.valid || !archive) return;
    try {
      const candidate = await archive.backup(backup.id);
      const parsed = await this.parseSaved(candidate);
      if (
        candidate.revision !== backup.revision ||
        !parsed ||
        parsed.error ||
        parsed.formatStatus !== "valid"
      ) {
        throw new ArchiveCommandError("STORE_CORRUPT");
      }
      if (id !== this.request) return;
      const current = this.panel;
      current.source = `${this.deps.t("archiveBackupList")} · ${backup.id.slice(0, 8)} · ${candidate.revision}`;
      current.result = parsed;
      this.render();
    } catch (error) {
      if (id !== this.request) return;
      this.panel.operationError = archiveErrorMessage(error);
      this.render();
    }
  }

  private async refreshSaved(): Promise<void> {
    const archive = this.deps.bridge;
    if (!archive) return;
    const id = ++this.savedRequest;
    this.panel.loadingSaved = true;
    this.panel.operationError = undefined;
    this.panel.saved = undefined;
    this.panel.savedResult = undefined;
    this.render();
    try {
      const next = await archive.read();
      const parsed =
        next.kind === "empty"
          ? await previewArchive(new Blob(["{}"]))
          : await this.parseSaved(next);
      if (id !== this.savedRequest) return;
      const state = this.panel;
      state.saved = next;
      state.savedResult = parsed;
      state.confirming = false;
      state.needsVerification = false;
      this.render();
    } catch (error) {
      if (id !== this.savedRequest) return;
      this.panel.operationError = archiveErrorMessage(error);
      this.render();
    } finally {
      if (id === this.savedRequest) {
        this.panel.loadingSaved = false;
        this.render();
      }
    }
  }

  private async exportSaved(interchange: boolean): Promise<void> {
    // No token bump here: an export rides on the latest saved snapshot request.
    const id = this.savedRequest;
    this.panel.operationError = undefined;
    this.render();
    try {
      const current = await this.deps.bridge?.read();
      if (id !== this.savedRequest) return;
      if (!current || current.kind === "empty" || current.text === undefined) {
        this.panel.operationError = "archiveNoSaved";
        this.render();
        return;
      }
      if (interchange) {
        const text = exportConfig(current.text);
        if (text === undefined) {
          this.panel.operationError = "archiveInterchangeInvalid";
          this.render();
          return;
        }
        this.download(text, undefined, "susfs-config.json");
      } else {
        this.download(current.text, current.revision);
      }
    } catch (error) {
      if (id !== this.savedRequest) return;
      this.panel.operationError = archiveErrorMessage(error);
      this.render();
    }
  }

  private async importFile(file: File | null): Promise<void> {
    const id = ++this.request;
    const state = this.panel;
    state.file = file;
    state.backupId = "";
    this.compareRequest += 1;
    state.comparison = undefined;
    state.result = undefined;
    state.original = undefined;
    state.upgradeBase = undefined;
    state.source = undefined;
    state.operationError = undefined;
    state.receipt = undefined;
    this.render();
    if (!file) return;
    const preview = await previewArchive(file);
    if (id !== this.request) return;
    const current = this.panel;
    current.source = file.name;
    if (current.importing && !preview.error) {
      current.original = preview.text;
      const mapped = importConfig(preview.text);
      if (mapped === undefined) {
        current.operationError = "archiveInterchangeInvalid";
      } else {
        current.result = inspectArchive(mapped);
      }
    } else {
      current.result = preview;
    }
    this.render();
  }

  private async compareFile(file: File | null): Promise<void> {
    const id = ++this.compareRequest;
    this.panel.comparison = undefined;
    this.render();
    if (!file) return;
    const preview = await previewArchive(file);
    if (id !== this.compareRequest) return;
    this.panel.comparison = preview;
    this.render();
  }

  private upgrade(): void {
    const saved = this.panel.saved;
    if (saved?.text === undefined) return;
    const upgraded = upgradeArchive(saved.text);
    if (upgraded === undefined) return;
    const state = this.panel;
    state.result = inspectArchive(upgraded);
    state.source = this.deps.t("archiveUpgrade");
    state.upgradeBase = saved.text;
    this.render();
  }

  private async save(): Promise<void> {
    const state = this.panel;
    const archive = this.deps.bridge;
    const saved = state.saved;
    const result = state.result;
    if (
      this.committing ||
      state.saving ||
      !archive ||
      !saved ||
      !result ||
      result.error ||
      !this.canConfirm()
    ) {
      return;
    }
    const candidate = result;
    const action = state.restoring
      ? "restore"
      : state.importing
        ? "import"
        : "save";
    this.committing = true;
    this.savedRequest += 1;
    state.saving = true;
    state.operationError = undefined;
    state.receipt = undefined;
    this.render();
    try {
      const { receipt, plan } = await writeArchive(
        archive,
        saved,
        candidate.bytes,
        action,
      );
      // Read back immediately: a write that did not land must not look successful.
      const persisted = await archive.read().catch(() => undefined);
      if (
        !persisted ||
        !sameArchiveText(persisted.text, candidate.text) ||
        persisted.revision !== receipt.revision ||
        persisted.receiptStatus !== "available" ||
        persisted.receipt?.revision !== receipt.revision ||
        persisted.receipt.bytes !== candidate.bytes.length ||
        persisted.receipt.savedAt !== receipt.savedAt ||
        receipt.bytes !== candidate.bytes.length
      ) {
        throw new ArchiveCommandError("RESULT_UNKNOWN");
      }
      const current = this.panel;
      current.receipt = receipt;
      current.plan = plan;
      current.saved = persisted;
      current.savedResult = candidate;
      current.confirming = false;
      current.needsVerification = false;
      this.render();
      const store = this.deps.archive();
      store.adoptPlan(plan);
      void store.refresh();
      if (current.restoring) void this.refreshBackups();
    } catch (error) {
      const current = this.panel;
      current.operationError = archiveErrorMessage(error);
      if (
        error instanceof ArchiveCommandError &&
        (error.code === "REVISION_CONFLICT" || error.code === "RESULT_UNKNOWN")
      ) {
        current.needsVerification = true;
        current.saved = undefined;
        current.savedResult = undefined;
        this.savedRequest += 1;
        current.loadingSaved = false;
      }
      this.render();
    } finally {
      this.committing = false;
      this.panel.saving = false;
      this.render();
    }
  }

  private async parseSaved(
    archive: SavedArchive | undefined,
  ): Promise<PanelPreview | undefined> {
    if (!archive || archive.text === undefined) return undefined;
    const text = archive.text;
    return previewArchive(new Blob([text]));
  }

  private canConfirm(): boolean {
    const state = this.panel;
    const archive = this.deps.bridge;
    const saved = state.saved;
    const result = state.result;
    const savedResult = state.savedResult;
    if (
      !hasArchiveWriter(archive) ||
      state.needsVerification ||
      state.loadingSaved ||
      !saved ||
      !result ||
      result.error ||
      !savedResult ||
      savedResult.error
    ) {
      return false;
    }
    if (state.upgradeBase !== undefined && saved.text !== state.upgradeBase) {
      return false;
    }
    if (state.importing && !archive?.import) return false;
    if (state.restoring && (saved.kind !== "saved" || !archive?.restore)) {
      return false;
    }
    if (saved.kind === "saved" && savedResult.formatStatus !== "valid") {
      return false;
    }
    return (
      result.formatStatus === "valid" &&
      !result.unrepresentable &&
      !savedResult.unrepresentable &&
      !compareArchives(savedResult.value, result.value).truncated
    );
  }

  private download(text: string, revision?: string, filename?: string): void {
    const suffix = revision?.slice(0, 12) ?? "archive";
    const link = document.createElement("a");
    link.href = URL.createObjectURL(
      new Blob([text], { type: "application/json" }),
    );
    link.download = filename ?? `susfs-studio-${suffix}.json`;
    link.hidden = true;
    document.body.append(link);
    link.click();
    link.remove();
    // Release the blob once the browser has had time to start the download.
    setTimeout(() => URL.revokeObjectURL(link.href), 10_000);
  }
}

function selectedFile(el: HTMLInputElement | HTMLSelectElement): File | null {
  return el instanceof HTMLInputElement ? (el.files?.[0] ?? null) : null;
}
