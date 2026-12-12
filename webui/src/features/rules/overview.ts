/* Rules overview and the operation workflow. */

import { html, raw } from "../../dom";
import type { RuleArchiveState } from "../../core/rules";
import type { Message, Translate } from "../../i18n/messages";
import type { ArchiveBridge } from "../../transport/archive";
import { capabilityKeys } from "../../transport/host";
import type { HostChannel, Status } from "../../transport/host";
import type { OperationPlanStatus } from "../../transport/protocol";
import { renderExpressiveSwitch, renderSegmentedSection } from "../../ui/controls";
import { renderDialogActions, renderDialogChoiceGroup, renderM3eDialog } from "../../ui/dialog";
import { renderSettingsList, renderSettingsRow } from "../../ui/rows";
import { renderArchivePanel } from "../archive";
import type { ArchivePanelState } from "../archive";
import { renderCapabilities } from "../home";
import styles from "./rules.module.css";

/* Rules overview: the control state, the operation plan, the archive panel and the capability list.
 * Ported from `organisms/RulesOverview.tsx` — same label tables, same row order, same strings.
 *
 * Upstream owned `review`, `reviewOperation`, `outcome` and `instance` locally and called
 * `setReport`/`archive.*` from handlers.  The renderer is pure: those values come in as `state`, and
 * each control names the `data-action` the shell dispatch does.
 */

type State = RuleArchiveState;

const outcomes = [
  "workflowAccepted",
  "workflowPartial",
  "workflowRejected",
  "workflowUnknown",
  "workflowPendingReboot",
] as const;
const operationStatuses = [
  "ready",
  "applying",
  "saved",
  "applied",
  "partial",
  "failed",
  "unknown",
  "recovery_required",
  "pending_reboot",
  "deferred",
  "blocked",
  "verified",
  "idle",
] as const satisfies readonly OperationPlanStatus[];
const operationReasons: Record<string, string> = {
  CAPABILITY_VERIFIED: "operationReasonVerified",
  ABI_NOT_AUDITED: "operationReasonAbiUnaudited",
  PROC_EXTENSION_REQUIRED: "operationReasonProcMissing",
  CAPABILITY_UNREPORTED: "operationReasonUnreported",
  LIVE_KSTAT_STAGE_MISSED: "operationReasonKstatStage",
  PRE_MOUNT_KSTAT_MISSED: "operationReasonKstatPreMount",
  RULE_REPLACEMENT_REQUIRES_REBOOT: "operationReasonRebootReplace",
  KSTAT_SNAPSHOT_CAPTURED: "operationReasonSnapshot",
  KSTAT_SNAPSHOT_ALREADY_CAPTURED: "operationReasonSnapshotAlreadyCaptured",
  BOOT_STAGE: "operationReasonBootStage",
  PLAN_ITEM_MISMATCH: "operationReasonMismatch",
  PLAN_ACTION_MISSING: "operationReasonMismatch",
  PROVIDER_MISSING: "operationProviderMissing",
  PROVIDER_UNKNOWN_PROTOCOL: "operationProtocolUnknown",
  PROVIDER_DIAGNOSTIC_FAILED: "operationDiagnosticsFailed",
  PROVIDER_IDENTITY_UNKNOWN: "operationReasonProviderIdentity",
  EXPLICIT_RESET_REQUIRES_REBOOT: "operationReasonCmdlineReset",
};
const categoryMessages = {
  paths: "paths",
  maps: "mapRules",
  kstats: "kstatRules",
  redirects: "redirectRules",
  hideMounts: "controlHideMounts",
  logging: "controlLogging",
  avcSpoof: "controlAvcSpoof",
  priorityUidFilter: "controlUid",
  uname: "controlUname",
  cmdline: "controlCmdline",
  hiddenModules: "controlModules",
  mountPrefixes: "controlPrefixes",
} as const;
const operationStatusMessage = (status: string): Message =>
  status === "recovered"
    ? "operationRecovered"
    : (operationStatuses as readonly string[]).includes(status)
      ? (status as Message)
      : "operationUnknown";
export type WorkflowReport = {
  revision: string;
  instance: number;
  refreshGeneration: number;
  outcome: (typeof outcomes)[number];
  verified: boolean;
};

/** Everything upstream kept in `useState` for this page. */
export interface RulesOverviewState {
  /** Revision shown in the "apply / simulate" review dialog. */
  review?: string;
  reviewOperation?: "apply" | "retry";
  outcome: (typeof outcomes)[number];
  instance: number;
  /** Last simulated workflow run, shown by the experience section. */
  report?: WorkflowReport;
}

export function renderRulesOverview({
  status,
  demo,
  workflow,
  report,
  stale,
  channel,
  archive,
  bridge,
  refreshGeneration,
  state,
  panel,
  t,
}: {
  status: Status;
  demo: boolean;
  workflow: boolean;
  report?: WorkflowReport;
  stale: boolean;
  channel: HostChannel;
  archive: State;
  bridge?: ArchiveBridge;
  refreshGeneration: number;
  state: RulesOverviewState;
  panel: ArchivePanelState;
  t: Translate;
}): string {
  const { review, reviewOperation, outcome } = state;
  const awaitingRefresh =
    report?.outcome === "workflowUnknown" &&
    report.refreshGeneration === refreshGeneration;
  const revision = archive.saved?.receipt?.revision;
  const canSimulate =
    workflow &&
    !!revision &&
    !awaitingRefresh &&
    !archive.draft &&
    !archive.loading &&
    !archive.saving &&
    !archive.error;
  const canApplyOperation =
    !workflow &&
    archive.plan?.status === "ready" &&
    archive.saved?.revision === archive.plan.candidateRevision &&
    !archive.draft &&
    !archive.loading &&
    !archive.saving &&
    !archive.operationBusy &&
    !archive.error;
  const canVerifyOperation =
    !workflow &&
    !!archive.plan &&
    archive.plan.items.some((item) => item.status === "applied") &&
    !archive.operationBusy;
  const canRecoverOperation =
    !workflow &&
    !!archive.plan &&
    ["applying", "unknown", "recovery_required"].includes(
      archive.plan.status,
    ) &&
    !archive.operationBusy;
  const canRetryOperation =
    !workflow &&
    !!archive.plan &&
    ["failed", "partial"].includes(archive.plan.status) &&
    archive.saved?.revision === archive.plan.candidateRevision &&
    !archive.operationBusy;
  const inspection =
    archive.current?.formatStatus === "valid" ? archive.current : undefined;
  const automatic =
    inspection?.formatStatus === "valid" && inspection.schema === "2"
      ? inspection.value.automatic
      : undefined;
  const autoDisabled =
    !archive.canEdit ||
    inspection?.formatStatus !== "valid" ||
    inspection.schema !== "2";

  const overview = renderSegmentedSection({
    title: t("controlOverview"),
    body: html`${renderSettingsRow({
        title: t("controlPanelManaged"),
        detail: t("controlPanelManagedHint"),
      })}
      ${renderSettingsRow({
        title: t("controlAutomatic"),
        detail:
          automatic === true
            ? t("controlOn")
            : automatic === false
              ? t("controlOff")
              : t("controlUnmanaged"),
        // data-action="overview-automatic" — shell reads `input.checked` and calls
        // `archive.edit({section:"root", key:"automatic", before: automatic, after: checked})`.
        trailing: renderExpressiveSwitch({
          label: t("controlAutomatic"),
          checked: automatic === true,
          disabled: autoDisabled,
          action: "overview-automatic",
        }),
      })}
      ${renderSettingsRow({
        icon: "active",
        title: t(workflow ? "workflowApply" : "controlApply"),
        detail: t(
          workflow
            ? "workflowApplyHint"
            : archive.plan
              ? "operationPlanReadyHint"
              : "operationPlanMissing",
        ),
        disabled: workflow ? !canSimulate : !canApplyOperation,
        // Opens one of the two review dialogs; the shell keeps `state.review` /
        // `state.reviewOperation` and re-renders.
        action: workflow ? "workflow-simulate" : "operation-apply-review",
      })}
      ${!workflow
        ? html`${renderSettingsRow({
              title: t("operationPlan"),
              detail: archive.plan
                ? [
                    t(operationStatusMessage(archive.plan.status)),
                    archive.plan.candidateRevision.slice(0, 12),
                    archive.plan.reason
                      ? t(
                          (operationReasons[archive.plan.reason] ??
                            "operationReasonMismatch") as Parameters<Translate>[0],
                        )
                      : undefined,
                  ]
                    .filter(Boolean)
                    .join(" · ")
                : t("operationPlanMissing"),
            })}
            ${archive.plan
              ? renderSettingsRow({
                  title: t("operationCandidateRevision"),
                  detail: archive.plan.candidateRevision,
                })
              : ""}
            ${archive.plan
              ? renderSettingsRow({
                  title: t("workflowEffect"),
                  detail: [
                    t(
                      archive.plan.effectStatus === "verified"
                        ? "operationEffectVerified"
                        : archive.plan.effectStatus === "partial"
                          ? "operationEffectPartial"
                          : "operationEffectPending",
                    ),
                    t("operationEffectSeparate"),
                  ].join(" · "),
                })
              : ""}
            ${renderSettingsRow({
              icon: "active",
              title: t("operationVerify"),
              detail: t("operationVerifyHint"),
              disabled: !canVerifyOperation,
              action: "operation-verify",
            })}
            ${archive.plan &&
            ["applying", "unknown", "recovery_required"].includes(
              archive.plan.status,
            )
              ? renderSettingsRow({
                  icon: "restore",
                  title: t("operationRecover"),
                  detail: t("operationRecoverHint"),
                  disabled: !canRecoverOperation,
                  action: "operation-recover",
                })
              : ""}
            ${archive.plan && ["failed", "partial"].includes(archive.plan.status)
              ? renderSettingsRow({
                  icon: "restore",
                  title: t("operationRetry"),
                  detail: t("operationRetryHint"),
                  disabled: !canRetryOperation,
                  action: "operation-retry-review",
                })
              : ""}
            ${archive.plan
              ? renderSettingsRow({
                  icon: "status",
                  title: t("operationInspect"),
                  disabled: archive.operationBusy,
                  action: "operation-inspect",
                })
              : ""}`
        : ""}
      ${renderSettingsRow({
        title: t("controlLastApplication"),
        detail:
          report && workflow
            ? t(report.outcome)
            : archive.report
              ? t(operationStatusMessage(archive.report.status))
              : t("controlNoReceipt"),
      })}
      ${!workflow
        ? archive.plan?.items.map((item) => {
            const category =
              categoryMessages[item.category as keyof typeof categoryMessages];
            const reason =
              operationReasons[item.reason as keyof typeof operationReasons];
            const status = operationStatusMessage(item.status);
            return renderSettingsRow({
              icon: "status",
              title: `${category ? t(category) : item.category} · ${t(
                item.intent === "remove"
                  ? "archiveRemoved"
                  : item.intent === "update"
                    ? "archiveChanged"
                    : "archiveAdded",
              )}`,
              detail: [
                t(status),
                reason ? t(reason as Parameters<Translate>[0]) : item.reason,
                item.effect
                  ? t(
                      item.effect.observed
                        ? "operationEffectObserved"
                        : "operationEffectUnobserved",
                    )
                  : t("operationEffectPending"),
              ].join("\n"),
            });
          })
        : ""}
      ${report && workflow
        ? html`${renderSettingsRow({
              title: t("workflowInstance"),
              detail: String(report.instance),
            })}
            ${renderSettingsRow({
              title: t("workflowReportedRevision"),
              detail: report.revision,
            })}
            ${report.revision !== revision
              ? renderSettingsRow({ title: t("workflowPriorRevision") })
              : ""}
            ${renderSettingsRow({
              title: t("workflowResultA"),
              detail: t(
                report.outcome === "workflowPartial"
                  ? "workflowAccepted"
                  : report.outcome,
              ),
            })}
            ${renderSettingsRow({
              title: t("workflowResultB"),
              detail: t(
                report.outcome === "workflowPartial"
                  ? "workflowFailed"
                  : report.outcome,
              ),
            })}
            ${renderSettingsRow({
              title: t("workflowEffect"),
              detail: t(
                report.verified ? "workflowObserved" : "workflowUnverified",
              ),
            })}
            ${renderSettingsRow({
              title: t("workflowVerify"),
              disabled:
                !canSimulate ||
                report.revision !== revision ||
                report.outcome !== "workflowAccepted" ||
                report.verified,
              // data-action="workflow-verify" — shell stores `{...report, verified: true}`.
              action: "workflow-verify",
            })}
            ${awaitingRefresh
              ? renderSettingsRow({
                  title: t("workflowRefreshCheck"),
                  detail: t("workflowUnknownBlocked"),
                  action: "workflow-refresh",
                  disabled: archive.loading,
                })
              : ""}`
        : ""}`,
  });

  const archiveSection = html`<section class="${styles.archive}">
    <h2>${t("controlConfiguration")}</h2>
    ${raw(
      renderArchivePanel({
        archive: bridge,
        workflow,
        archiveImport: status.control?.archiveImport === true,
        state: panel,
        t,
      }),
    )}
  </section>`;

  const workflowDialog =
    workflow && review !== undefined
      ? html`${raw(
          renderM3eDialog({
            opened: true,
            title: t("workflowApply"),
            body: html`<p>${t("workflowNotice")}</p>
              <p>${t("workflowReportedRevision")}: ${review}</p>
              ${renderDialogChoiceGroup({
                value: outcome,
                // data-action="workflow-outcome" — shell stores the radio's `value` as `outcome`.
                action: "workflow-outcome",
                options: outcomes.map((value) => ({ value, label: t(value) })),
              })}
              ${renderDialogActions({
                body: html`<button
                    class="mantine-Button-root"
                    type="button"
                    data-variant="subtle"
                    data-action="overview-dialog-close"
                  >
                    <span class="mantine-Button-label">${t("ruleCancel")}</span>
                  </button>
                  <button
                    class="mantine-Button-root"
                    type="button"
                    data-variant="subtle"
                    ${raw(!canSimulate || review !== revision ? "disabled" : "")}
                    ${raw(
                      !canSimulate || review !== revision
                        ? ""
                        : 'data-action="workflow-confirm"',
                    )}
                  >
                    <span class="mantine-Button-label">${t("workflowConfirm")}</span>
                  </button>`,
              })}`,
            t,
          }),
        )}`
      : "";

  const operationDialog =
    reviewOperation !== undefined
      ? html`${raw(
          renderM3eDialog({
            opened: true,
            title: t(
              reviewOperation === "retry" ? "operationRetry" : "controlApply",
            ),
            body: html`<p>
                ${t(
                  reviewOperation === "retry"
                    ? "operationConfirmRetry"
                    : "operationConfirmWarning",
                )}
              </p>
              ${archive.plan
                ? html`<p>
                    ${t("operationCandidateRevision")}:
                    ${archive.plan.candidateRevision}
                  </p>`
                : ""}
              ${renderDialogActions({
                body: html`<button
                    class="mantine-Button-root"
                    type="button"
                    data-variant="subtle"
                    data-action="overview-dialog-close"
                  >
                    <span class="mantine-Button-label">${t("ruleCancel")}</span>
                  </button>
                  <button
                    class="mantine-Button-root"
                    type="button"
                    data-variant="subtle"
                    ${raw(
                      (reviewOperation === "retry"
                        ? !canRetryOperation
                        : !canApplyOperation) || archive.operationBusy
                        ? "disabled"
                        : "",
                    )}
                    ${raw(
                      (reviewOperation === "retry"
                        ? !canRetryOperation
                        : !canApplyOperation) || archive.operationBusy
                        ? ""
                        : `data-action="operation-confirm:${reviewOperation}"`,
                    )}
                  >
                    <span class="mantine-Button-label">${t(
                      reviewOperation === "retry"
                        ? "operationConfirmRetryAction"
                        : "operationConfirmApply",
                    )}</span>
                  </button>`,
              })}`,
            t,
          }),
        )}`
      : "";

  const capabilities = html`<section class="${styles.capabilities}">
    <h2>${t("compatibility")}</h2>
    ${raw(
      renderSettingsList({
        label: t("compatibility"),
        body: renderCapabilities({
          status,
          demo,
          stale,
          fields: capabilityKeys,
          channel,
          t,
        }),
      }),
    )}
    <p>${t(demo ? "fixtureOnly" : "hostCapabilities")}</p>
  </section>`;

  return html`<div class="${styles.overview}">${overview}${archiveSection}${raw(
    workflowDialog,
  )}${raw(operationDialog)}${capabilities}</div>`;
}

export function renderRulesOverviewLead({
  status,
  stale,
  channel,
  t,
}: {
  status: Status;
  stale: boolean;
  channel: HostChannel;
  t: Translate;
}): string {
  const provider =
    !stale && status.kind === "active" ? status.provider : undefined;
  const mode = provider?.implementation
    ? t(provider.implementation)
    : t("unknown");
  const audit =
    stale || provider?.audited === undefined
      ? "controlAuditUnknown"
      : provider.audited
        ? "controlAudited"
        : "controlUnaudited";
  const adapter =
    !stale && status.control
      ? t(
          status.control.adapter === "confirmed"
            ? "adapterConfirmed"
            : status.control.adapter === "unsupported"
              ? "adapterUnsupported"
              : "adapterUnknown",
        )
      : t("adapterUnknown");
  const features =
    !stale && provider?.features?.length
      ? provider.features.join("\n")
      : t("rawFeaturesUnreported");
  return renderSegmentedSection({
    title: t("controlProtocol"),
    body: html`${renderSettingsRow({
        icon: "status",
        title: t("hostChannel"),
        detail: t(
          channel === "demo"
            ? "hostChannelDemo"
            : channel === "injected"
              ? "hostChannelInjected"
              : channel === "ksu"
                ? "hostChannelKsu"
                : "hostChannelInaccessible",
        ),
      })}
      ${renderSettingsRow({
        icon: "status",
        title: provider
          ? t("controlProvider", { mode })
          : t(`${status.kind}Detail`),
        detail: provider
          ? t("controlProviderVersion", {
              version: provider.version,
              variant: provider.variant ?? t("absent"),
            })
          : undefined,
      })}
      ${renderSettingsRow({ icon: "status", title: t("adapter"), detail: adapter })}
      ${renderSettingsRow({ icon: "status", title: t("controlAudit"), detail: t(audit) })}
      ${renderSettingsRow({ icon: "status", title: t("rawFeatures"), detail: features })}`,
  });
}
