/* Control archive: renderers plus the dialog state machine. */

import { html, raw } from "../dom";
import { inspectArchive, object, settingsKeys, validText } from "../core/archive";
import type { Json, JsonObject } from "../core/archive";
import type { Message, Translate } from "../i18n/messages";
import type { PackageEntry } from "../transport/archive";
import { demoApps, demoSlots } from "../transport/host";
import type { BootFacts, Provider } from "../transport/host";
import { renderAppIcon, renderIcon } from "../ui/icons";
import { renderDialogActions, renderDialogChoiceGroup, renderDialogTabs, renderM3eDialog } from "../ui/dialog";
import { renderSegmentedSection } from "../ui/controls";
import { renderSettingsRow } from "../ui/rows";
import uiStyles from "../ui/ui.module.css";
import type { RuleArchiveState as StoreState, SettingsEdit } from "../core/rules";
import type { CapabilityPageState } from "./rules/page";

/* Control archive: the basic switches and the LKM entry lists, each with its own dialog.
 * Ported from `organisms/ControlArchive.tsx` — same sections, same order, same dialog branches,
 * same disabled/reason states, same strings.
 *
 * Upstream's props were `state: ReturnType<typeof useRuleArchive>`; that hook now lives in the
 * shell, so this module takes the readable slice of it (`RuleArchiveState`) plus the dialog state
 * upstream kept in `useState`.  Every button that used to call `state.edit(...)` names its payload
 * in the action itself, because a `SettingsRow` renders one button and cannot carry extra
 * attributes:
 *
 *   control-open-<key>                      key ∈ hideMounts | logging | avcSpoof
 *   control-set-tri-<key>                   value ∈ unset | true | false (radio value)
 *   control-open-apps / -stop-uid / -uname / -cmdline
 *   control-reset-uname / control-reset-cmdline
 *   control-boot-source-<slot>-uname
 *   control-boot-source-<slot>-cmdline-<kind>-<index>     kind ∈ cmdline | bootconfig
 *   control-workflow-slot-<slot>-<field>   field ∈ uname | cmdline | bootconfig
 *   control-add-entry-<group> / control-edit-entry-<group>-<index>
 *   control-remove-entry-<group>-<index>
 *   control-entry-delete                    (turn the edit dialog into the removal one)
 *   control-apply / control-close           (dialog actions)
 *   control-source-tab                      data-value from the tab button
 *   control-search-apps / control-clear-search / control-toggle-app (data-name)
 *   control-input                           data-field ∈ release | version | cmdline
 *   control-entry-input                     the entry text field in that form
 *   control-entry-submit                    <form> submit, data-group + data-index
 */

type Inspection = ReturnType<typeof inspectArchive>;

/** The slice of `useRuleArchive`'s return value the markup reads. */
export type RuleArchiveState = {
  current?: Inspection;
  canEdit: boolean;
  loading: boolean;
  error?: Message;
  apps?: PackageEntry[];
  appsError: boolean;
};

const switchLabels = {
  hideMounts: "controlHideMounts",
  logging: "controlLogging",
  avcSpoof: "controlAvcSpoof",
} satisfies Record<(typeof settingsKeys)[number], Message>;

// Unmanaged goes last: it is the one choice that does not describe an active device state, so it
// reads as the "none of these" fallback under the two real values.
const tri = {
  true: "controlOn",
  false: "controlOff",
  unset: "controlUnmanaged",
} satisfies Record<string, Message>;

function triValue(value: Json | undefined): "true" | "false" | "unset" {
  return value === true ? "true" : value === false ? "false" : "unset";
}

function appOrder(a: PackageEntry, b: PackageEntry): number {
  return (a.label ?? a.name).localeCompare(b.label ?? b.name, undefined, {
    sensitivity: "base",
  });
}

/** Mantine's `InputWrapper` chrome, kept so the copied `*.module.css` selectors still match. */

function inputWrapper({
  label,
  description,
  error,
  control,
}: {
  label: string;
  description?: string;
  error?: string;
  control: string;
}): string {
  return html`<div class="mantine-InputWrapper-root">
    <label class="mantine-InputWrapper-label">${label}</label>
    <div class="mantine-Input-wrapper">${raw(control)}</div>
    ${description
      ? html`<div class="mantine-InputWrapper-description">${description}</div>`
      : ""}
    ${error ? html`<div class="mantine-InputWrapper-error">${error}</div>` : ""}
  </div>`;
}

function renderTextInput({
  label,
  value,
  field,
  readOnly,
}: {
  label: string;
  value: string;
  field: "release" | "version";
  readOnly: boolean;
}): string {
  return inputWrapper({
    label,
    control: html`<input
      type="text"
      class="mantine-Input-input"
      aria-label="${label}"
      value="${value}"
      ${raw(readOnly ? "readonly" : "")}
      data-action="control-input"
      data-field="${field}"
    />`,
  });
}

function renderTextarea({
  label,
  value,
  readOnly,
}: {
  label: string;
  value: string;
  readOnly: boolean;
}): string {
  return inputWrapper({
    label,
    control: html`<textarea
      class="mantine-Input-input"
      aria-label="${label}"
      rows="4"
      ${raw(readOnly ? "readonly" : "")}
      data-action="control-input"
      data-field="cmdline"
      >${value}</textarea
    >`,
  });
}

/** Search field above the app list — `data-action="control-search-apps"` on `input`. */

export function renderAppSearch({
  value,
  t,
}: {
  value: string;
  t: Translate;
}): string {
  return html`<search class="${uiStyles.appSearch}">
    ${renderIcon({ name: "search" })}
    <input
      type="search"
      aria-label="${t("controlSearchApps")}"
      placeholder="${t("controlSearchApps")}"
      value="${value}"
      data-action="control-search-apps"
    />
    ${value
      ? html`<button
          type="button"
          aria-label="${t("controlClearSearch")}"
          data-action="control-clear-search"
        >
          ${renderIcon({ name: "close" })}
        </button>`
      : ""}
  </search>`;
}

/**
 * One selectable app row.  The checkbox carries `data-action="control-toggle-app"` and
 * `data-name`; the shell reads `checked` off the element.
 */

export function renderAppChoice({
  entry,
  checked,
  disabled,
  missing,
  failed,
  t,
}: {
  entry: PackageEntry;
  checked: boolean;
  disabled?: boolean;
  missing?: boolean;
  failed?: boolean;
  t: Translate;
}): string {
  return html`<label
    class="${uiStyles.appChoice}"
    data-selected="${String(checked)}"
    data-missing="${String(Boolean(missing))}"
  >
    ${raw(
      renderAppIcon({
        name: entry.name,
        label: entry.label,
        icon: entry.icon,
        failed,
      }),
    )}
    <span class="${uiStyles.appCopy}">
      <span class="${uiStyles.appLabel}">${entry.label ?? entry.name}</span>
      <span class="${uiStyles.appMeta}"
        >${entry.name}${missing ? "" : ` · UID ${entry.uid}`}</span
      >
      ${missing
        ? html`<span class="${uiStyles.appWarning}"
            >${t("controlAppMissing")}</span
          >`
        : ""}
    </span>
    <span class="${uiStyles.appCheck}" aria-hidden="true"
      >${checked ? renderIcon({ name: "check" }) : ""}</span
    >
    <input
      type="checkbox"
      ${raw(checked ? "checked" : "")}
      ${raw(disabled ? "disabled" : "")}
      aria-label="${entry.name}"
      data-action="control-toggle-app"
      data-name="${entry.name}"
    />
  </label>`;
}

/**
 * Slot values copied out of the boot image.  Rows carry their target in the action name:
 * `control-boot-source-<slot>-uname` and `control-boot-source-<slot>-cmdline-<kind>-<index>`.
 */

export function renderBootSlotSource({
  dialog,
  disabled,
  facts,
  t,
}: {
  dialog: "uname" | "cmdline";
  disabled: boolean;
  facts?: BootFacts;
  t: Translate;
}): string {
  if (!facts) return html`<p>${t("controlNoBootFacts")}</p>`;
  return html`<p>${t("controlBootSourceHint")}</p>
    ${facts.slots.map((slot) => {
      const slotName = slot.id.toUpperCase();
      const title = t(
        slot.current ? "controlBootCurrent" : "controlBootInactive",
        { slot: slotName },
      );
      const confidence = t(
        slot.release?.confidence === "current-runtime"
          ? "controlCurrentRuntime"
          : "controlBootImage",
      );
      const missingReason =
        slot.status === "empty-image"
          ? "controlBootEmptyImage"
          : slot.status === "invalid-image"
            ? "controlBootInvalidImage"
            : "controlBootNoValues";
      if (dialog === "uname") {
        return !slot.release || !slot.version
          ? renderSettingsRow({
              title,
              detail: t(missingReason),
              dataAvailability: "unavailable",
            })
          : renderSettingsRow({
              title,
              detail: `${slot.release.value}\n${slot.version.value}\n${t(
                "controlBootUseHint",
              )}\n${slot.release.source} · ${confidence}`,
              disabled,
              action: `control-boot-source-${slot.id}-uname`,
            });
      }
      const values = [
        ...slot.cmdline.map((value) => ({ value, kind: "cmdline" as const })),
        ...slot.bootconfig.map((value) => ({
          value,
          kind: "bootconfig" as const,
        })),
      ];
      return values.length === 0
        ? renderSettingsRow({
            title,
            detail: t(missingReason),
            dataAvailability: "unavailable",
          })
        : html`${renderSettingsRow({
            title,
            detail: t("controlBootUseHint"),
          })}
          ${values.map(({ value, kind }, index) =>
            renderSettingsRow({
              title: t(
                kind === "cmdline"
                  ? "controlUseCmdlineSource"
                  : "controlUseBootconfigSource",
              ),
              detail: `${value.value}\n${value.source} · ${confidence}`,
              disabled,
              action: `control-boot-source-${slot.id}-cmdline-${kind}-${index}`,
            }),
          )}`;
    })}`;
}

export type ControlDialog =
  | (typeof settingsKeys)[number]
  | "apps"
  | "stopUid"
  | "uname"
  | "cmdline";

export function renderBasicArchive({
  state,
  workflow,
  provider,
  appsRequested,
  availableApps,
  appsError,
  dialog,
  query,
  selectedApps,
  sourceTab,
  releaseInput,
  versionInput,
  cmdlineInput,
  t,
}: {
  state: RuleArchiveState;
  workflow: boolean;
  provider?: Provider;
  appsRequested?: boolean;
  availableApps?: PackageEntry[];
  appsError: boolean;
  dialog?: ControlDialog;
  query: string;
  selectedApps: string[];
  sourceTab: "manual" | "source";
  releaseInput: string;
  versionInput: string;
  cmdlineInput: string;
  t: Translate;
}): string {
  const archive =
    state.current?.formatStatus === "valid" ? state.current : undefined;
  const value = archive?.schema === "2" ? archive.value : undefined;
  const settings: JsonObject =
    value && object(value.settings) ? (value.settings as JsonObject) : {};
  /* `uname` sits at the document root, not under `settings` — schema 2 keeps only the booleans
   * and `priorityUidFilter` there.  Reading it from `settings` would always show "unmanaged". */
  const uname = object(value?.uname) ? (value.uname as JsonObject) : undefined;
  const cmdline =
    typeof value?.cmdline === "string" ? (value.cmdline as string) : undefined;
  const names = Array.isArray(settings.priorityUidFilter)
    ? (settings.priorityUidFilter as string[])
    : undefined;
  const disabled = !state.canEdit || !value;
  const key =
    dialog && (settingsKeys as readonly string[]).includes(dialog)
      ? (dialog as (typeof settingsKeys)[number])
      : undefined;
  const title = key
    ? switchLabels[key]
    : dialog === "stopUid"
      ? "controlStopManaging"
      : dialog === "apps"
        ? "controlProtectedApps"
        : dialog === "uname"
          ? "controlUname"
          : "controlCmdline";

  const appSource = workflow ? demoApps : availableApps;
  const installedNames = new Set(appSource?.map((entry) => entry.name));
  const needle = query.trim().toLocaleLowerCase();
  const matches = (entry: PackageEntry): boolean =>
    !needle ||
    (entry.label ?? "").toLocaleLowerCase().includes(needle) ||
    entry.name.toLocaleLowerCase().includes(needle);
  const visibleApps = appSource?.filter(matches).sort(appOrder);
  const missingApps: PackageEntry[] =
    appSource && !workflow
      ? (names ?? [])
          .filter((name) => !installedNames.has(name))
          .map((name) => ({ name, uid: 0 }))
          .filter(matches)
          .sort(appOrder)
      : appSource
        ? []
        : (names ?? []).map((name) => ({ name, uid: 0 })).filter(matches);
  const appSourceDetail = workflow
    ? t("workflowNotice")
    : provider?.capabilities.priorityUidFilter === "unavailable"
      ? t("controlUidUnavailable")
      : provider?.capabilities.priorityUidFilter !== "available"
        ? t("controlUidUnknown")
        : appsError
          ? t("controlNoAppSource")
          : availableApps
            ? t("controlAppsReported", { count: availableApps.length })
            : appsRequested
              ? t("controlAppsLoading")
              : "";
  const validUname = validText(releaseInput, 65) && validText(versionInput, 65);
  const validCmdline =
    cmdlineInput === "" || validText(cmdlineInput, 8192, true);

  const appsBody = html`${renderAppSearch({ value: query, t })}
    <div class="${uiStyles.appPickerIntro}">
      <strong
        >${t("controlSelectedApps", { count: selectedApps.length })}</strong
      >
      <span>${t("controlAppSharedUid")}</span>
      <span
        >${t(
          workflow
            ? "workflowNotice"
            : availableApps
              ? "controlTrustedApps"
              : appsError
                ? "controlNoAppSource"
                : "controlAppsLoading",
        )}</span
      >
    </div>
    ${appsError
      ? html`<p role="alert" class="${uiStyles.appError}">
          ${t("controlAppLoadError")}
        </p>`
      : ""}
    <fieldset
      class="${uiStyles.appList}"
      aria-label="${t("controlProtectedApps")}"
      aria-busy="${String(!workflow && !availableApps && !appsError)}"
    >
      ${!workflow && !availableApps && !appsError
        ? html`<output class="${uiStyles.appState}">
            ${renderIcon({ name: "loading" })}
            <span>${t("controlAppsLoading")}</span>
          </output>`
        : visibleApps?.length || missingApps.length
          ? html`${missingApps.map((entry) =>
                renderAppChoice({
                  entry,
                  checked: selectedApps.includes(entry.name),
                  disabled: disabled || (!workflow && !availableApps),
                  missing: true,
                  t,
                }),
              )}
            ${(visibleApps ?? []).map((entry) =>
              renderAppChoice({
                entry,
                checked: selectedApps.includes(entry.name),
                disabled: disabled || (!workflow && !availableApps),
                t,
              }),
            )}`
          : html`<div class="${uiStyles.appState}">
              <strong>${t("controlUidNoMatches")}</strong>
              <span>${t("controlUidNoMatchesHint")}</span>
            </div>`}
    </fieldset>`;

  const draftBody =
    dialog === "stopUid"
      ? html`<p>${t("controlUidStopDraftHint")}</p>`
      : dialog === "apps"
        ? appsBody
        : html`<p>
              ${t(
                workflow || !provider?.bootFacts
                  ? "controlBootArbitration"
                  : "controlBootFactsReady",
              )}
            </p>
            ${renderDialogTabs({
              value: sourceTab,
              tabs: [
                { value: "manual", label: t("controlManual") },
                { value: "source", label: t("controlBootSlots") },
              ],
              action: "control-source-tab",
            })}
            <div class="mantine-Stack-root">
              ${sourceTab === "manual"
                ? html`${dialog === "uname"
                      ? html`${renderTextInput({
                          label: t("controlUnameRelease"),
                          value: releaseInput,
                          field: "release",
                          readOnly: disabled,
                        })}
                        ${renderTextInput({
                          label: t("controlUnameVersion"),
                          value: versionInput,
                          field: "version",
                          readOnly: disabled,
                        })}`
                      : renderTextarea({
                          label: t("controlCmdline"),
                          value: cmdlineInput,
                          readOnly: disabled,
                        })}
                    ${!disabled &&
                    !(dialog === "uname" ? validUname : validCmdline)
                      ? html`<output
                          >${t(
                            dialog === "uname"
                              ? "controlUnameInputHint"
                              : "controlCmdlineInputHint",
                          )}</output
                        >`
                      : ""}`
                : workflow
                  ? html`${demoSlots.map(
                      (slot) =>
                        html`<div>
                          ${renderSettingsRow({
                              title: t("workflowSlot", { slot: slot.label }),
                              detail:
                                dialog === "uname"
                                  ? slot.release
                                  : slot.cmdline,
                              disabled,
                              action: `control-workflow-slot-${slot.label}-${
                                dialog === "uname" ? "uname" : "cmdline"
                              }`,
                            })}
                          ${dialog === "cmdline"
                            ? renderSettingsRow({
                                title: t("workflowBootconfig", {
                                  slot: slot.label,
                                }),
                                detail: slot.bootconfig,
                                disabled,
                                action: `control-workflow-slot-${slot.label}-bootconfig`,
                              })
                            : ""}
                        </div>`,
                    )}`
                  : renderBootSlotSource({
                      dialog: dialog === "uname" ? "uname" : "cmdline",
                      disabled,
                      facts: provider?.bootFacts,
                      t,
                    })}
            </div>`;

  const canUpdateDraft = !(
    disabled ||
    (dialog === "apps" && !workflow && (!availableApps || appsError)) ||
    (dialog === "uname" && !validUname) ||
    (dialog === "cmdline" && !validCmdline) ||
    (dialog === "stopUid" && !names)
  );

  const dialogBody = html`<div class="mantine-Stack-root">
    ${key
      ? renderDialogChoiceGroup({
          value: triValue(settings[key]),
          disabled,
          options: Object.entries(tri).map(([optionValue, label]) => ({
            value: optionValue,
            label: t(label),
          })),
          name: `control-${key}`,
          action: `control-set-tri-${key}`,
        })
      : dialog
        ? draftBody
        : ""}
    ${dialog !== undefined
      ? renderDialogActions({
          body: html`<button
              type="button"
              class="mantine-Button-root"
              data-variant="subtle"
              data-action="control-close"
            >
              ${t("close")}
            </button>
            ${dialog === "apps" ||
            dialog === "uname" ||
            dialog === "cmdline" ||
            dialog === "stopUid"
              ? html`<button
                  type="button"
                  class="mantine-Button-root"
                  data-variant="subtle"
                  data-action="control-apply"
                  ${raw(canUpdateDraft ? "" : "disabled")}
                >
                  ${t(
                    dialog === "stopUid"
                      ? "controlStopManaging"
                      : "controlUpdateDraft",
                  )}
                </button>`
              : ""}`,
        })
      : ""}
  </div>`;

  return html`<section
    class="${uiStyles.category}"
    aria-label="${t("controlBasic")}"
  >
    <p class="${uiStyles.notice}">${t("controlArchiveOnly")}</p>
    ${archive?.schema === "1"
      ? html`<p class="${uiStyles.notice}">${t("controlNeedsUpgrade")}</p>`
      : ""}
    ${raw(
      renderSegmentedSection({
        title: t("controlBasic"),
        body: settingsKeys
          .map((setting) =>
            renderSettingsRow({
              title: t(switchLabels[setting]),
              detail: t("controlTriHint"),
              trailing: html`<span
                >${t(tri[triValue(settings[setting])])}</span
              >`,
              disabled,
              action: `control-open-${setting}`,
            }),
          )
          .join(""),
      }),
    )}
    ${raw(
      renderSegmentedSection({
        title: t("controlUidSection"),
        body: html`${renderSettingsRow({
            title: t("controlProtectedApps"),
            detail: [
              appSourceDetail,
              names
                ? names.length
                  ? t("controlUidCount", { count: names.length })
                  : t("controlUidEmpty")
                : t("controlUnmanaged"),
            ]
              .filter(Boolean)
              .join("\n"),
            disabled:
              !workflow &&
              provider?.capabilities.priorityUidFilter !== "available",
            action: "control-open-apps",
          })}
          ${names
            ? renderSettingsRow({
                title: t("controlStopManaging"),
                detail: t("controlUidStopDraftHint"),
                disabled,
                action: "control-open-stop-uid",
              })
            : ""}
          ${renderSettingsRow({ title: t("controlUidHint") })}`,
      }),
    )}
    ${raw(
      renderSegmentedSection({
        title: t("controlUname"),
        body: html`${renderSettingsRow({
            title: t("controlUname"),
            detail: uname
              ? `${uname.release}\n${uname.version}`
              : t("controlUnmanaged"),
            action: "control-open-uname",
          })}
          ${renderSettingsRow({
            title: t("controlResetUname"),
            detail: t("controlResetUnameHint"),
            disabled,
            action: "control-reset-uname",
          })}`,
      }),
    )}
    ${raw(
      renderSegmentedSection({
        title: t("controlCmdline"),
        body: html`${renderSettingsRow({
            title: t("controlCmdline"),
            detail:
              cmdline === undefined
                ? t("controlUnmanaged")
                : cmdline || t("controlCmdlineReset"),
            action: "control-open-cmdline",
          })}
          ${renderSettingsRow({
            title: t("controlResetCmdline"),
            detail: t("controlResetCmdlineHint"),
            disabled,
            action: "control-reset-cmdline",
          })}`,
      }),
    )}
    ${raw(
      renderM3eDialog({
        opened: dialog !== undefined,
        title: t(title),
        body: dialogBody,
        t,
      }),
    )}
  </section>`;
}

const extensionGroups = {
  hiddenModules: {
    title: "controlModules",
    hint: "controlModuleHint",
  },
  mountPrefixes: {
    title: "controlPrefixes",
    hint: "controlPrefixHint",
  },
} satisfies Record<string, { title: Message; hint: Message }>;

export type LkmExtensionGroup = keyof typeof extensionGroups;

/** The entry dialog: which list, which entry, and whether it is being removed. */
export type LkmArchiveDialog = {
  key: LkmExtensionGroup;
  entries: string[];
  index?: number;
  removing?: boolean;
  entry?: string;
};

export function renderLkmArchive({
  state,
  lkm,
  dialog,
  value,
  invalid,
  t,
}: {
  state: RuleArchiveState;
  lkm: boolean;
  dialog?: LkmArchiveDialog;
  value: string;
  invalid: boolean;
  t: Translate;
}): string {
  const archive =
    state.current?.formatStatus === "valid" ? state.current : undefined;
  const archiveValue = archive?.schema === "2" ? archive.value : undefined;
  const settings: JsonObject =
    archiveValue && object(archiveValue.lkm)
      ? (archiveValue.lkm as JsonObject)
      : {};
  const disabled = !lkm || !state.canEdit || archive?.schema !== "2";
  const group = dialog ? extensionGroups[dialog.key] : undefined;

  if (!lkm) {
    return html`<section
      class="${uiStyles.category}"
      aria-label="${t("extensions")}"
    >
      ${raw(
        renderSegmentedSection({
          title: t("extensions"),
          body: renderSettingsRow({
            icon: "notice",
            title: t("controlExtensionsUnavailable"),
            detail: t("controlNeedsLkm"),
            dataAvailability: "unavailable",
          }),
        }),
      )}
    </section>`;
  }

  const entriesOf = (name: LkmExtensionGroup): string[] => {
    const entries = settings[name];
    return Array.isArray(entries)
      ? (entries as Json[]).filter(
          (entry): entry is string => typeof entry === "string",
        )
      : [];
  };

  const dialogTitle =
    dialog && group
      ? dialog.entry
        ? t(dialog.removing ? "controlRemoveEntry" : "controlEditEntry", {
            entry: dialog.entry,
          })
        : t(group.title)
      : "";

  const dialogBody =
    !dialog || !group
      ? ""
      : html`<form
          data-action="control-entry-submit"
          data-group="${dialog.key}"
          data-index="${dialog.index === undefined ? "" : dialog.index}"
        >
          <div class="mantine-Stack-root">
            ${dialog.removing
              ? html`<p>
                  ${t("ruleDeleteNote", { path: dialog.entry ?? "" })}
                </p>`
              : inputWrapper({
                  label: t(group.title),
                  description: t(group.hint),
                  error: invalid ? t("controlInvalidEntry") : undefined,
                  control: html`<input
                    type="text"
                    class="mantine-Input-input"
                    data-autofocus
                    aria-label="${t(group.title)}"
                    value="${value}"
                    ${raw(disabled ? "readonly" : "")}
                    data-action="control-entry-input"
                  />`,
                })}
            ${dialog.removing && invalid
              ? html`<p role="alert">${t("ruleWaitForRefresh")}</p>`
              : ""}
            ${renderDialogActions({
              body: html`<button
                  type="button"
                  class="mantine-Button-root"
                  data-variant="subtle"
                  data-action="control-close"
                >
                  ${t("ruleCancel")}
                </button>
                ${dialog.entry && !dialog.removing
                  ? html`<button
                      type="button"
                      class="mantine-Button-root"
                      data-variant="subtle"
                      data-color="danger"
                      data-action="control-entry-delete"
                      ${raw(disabled ? "disabled" : "")}
                    >
                      ${t("ruleDelete")}
                    </button>`
                  : ""}
                <button
                  type="submit"
                  class="mantine-Button-root"
                  data-variant="subtle"
                  ${raw(
                    disabled || (!dialog.removing && !value) ? "disabled" : "",
                  )}
                >
                  ${t(dialog.removing ? "ruleDelete" : "ruleDraftApply")}
                </button>`,
              })}
          </div>
        </form>`;

  return html`<section
    class="${uiStyles.category}"
    aria-label="${t("extensions")}"
  >
    <p class="${uiStyles.notice}">${t("controlArchiveOnly")}</p>
    ${archive?.schema === "1"
      ? html`<p class="${uiStyles.notice}">${t("controlNeedsUpgrade")}</p>`
      : ""}
    ${raw(
      Object.entries(extensionGroups)
        .map(([name, { title, hint }]) => {
          const key = name as LkmExtensionGroup;
          const entries = entriesOf(key);
          return renderSegmentedSection({
            title: t(title),
            body: html`${renderSettingsRow({
                icon: "add",
                title: t("controlAddEntry", { label: t(title) }),
                detail: t(hint),
                disabled,
                action: `control-add-entry-${key}`,
              })}
              ${entries
                .map((entry, index) =>
                  renderSettingsRow({
                    icon: "extensions",
                    title: entry,
                    detail: t(title),
                    disabled,
                    action: `control-edit-entry-${key}-${index}`,
                    endAction: disabled
                      ? undefined
                      : html`<button
                          type="button"
                          class="mantine-Button-root"
                          data-variant="subtle"
                          data-color="danger"
                          aria-label="${t("ruleRemoveNamed", { path: entry })}"
                          data-action="control-remove-entry"
                          data-group="${key}"
                          data-index="${index}"
                        >
                          ${t("ruleRemoveEntry")}
                        </button>`,
                  }),
                )
                .join("")}
              ${entries.length === 0 &&
              archive?.schema === "2" &&
              !state.loading &&
              !state.error
                ? renderSettingsRow({
                    icon: "status",
                    title: t("controlNoEntries"),
                  })
                : ""}`,
          });
        })
        .join(""),
    )}
    ${raw(
      renderM3eDialog({
        opened: dialog !== undefined,
        title: dialogTitle,
        body: dialogBody,
        t,
      }),
    )}
  </section>`;
}

/* Shell half of `organisms/ControlArchive.tsx`: the thirteen `useState`s and every handler, with no
 * React.  The renderers in `components/organisms/ControlArchive.ts` draw the markup; this class owns
 * the dialog state, the draft seeds and the `SettingsEdit`s, and `main.ts` feeds it the delegated
 * click/input/submit events.
 *
 * The basic and LKM slices live in the page container (`CapabilityPageState`), so they are mutated in
 * place through `deps`; nothing here caches a slice across a render.  The archive itself is always
 * read through `deps.archive()` — the store's `edit` is the only writer. */

type SettingsKey = (typeof settingsKeys)[number];
type LkmKey = LkmArchiveDialog["key"];

export interface ControlShellDeps {
  /** rulesState.basic and rulesState.lkm; mutated in place. */
  basic: CapabilityPageState["basic"];
  lkm: CapabilityPageState["lkm"];
  archive: () => StoreState;
  /** only when the provider is live and the route is not stale, same rule as the page. */
  provider?: Provider;
  lkmActive: boolean;
  render(): void;
  t: import("../i18n/messages").Translate;
}

const lkmAddPattern = /^control-add-entry-(hiddenModules|mountPrefixes)$/;
const lkmEditPattern = /^control-edit-entry-(hiddenModules|mountPrefixes)-(\d+)$/;
const lkmRemovePattern = /^control-remove-entry-(hiddenModules|mountPrefixes)-(\d+)$/;
const bootSourcePattern = /^(.*)-cmdline-(cmdline|bootconfig)-(\d+)$/;
const workflowSlotPattern = /^(.*)-(uname|cmdline|bootconfig)$/;

/** The renderer's radio group carries `unset`/`true`/`false`; the requirement names the same three
 *  states `unmanaged`/`on`/`off`.  Both spellings map to the JSON the schema expects. */

function triState(raw: string | undefined): boolean | null | undefined {
  switch (raw) {
    case "unset":
    case "unmanaged":
      return null;
    case "true":
    case "on":
      return true;
    case "false":
    case "off":
      return false;
    default:
      return undefined;
  }
}

function lkmKey(name: string | undefined): LkmKey | undefined {
  return name === "hiddenModules" || name === "mountPrefixes" ? name : undefined;
}

export class ControlArchiveShell {
  /** Upstream kept `before` inside the entry dialog; the renderer's dialog shape carries the entry
   *  list but not the archived value, so the value the list was read from is remembered here. */
  private lkmBefore?: Json;

  constructor(private readonly deps: ControlShellDeps) {}

  /** One data-action click; true when it belonged to this module. */
  handle(action: string, el: HTMLElement): boolean {
    switch (action) {
      case "control-open-apps":
        return this.openApps();
      case "control-open-stop-uid":
        this.deps.basic.dialog = "stopUid";
        this.render();
        return true;
      case "control-open-uname":
        return this.openUname();
      case "control-open-cmdline":
        return this.openCmdline();
      case "control-reset-uname":
        return this.resetUname();
      case "control-reset-cmdline":
        return this.resetCmdline();
      case "control-source-tab":
        this.deps.basic.sourceTab =
          el.dataset.value === "source" ? "source" : "manual";
        this.render();
        return true;
      case "control-clear-search":
        this.deps.basic.query = "";
        this.render();
        return true;
      case "control-toggle-app":
        return this.toggleApp(el);
      case "control-entry-delete":
        return this.confirmEntryRemoval();
      case "control-remove-entry":
        return this.openEntryRemoval(
          el.dataset.group,
          el.dataset.index,
        );
      /* Already wired in `main.ts`; deliberately left outside this module. */
      case "control-apply":
        return false;
      case "control-close":
      case "close-dialog":
        return this.closeOpenDialog();
      default:
        break;
    }

    if (action.startsWith("control-open-")) {
      const key = action.slice("control-open-".length);
      if (!(settingsKeys as readonly string[]).includes(key)) return false;
      this.deps.basic.dialog = key as SettingsKey;
      this.render();
      return true;
    }

    if (action.startsWith("control-set-tri-")) {
      const key = action.slice("control-set-tri-".length);
      if (!(settingsKeys as readonly string[]).includes(key)) return false;
      this.writeTri(key as SettingsKey, el);
      return true;
    }

    const add = lkmAddPattern.exec(action);
    if (add) {
      const key = lkmKey(add[1]);
      return key ? this.openEntry(key) : false;
    }

    const edit = lkmEditPattern.exec(action);
    if (edit) {
      const key = lkmKey(edit[1]);
      return key ? this.openEntry(key, Number(edit[2])) : false;
    }

    const remove = lkmRemovePattern.exec(action);
    if (remove) {
      const key = lkmKey(remove[1]);
      return key ? this.openEntryRemoval(key, remove[2]) : false;
    }

    if (action.startsWith("control-boot-source-")) {
      return this.pickBootSource(action);
    }
    if (action.startsWith("control-workflow-slot-")) {
      return this.pickWorkflowSlot(action);
    }
    return false;
  }

  /** `input`/`change` typing on the dialog fields. */
  handleInput(
    action: string,
    el: HTMLInputElement | HTMLTextAreaElement | HTMLSelectElement,
  ): boolean {
    if (action === "control-search-apps") {
      this.deps.basic.query = el.value;
      this.render();
      return true;
    }
    if (action === "control-entry-input") return this.writeEntry(el.value);
    if (action !== "control-input") return false;
    switch (el.dataset.field) {
      case "release":
        this.deps.basic.releaseInput = el.value;
        break;
      case "version":
        this.deps.basic.versionInput = el.value;
        break;
      case "cmdline":
        this.deps.basic.cmdlineInput = el.value;
        break;
      case "entry":
        return this.writeEntry(el.value);
      default:
        return false;
    }
    this.render();
    return true;
  }

  /** `<form data-action="control-entry-submit">` etc. */
  handleSubmit(action: string, _form: HTMLFormElement): boolean {
    if (action !== "control-entry-submit") return false;
    return this.commitEntry();
  }

  private render(): void {
    this.deps.render();
  }

  /** The schema-2 document, and only when it parsed cleanly. */
  private archiveValue(): JsonObject | undefined {
    const inspection = this.deps.archive().current;
    const archive =
      inspection?.formatStatus === "valid" ? inspection : undefined;
    return archive?.schema === "2" ? archive.value : undefined;
  }

  private settingsOf(value: JsonObject): JsonObject {
    return object(value.settings) ? value.settings : {};
  }

  /** Schema 2 keeps `uname` at the root; the renderer still reads `settings.uname`, so accept both. */
  private unameOf(value: JsonObject): JsonObject | undefined {
    const settings = this.settingsOf(value);
    if (object(value.uname)) return value.uname;
    return object(settings.uname) ? settings.uname : undefined;
  }

  private cmdlineOf(value: JsonObject): string | undefined {
    return typeof value.cmdline === "string" ? value.cmdline : undefined;
  }

  private namesOf(value: JsonObject): string[] {
    const names = this.settingsOf(value).priorityUidFilter;
    return Array.isArray(names)
      ? names.filter((name): name is string => typeof name === "string")
      : [];
  }

  private entriesOf(value: JsonObject, key: LkmKey): string[] {
    const lkm = object(value.lkm) ? value.lkm : {};
    const entries = lkm[key];
    return Array.isArray(entries)
      ? entries.filter((entry): entry is string => typeof entry === "string")
      : [];
  }

  private lkmDisabled(): boolean {
    return (
      !this.deps.lkmActive ||
      !this.deps.archive().canEdit ||
      this.archiveValue() === undefined
    );
  }

  /* ---- basic archive ---------------------------------------------------- */

  private openApps(): boolean {
    const value = this.archiveValue();
    const basic = this.deps.basic;
    /* A rejected apply used to latch this flag: the picker then reported a load error forever and
     * "更新草稿" stayed disabled, with no way back short of reloading the page.  Every open is a
     * fresh attempt, so the failure belongs to the attempt, not to the page. */
    basic.appsError = false;
    basic.selectedApps = value ? this.namesOf(value) : [];
    basic.dialog = "apps";
    this.render();
    /* The picker asks the host for installed packages when it opens, as the upstream effect did;
     * a failed read is reported through the store's `appsError`. */
    if (this.deps.provider?.capabilities.priorityUidFilter === "available") {
      void this.deps.archive().loadApps().then(() => {
        this.render();
      });
    }
    return true;
  }

  private openUname(): boolean {
    const value = this.archiveValue();
    const uname = value ? this.unameOf(value) : undefined;
    const basic = this.deps.basic;
    basic.releaseInput =
      typeof uname?.release === "string" ? uname.release : "";
    basic.versionInput =
      typeof uname?.version === "string" ? uname.version : "";
    basic.dialog = "uname";
    this.render();
    return true;
  }

  private openCmdline(): boolean {
    const value = this.archiveValue();
    this.deps.basic.cmdlineInput = value
      ? (this.cmdlineOf(value) ?? "")
      : "";
    this.deps.basic.dialog = "cmdline";
    this.render();
    return true;
  }

  private resetUname(): boolean {
    const value = this.archiveValue();
    const archive = this.deps.archive();
    if (!value || !archive.canEdit) return true;
    const uname = object(value.uname) ? value.uname : undefined;
    const after: Json = { ...(uname ?? {}), release: "default", version: "default" };
    archive.edit({ section: "root", key: "uname", before: value.uname, after });
    this.render();
    return true;
  }

  private resetCmdline(): boolean {
    const value = this.archiveValue();
    const archive = this.deps.archive();
    if (!value || !archive.canEdit) return true;
    archive.edit({
      section: "root",
      key: "cmdline",
      before: value.cmdline,
      after: "",
    });
    this.render();
    return true;
  }

  private writeTri(key: SettingsKey, el: HTMLElement): void {
    const after = triState(
      el.dataset.value ?? (el as HTMLInputElement).value,
    );
    if (after === undefined) return;
    const value = this.archiveValue();
    const archive = this.deps.archive();
    if (!value || !archive.canEdit) return;
    const before = this.settingsOf(value)[key];
    /* Clicking the option that is already checked fired no `change` upstream, so the dialog stayed
     * open; keep that instead of closing on a no-op edit. */
    if (before === after) return;
    const change: SettingsEdit = {
      section: "settings",
      key,
      before,
      after,
    };
    if (archive.edit(change)) this.closeBasic();
    this.render();
  }

  private toggleApp(el: HTMLElement): boolean {
    const input = el as HTMLInputElement;
    const name = input.dataset.name ?? input.getAttribute("aria-label") ?? "";
    if (!name) return false;
    const selected = this.deps.basic.selectedApps.filter(
      (entry) => entry !== name,
    );
    if (input.checked) selected.push(name);
    this.deps.basic.selectedApps = selected;
    this.render();
    return true;
  }

  private closeBasic(): void {
    const basic = this.deps.basic;
    basic.dialog = undefined;
    basic.query = "";
    basic.sourceTab = "manual";
    /* The drafts were reseeded on the next open upstream, so clearing them here is the same thing. */
    basic.releaseInput = "";
    basic.versionInput = "";
    basic.cmdlineInput = "";
  }

  private closeOpenDialog(): boolean {
    if (this.deps.basic.dialog !== undefined) {
      this.closeBasic();
      this.render();
      return true;
    }
    if (this.deps.lkm.dialog !== undefined) {
      this.closeLkm();
      this.render();
      return true;
    }
    return false;
  }

  /* ---- boot slots and workflow slots feed the same drafts ---------------- */

  private pickBootSource(action: string): boolean {
    const facts = this.deps.provider?.bootFacts;
    if (!facts) return false;
    const rest = action.slice("control-boot-source-".length);
    if (rest.endsWith("-uname")) {
      const slot = facts.slots.find(
        (entry) => entry.id === rest.slice(0, -"-uname".length),
      );
      if (!slot?.release || !slot.version) return false;
      this.deps.basic.releaseInput = slot.release.value;
      this.deps.basic.versionInput = slot.version.value;
    } else {
      const match = bootSourcePattern.exec(rest);
      const key = match ? match[1] : undefined;
      const slot = facts.slots.find((entry) => entry.id === key);
      const field = match
        ? match[2] === "cmdline"
          ? slot?.cmdline[Number(match[3])]
          : slot?.bootconfig[Number(match[3])]
        : undefined;
      if (!field) return false;
      this.deps.basic.cmdlineInput = field.value;
    }
    this.deps.basic.sourceTab = "manual";
    this.render();
    return true;
  }

  private pickWorkflowSlot(action: string): boolean {
    const rest = action.slice("control-workflow-slot-".length);
    const match = workflowSlotPattern.exec(rest);
    const slot = demoSlots.find((entry) => entry.label === match?.[1]);
    if (!match || !slot) return false;
    if (match[2] === "uname") {
      this.deps.basic.releaseInput = slot.release;
      this.deps.basic.versionInput = slot.version;
    } else {
      this.deps.basic.cmdlineInput =
        match[2] === "cmdline" ? slot.cmdline : slot.bootconfig;
    }
    this.deps.basic.sourceTab = "manual";
    this.render();
    return true;
  }

  /* ---- LKM archive ------------------------------------------------------ */

  private openEntry(key: LkmKey, index?: number): boolean {
    const value = this.archiveValue();
    const entries = value ? this.entriesOf(value, key) : [];
    const entry = index === undefined ? undefined : entries[index];
    this.lkmBefore =
      value && object(value.lkm) ? value.lkm[key] : undefined;
    this.deps.lkm.value = entry ?? "";
    this.deps.lkm.invalid = false;
    this.deps.lkm.dialog = { key, entries, index, entry };
    this.render();
    return true;
  }

  /** The row's own remove button: open the dialog already asking for confirmation. */
  private openEntryRemoval(
    group: string | undefined,
    rawIndex: string | undefined,
  ): boolean {
    const key = lkmKey(group);
    const index = Number(rawIndex);
    if (!key || !Number.isInteger(index) || index < 0) return false;
    const value = this.archiveValue();
    const entries = value ? this.entriesOf(value, key) : [];
    this.lkmBefore =
      value && object(value.lkm) ? value.lkm[key] : undefined;
    this.deps.lkm.invalid = false;
    this.deps.lkm.dialog = {
      key,
      entries,
      index,
      removing: true,
      entry: entries[index],
    };
    this.render();
    return true;
  }

  /** `control-entry-delete`: turn the open edit dialog into the removal one. */
  private confirmEntryRemoval(): boolean {
    const dialog = this.deps.lkm.dialog;
    if (!dialog) return false;
    this.deps.lkm.invalid = false;
    this.deps.lkm.dialog = { ...dialog, removing: true };
    this.render();
    return true;
  }

  private writeEntry(value: string): boolean {
    this.deps.lkm.value = value;
    this.deps.lkm.invalid = false;
    this.render();
    return true;
  }

  private commitEntry(): boolean {
    const dialog = this.deps.lkm.dialog;
    if (!dialog) return false;
    if (this.lkmDisabled()) return true;
    const { entries, index, key, removing } = dialog;
    const after: Json =
      index === undefined
        ? [...entries, this.deps.lkm.value]
        : removing
          ? entries.filter((_, at) => at !== index)
          : entries.map((entry, at) =>
              at === index ? this.deps.lkm.value : entry,
            );
    const change: SettingsEdit = {
      section: "lkm",
      key,
      before: this.lkmBefore,
      after,
    };
    if (this.deps.archive().edit(change)) this.closeLkm();
    else this.deps.lkm.invalid = true;
    this.render();
    return true;
  }

  private closeLkm(): void {
    this.deps.lkm.dialog = undefined;
    this.lkmBefore = undefined;
  }
}
