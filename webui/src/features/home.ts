/* Home: activation card, device facts, capabilities, provider summary. */

import { html, raw } from "../dom";
import { renderFlexiblePageHeader } from "../ui/controls";
import type { Translate, Message } from "../i18n/messages";
import { capabilityKeys } from "../transport/host";
import type { HostChannel, Status, Capability } from "../transport/host";
import styles from "./features.module.css";
import uiStyles from "../ui/ui.module.css";
import { renderIcon } from "../ui/icons";
import { renderFactRow, renderSettingsRow, renderSettingsList } from "../ui/rows";
import { renderDialogActions, renderM3eDialog } from "../ui/dialog";

/* Home page. Ported from `pages/Home.tsx` — same header, same dashboard two-column split. */

/* Operation qualification: what the provider can promise. */

export type OperationState =
  | "loading"
  | "stale"
  | "hostIncompatible"
  | "diagnosticsFailed"
  | "providerMissing"
  | "protocolUnknown"
  | "capabilityUnavailable"
  | "capabilityUnreported"
  | "identityUnknown"
  | "adapterUnconfirmed"
  | "extensionUnreported"
  | "extensionUnavailable"
  | "writeNotAuthorized"
  | "writeEligibleUnverified"
  | "writeEligible";

export function operationState(
  status: Status,
  field: Capability,
  channel: HostChannel,
  stale = false,
): OperationState {
  if (stale) return "stale";
  if (channel === "incompatible") return "hostIncompatible";
  switch (status.kind) {
    case "loading":
      return "loading";
    case "failed":
      return "diagnosticsFailed";
    case "missing":
      return "providerMissing";
    case "unknownProtocol":
      return "protocolUnknown";
  }
  const capability = status.provider.capabilities[field];
  if (capability === "unavailable") return "capabilityUnavailable";
  if (capability !== "available") return "capabilityUnreported";
  if (status.provider.implementation === "unknown") return "identityUnknown";
  const required =
    status.provider.implementation === "lkm"
      ? (
          {
            avcSpoof: "susfs_avc_spoof",
            fullClone: "susfs_kstat",
            hiddenModules: "susfs_hide_modules",
            mountPrefixes: "susfs_hide_mounts",
          } as Partial<Record<Capability, string>>
        )[field]
      : undefined;
  if (required) {
    if (!status.provider.procNodes) return "extensionUnreported";
    if (!status.provider.procNodes.includes(required))
      return "extensionUnavailable";
  }
  if (!status.control || status.control.adapter !== "confirmed")
    return "adapterUnconfirmed";
  if (!status.control.providerWrite) return "writeNotAuthorized";
  return status.control.effectVerification
    ? "writeEligible"
    : "writeEligibleUnverified";
}

export function renderHome({
  status,
  demo,
  channel,
  stale,
  dialogOpen,
  t,
}: {
  status: Status;
  demo: boolean;
  channel: HostChannel;
  stale: boolean;
  dialogOpen: boolean;
  t: Translate;
}): string {
  return html`${renderFlexiblePageHeader({
    title: t("app"),
    aside: t(demo ? "demo" : "hostDiagnostics"),
  })}
  <div class="${styles.dashboard}">
    <div class="${styles.overview}">
      ${renderActivationCard({ status, t })}
      ${renderProviderSummary({ status, demo, channel, stale, opened: dialogOpen, t })}
    </div>
    ${renderDeviceFactsGroup({
      device: status.device,
      version: status.kind === "active" ? status.provider?.version : undefined,
      t,
    })}
  </div>`;
}

/* Activation card: the live/missing/failed block at the top of the home page.
 * Ported from `organisms/ActivationCard.tsx` — same elements, same class names, same strings.
 */

export function renderActivationCard({ status, t }: { status: Status; t: Translate }): string {
  const provider = status.kind === "active" ? status.provider : undefined;
  const mode = provider?.implementation;
  const showMode = mode === "builtin" || mode === "lkm";
  return html`<output class="${styles.card}" data-state="${status.kind}">
    <span class="${styles.mark}">${renderIcon({ name: status.kind, filled: status.kind === "active" })}</span>
    <span class="${styles.copy}">
      <span class="${styles.title}">${t(status.kind)}</span>
      ${status.kind === "active"
        ? ""
        : html`<span class="${styles.version}">${t(`${status.kind}Detail`)}</span>`}
    </span>
    ${showMode ? html`<span class="${styles.mode}">${t(mode)}</span>` : ""}
  </output>`;
}

/* Device facts: the information block on the home page.
 * Ported from `organisms/DeviceFactsGroup.tsx` — same section, same row order, same strings.
 */

const FIELDS = ["model", "system", "kernel"] as const;

/* The system row reads "Android 13 (API 33)": the SDK level comes from the provider, so the API 33
 * half is only shown when it was actually reported. */

function fieldDetail(
  field: (typeof FIELDS)[number],
  device: Status["device"],
  t: Translate,
): string {
  if (field === "system") {
    const system = device?.system?.trim();
    if (!system) return t("absent");
    return device?.api ? `${system} (API ${device.api})` : system;
  }
  return device?.[field] ?? t("absent");
}

export function renderDeviceFactsGroup({
  device,
  version,
  t,
}: {
  device: Status["device"];
  version?: string;
  t: Translate;
}): string {
  return html`<section aria-labelledby="device-title">
    <h2 class="${styles.factsTitle}" id="device-title">${t("information")}</h2>
    <div class="${styles.rows}">
      ${FIELDS.map((field) =>
        renderFactRow({
          icon: field,
          label: t(field),
          detail: fieldDetail(field, device, t),
          interactive: true,
        }),
      )}
      ${renderFactRow({
        icon: "tag",
        label: t("susfsVersion"),
        detail: version ?? t("absent"),
        interactive: true,
      })}
    </div>
  </section>`;
}

/* Capability rows: what the provider reports, next to what the panel may do with it.
 * Ported from `organisms/Capabilities.tsx` — same label tables, same detail composition,
 * same icon per availability.
 */

const CAPABILITY_LABELS = {
  priorityUidFilter: "controlUid",
  hideMounts: "controlHideMounts",
  logging: "controlLogging",
  avcSpoof: "controlAvcSpoof",
  uname: "controlUname",
  cmdline: "controlCmdline",
  paths: "pathRules",
  map: "mapRules",
  kstat: "controlDynamicKstat",
  fullClone: "ruleClone",
  staticKstat: "ruleStatic",
  redirect: "redirectRules",
  hiddenModules: "controlModules",
  mountPrefixes: "controlPrefixes",
} satisfies Record<Capability, Message>;

const OPERATION_LABELS = {
  loading: "operationLoading",
  stale: "operationStale",
  hostIncompatible: "operationHostIncompatible",
  diagnosticsFailed: "operationDiagnosticsFailed",
  providerMissing: "operationProviderMissing",
  protocolUnknown: "operationProtocolUnknown",
  capabilityUnavailable: "operationCapabilityUnavailable",
  capabilityUnreported: "operationCapabilityUnreported",
  identityUnknown: "operationIdentityUnknown",
  adapterUnconfirmed: "operationAdapterUnconfirmed",
  extensionUnreported: "operationExtensionUnreported",
  extensionUnavailable: "operationExtensionUnavailable",
  writeNotAuthorized: "operationWriteNotAuthorized",
  writeEligibleUnverified: "operationWriteEligibleUnverified",
  writeEligible: "operationWriteEligible",
} satisfies Record<OperationState, Message>;

export function renderCapabilities({
  status,
  demo,
  fields,
  stale,
  channel,
  t,
}: {
  status: Status;
  demo: boolean;
  fields: readonly Capability[];
  stale?: boolean;
  channel: HostChannel;
  t: Translate;
}): string {
  const provider = !stale && status.kind === "active" ? status.provider : undefined;
  return html`${fields.map((field) => {
    const operation = operationState(status, field, channel, stale);
    const value =
      status.kind === "loading" || stale
        ? "loading"
        : (provider?.capabilities[field] ?? "unknown");
    const detail =
      field === "staticKstat" && provider
        ? provider.staticKstatFields === undefined
          ? t("controlUnreportedFields")
          : t("controlReportedFields", {
              values: provider.staticKstatFields.join(", ") || t("archiveNoKeys"),
            })
        : field === "redirect" && provider
          ? provider.redirectUidSchemes === undefined
            ? t("controlUnreportedSchemes")
            : t("controlReportedSchemes", {
                values: provider.redirectUidSchemes.join(", ") || t("archiveNoKeys"),
              })
          : undefined;
    return renderSettingsRow({
      icon:
        value === "available"
          ? "active"
          : value === "unavailable"
            ? "notice"
            : "unknownProtocol",
      title: t(CAPABILITY_LABELS[field]),
      detail: [
        t(
          demo
            ? value
            : value === "available"
              ? "reportedAvailable"
              : value === "unavailable"
                ? "reportedUnavailable"
                : value,
        ),
        detail,
        t(OPERATION_LABELS[operation]),
      ]
        .filter(Boolean)
        .join(" · "),
      dataAvailability: value,
    });
  })}`;
}

/* Provider summary: the status row that opens the diagnostics dialog.
 * Ported from `organisms/ProviderSummary.tsx` — same row, same dialog body, same ordering.
 */

export function renderProviderSummary({
  status,
  demo,
  stale,
  channel,
  opened,
  t,
}: {
  status: Status;
  demo: boolean;
  stale: boolean;
  channel: HostChannel;
  opened: boolean;
  t: Translate;
}): string {
  const provider = status.kind === "active" ? status.provider : undefined;
  const stateDetail = t(
    channel === "incompatible"
      ? "hostChannelInaccessible"
      : stale
        ? "refreshing"
        : `${status.kind}Detail`,
  );

  const body = html`<p>${t(demo ? "demo" : "hostDiagnostics")} · ${stateDetail}</p>
    <dl class="${uiStyles.facts}">
      <div>
        <dt>${t("family")}</dt>
        <dd>${provider?.variant ||
          t(
            provider?.kernelType === "GKI"
              ? "gki"
              : provider?.implementation === "lkm"
                ? "lkm"
                : "unknown",
          )}</dd>
      </div>
      <div>
        <dt>${t("mode")}</dt>
        <dd>${t(
          provider?.implementation === "lkm"
            ? "lkmDetail"
            : provider?.implementation === "builtin"
              ? "builtinDetail"
              : "unknown",
        )}</dd>
      </div>
      <div>
        <dt>${t("version")}</dt>
        <dd>${provider?.version ?? t("absent")}</dd>
      </div>
    </dl>
    <h2>${t("compatibility")}</h2>
    <p class="${uiStyles.muted}">${t(demo ? "fixtureOnly" : "hostCapabilities")}</p>
    ${renderSettingsList({
      label: t("compatibility"),
      body: renderCapabilities({
        status,
        demo,
        stale,
        fields: capabilityKeys,
        channel,
        t,
      }),
    })}
    ${renderDialogActions({
      body: html`<button type="button" class="mantine-Button-root" data-action="refresh">${t("refresh")}</button>`,
    })}`;

  /* `standalone`, not `connected`: the row is the whole card, so it wants both top corners rounded.
   * The action still makes it a button, which is what `interactive` was really used for here. */
  return html`${renderFactRow({
    icon: "status",
    label: t("status"),
    detail: stateDetail,
    action: "open-diagnostic",
  })}
  ${raw(
    renderM3eDialog({
      opened,
      title: t("diagnostic"),
      body,
      t,
    }),
  )}`;
}
