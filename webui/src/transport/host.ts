/* Host, mock and demo transports behind one status read. */

import { ArchiveCommandError, createArchiveBridge } from "./archive";
import type { ArchiveBridge, PreparedArchive, SavedArchive } from "./archive";
import { commandBridge, parseStatusResponse } from "./protocol";

export const scenarios = [
  "lkm23",
  "workflow",
  "builtin24",
  "unknownImplementation",
  "loading",
  "missing",
  "unknownProtocol",
  "failed",
] as const;
export type Scenario = (typeof scenarios)[number];
export const capabilityKeys = [
  "priorityUidFilter",
  "hideMounts",
  "logging",
  "avcSpoof",
  "uname",
  "cmdline",
  "paths",
  "map",
  "kstat",
  "fullClone",
  "staticKstat",
  "redirect",
  "hiddenModules",
  "mountPrefixes",
] as const;
export type Capability = (typeof capabilityKeys)[number];
export type Availability = "available" | "unavailable" | "unknown";
export type Device = { model?: string; system?: string; kernel?: string; api?: number };
export type Control = {
  archiveImport: boolean;
  providerWrite: boolean;
  effectVerification: boolean;
  adapter: "confirmed" | "unknown" | "unsupported";
};
export type BootField = {
  value: string;
  source: string;
  confidence: "current-runtime" | "boot-image";
};
export type BootFacts = {
  parser: string;
  readAt: number;
  currentSlot: string | null;
  evidence: {
    source: string;
    slot: string | null;
    status: string;
    detail?: string;
  }[];
  slots: {
    id: string;
    current: boolean;
    source: "current-runtime" | "inactive-image";
    status:
      | "current-runtime"
      | "parsed-image"
      | "empty-image"
      | "invalid-image";
    release?: BootField;
    version?: BootField;
    cmdline: BootField[];
    bootconfig: BootField[];
    note?: string;
  }[];
};
export type Provider = {
  implementation: "builtin" | "lkm" | "unknown";
  version: string;
  kernelType: "GKI" | "unknown";
  variant?: string;
  audited?: boolean;
  features?: string[];
  capabilities: Partial<Record<Capability | "extensions", Availability>>;
  staticKstatFields?: string[];
  redirectUidSchemes?: number[];
  procNodes?: string[];
  bootFacts?: BootFacts;
};
type Result =
  | {
      kind: "active";
      provider: Provider;
    }
  | { kind: "missing" | "unknownProtocol" | "failed" };
export type Status =
  | (Result & { device?: Device; control?: Control })
  | { kind: "loading"; device?: never; control?: never };

const baseDevice = {
  model: "Demo A",
  system: "Android 16 (API 36)",
  kernel: "6.1.141-android14-11-o-g16e6ef702577",
};
const demoControl: Control = {
  archiveImport: true,
  providerWrite: false,
  effectVerification: false,
  adapter: "confirmed",
};
const bootFacts = {
  parser: "studio-boot-facts/1",
  readAt: 1_795_193_459_000,
  currentSlot: "a",
  evidence: [
    {
      source: "ro.boot.slot_suffix",
      slot: "a",
      status: "ok",
      detail: "_a",
    },
  ],
  slots: [
    {
      id: "a",
      current: true,
      source: "current-runtime",
      status: "current-runtime",
      release: {
        value: "6.6.0-demo-a",
        source: "/proc/sys/kernel/osrelease",
        confidence: "current-runtime",
      },
      version: {
        value: "Demo kernel A",
        source: "/proc/sys/kernel/version",
        confidence: "current-runtime",
      },
      cmdline: [
        {
          value: "example.slot=a",
          source: "/proc/cmdline",
          confidence: "current-runtime",
        },
      ],
      bootconfig: [
        {
          value: "example.bootconfig=a",
          source: "/proc/bootconfig",
          confidence: "current-runtime",
        },
      ],
    },
    {
      id: "b",
      current: false,
      source: "inactive-image",
      status: "empty-image",
      cmdline: [],
      bootconfig: [],
      note: "The inactive boot image requires booting this slot for runtime values.",
    },
  ],
} satisfies BootFacts;
const fixtures = {
  lkm23: {
    kind: "active",
    device: baseDevice,
    control: demoControl,
    provider: {
      implementation: "lkm",
      version: "2.3.0",
      variant: "GKI-LKM",
      audited: true,
      features: [
        "SUSFS_LKM_MODULES",
        "CONFIG_KSU_SUSFS_SUS_PATH",
        "CONFIG_KSU_SUSFS_SUS_MAP",
        "CONFIG_KSU_SUSFS_SUS_KSTAT",
        "CONFIG_KSU_SUSFS_OPEN_REDIRECT",
        "CONFIG_KSU_SUSFS_SUS_MOUNT",
        "CONFIG_KSU_SUSFS_ENABLE_LOG",
        "CONFIG_KSU_SUSFS_SPOOF_UNAME",
        "CONFIG_KSU_SUSFS_SPOOF_CMDLINE_OR_BOOTCONFIG",
      ],
      kernelType: "GKI",
      capabilities: {
        paths: "available",
        map: "unknown",
        kstat: "unknown",
        redirect: "unavailable",
        hiddenModules: "available",
        mountPrefixes: "available",
      },
      bootFacts,
    },
  },
  builtin24: {
    kind: "active",
    control: demoControl,
    device: {
      ...baseDevice,
      model: "Demo B",
      kernel: "6.6.118-android16-8-demo",
    },
    provider: {
      implementation: "builtin",
      version: "2.4.0",
      variant: "GKI",
      audited: true,
      features: [
        "CONFIG_KSU_SUSFS_SUS_PATH",
        "CONFIG_KSU_SUSFS_SUS_MAP",
        "CONFIG_KSU_SUSFS_SUS_KSTAT",
        "CONFIG_KSU_SUSFS_OPEN_REDIRECT",
      ],
      staticKstatFields: ["size", "ctime_sec"],
      redirectUidSchemes: [0, 1, 2],
      kernelType: "GKI",
      capabilities: {
        paths: "available",
        map: "available",
        kstat: "unknown",
        redirect: "available",
        staticKstat: "available",
        fullClone: "available",
        hiddenModules: "unavailable",
        mountPrefixes: "unavailable",
      },
      bootFacts,
    },
  },
  unknownImplementation: {
    kind: "active",
    device: baseDevice,
    control: demoControl,
    provider: {
      implementation: "unknown",
      version: "2.4.0",
      kernelType: "unknown",
      audited: false,
      features: ["SUSFS_LKM_MODULES"],
      capabilities: {},
    },
  },
  missing: { kind: "missing", device: baseDevice, control: demoControl },
  unknownProtocol: {
    kind: "unknownProtocol",
    device: baseDevice,
    control: demoControl,
  },
  failed: { kind: "failed", control: demoControl },
} satisfies Record<Exclude<Scenario, "loading" | "workflow">, Status>;

export class MockTransport {
  async status(scenario: Exclude<Scenario, "loading">): Promise<Status> {
    await new Promise((resolve) => setTimeout(resolve, 260));
    return scenario === "workflow" ? fixtures.lkm23 : fixtures[scenario];
  }
}

export const demoApps = [
  { name: "org.example.reader", uid: 10101, label: "Reader" },
  { name: "org.example.notes", uid: 10102, label: "Notes" },
  { name: "org.example.gallery", uid: 10103, label: "Gallery" },
];
export const demoSlots = [
  {
    label: "A",
    release: "6.6.0-demo-a",
    version: "Demo A",
    cmdline: "example.slot=a",
    bootconfig: "example.bootconfig=a",
  },
  {
    label: "B",
    release: "6.6.0-demo-b",
    version: "Demo B",
    cmdline: "example.slot=b",
    bootconfig: "example.bootconfig=b",
  },
];

export function createDemoArchive(): ArchiveBridge {
  let current: SavedArchive = {
    kind: "empty",
    receiptStatus: "missing",
  };
  const stages = new Map<string, { revision?: string; bytes?: Uint8Array }>();
  const backups = new Map<string, SavedArchive>();
  const commit = async (token: string, restore = false) => {
    const stage = stages.get(token);
    stages.delete(token);
    if (!stage?.bytes) throw new ArchiveCommandError("DRAFT_MISSING");
    const revision = Array.from(
      new Uint8Array(
        await crypto.subtle.digest("SHA-256", new Uint8Array(stage.bytes)),
      ),
      (byte) => byte.toString(16).padStart(2, "0"),
    ).join("");
    if (stage.revision !== current.revision)
      throw new ArchiveCommandError("REVISION_CONFLICT");
    if (restore && current.revision) backups.set(current.revision, current);
    const receipt = {
      revision,
      savedAt: new Date().toISOString(),
      bytes: stage.bytes.length,
    };
    current = {
      kind: "saved",
      text: new TextDecoder().decode(stage.bytes),
      revision,
      receipt,
      receiptStatus: "available",
    };
    return receipt;
  };
  return {
    writable: true,
    read: async () => current,
    prepare: async (): Promise<PreparedArchive> => {
      const token = crypto.randomUUID().replaceAll("-", "");
      stages.set(token, { revision: current.revision });
      return {
        token,
        uploadPath: token,
        baseline: current.text,
        revision: current.revision,
      };
    },
    write: async (token, bytes) => {
      const stage = stages.get(token);
      if (!stage) throw new ArchiveCommandError("DRAFT_MISSING");
      stage.bytes = bytes;
    },
    save: commit,
    import: commit,
    restore: (token) => commit(token, true),
    backups: async () =>
      [...backups].map(([id, saved]) => ({
        id,
        revision: id,
        modifiedAt: Date.parse(saved.receipt?.savedAt ?? "") || 0,
        bytes: new TextEncoder().encode(saved.text).length,
        valid: true,
      })),
    backup: async (id) => {
      const saved = backups.get(id);
      if (!saved) throw new ArchiveCommandError("DRAFT_MISSING");
      return saved;
    },
  };
}

export interface DiagnosticBridge {
  hello(): string | Promise<string>;
  status(): string | Promise<string>;
}

export type HostChannel = "demo" | "injected" | "ksu" | "incompatible";

declare global {
  interface Window {
    studioDiagnostics?: DiagnosticBridge;
    ksu?: unknown;
  }
}

export type DiagnosticSource =
  | { kind: "demo" }
  | {
      kind: "host";
      channel: "injected" | "ksu";
      bridge: DiagnosticBridge;
      archive?: ArchiveBridge;
    }
  | { kind: "unavailable"; channel: "injected" | "ksu" };

export function diagnosticSource(host: Window): DiagnosticSource {
  if ("studioDiagnostics" in host) {
    const bridge = host.studioDiagnostics;
    return bridge &&
      typeof bridge.hello === "function" &&
      typeof bridge.status === "function"
      ? { kind: "host", channel: "injected", bridge }
      : { kind: "unavailable", channel: "injected" };
  }
  if ("ksu" in host) {
    const bridge = host.ksu;
    if (
      typeof bridge === "object" &&
      bridge !== null &&
      "exec" in bridge &&
      typeof bridge.exec === "function"
    ) {
      return {
        kind: "host",
        channel: "ksu",
        bridge: commandBridge(
          host,
          bridge as Parameters<typeof commandBridge>[1],
        ),
        archive: createArchiveBridge(
          host,
          bridge as Parameters<typeof createArchiveBridge>[1],
        ),
      };
    }
    return { kind: "unavailable", channel: "ksu" };
  }
  return { kind: "demo" };
}

export function hostChannel(source: DiagnosticSource): HostChannel {
  return source.kind === "host"
    ? source.channel
    : source.kind === "unavailable"
      ? "incompatible"
      : "demo";
}

export async function readHostStatus(
  bridge: DiagnosticBridge,
): Promise<Status> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    const deadline = new Promise<never>((_, reject) => {
      timer = setTimeout(() => reject(new Error("Diagnostic timeout")), 5000);
    });
    const hello = await Promise.race([
      deadline,
      Promise.resolve().then(() => bridge.hello()),
    ]);
    if (typeof hello !== "string" || hello.length > 1024)
      return { kind: "failed" };
    const response = JSON.parse(hello);
    if (
      response?.requestId !== "hello" ||
      response.ok !== true ||
      !Number.isInteger(response.protocol)
    )
      return { kind: "failed" };
    if (response.protocol !== 1) return { kind: "unknownProtocol" };
    // Upstream answers "studioctl"; ours answers "susfs-ctl".  Both are this panel's
    // management side and both speak protocol 1, so accept either marker.
    if (response.data !== "studioctl" && response.data !== "susfs-ctl") return { kind: "failed" };
    const status = await Promise.race([
      deadline,
      Promise.resolve().then(() => bridge.status()),
    ]);
    return typeof status === "string"
      ? parseStatusResponse(status, "status")
      : { kind: "failed" };
  } catch {
    return { kind: "failed" };
  } finally {
    clearTimeout(timer);
  }
}
