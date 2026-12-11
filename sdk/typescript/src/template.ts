import { Buffer } from "node:buffer";

import { withClient, withConnection } from "./client.js";
import { BurrowError } from "./errors.js";
import type { ConnectionOptions, TransportOptions } from "./transport.js";
import type { CallOptions, DisplayResolution, KernelInfo } from "./types.js";
import { toKernelInfo } from "./wire.js";

/** One step of a template build. */
export interface BuildStep {
  run: string;
}

export interface BuildOptions extends CallOptions {
  /**
   * vCPUs given to the build sandbox. Defaults to 1 for Linux and the restore
   * image's minimum for macOS.
   */
  vcpus?: number;
  /**
   * Memory given to the build sandbox, in MiB. Defaults to 1024 for Linux and
   * the restore image's minimum for macOS.
   */
  memoryMib?: number;
  /**
   * Hypervisor every sandbox from the template runs under: `"firecracker"`,
   * `"cloud-hypervisor"`, `"qemu"` or `"vz"`. Defaults to the base template's.
   */
  hypervisor?: string;
  /**
   * Guest kernel the template's sandboxes boot, by the node's name for it
   * ({@link NodeInfo.kernels}). Defaults to the base template's, else the
   * node's default for the hypervisor: the Firecracker CI kernel for
   * Firecracker, Cloud Hypervisor's own for Cloud Hypervisor.
   */
  kernel?: string;
  /**
   * The build's root disk in MiB, which is the size of the image it makes:
   * the base image plus 1024 by default. For {@link TemplateBuilder.fromIpsw},
   * the installed macOS disk: 65536 by default, and macOS needs 28672.
   */
  diskMib?: number;
  /**
   * Domains the build may reach. Omitted means unrestricted, because a build
   * that installs packages needs the network by definition.
   */
  allowDomains?: string[];
  /**
   * Boot the image's own systemd under the agent instead of the agent alone.
   * Everything created from the template keeps the mode. The image has to
   * ship systemd.
   */
  systemd?: boolean;
  /**
   * The lessee the build runs for: its VM holds a slot on a node leased to
   * this lessee while it runs. A macOS build needs one.
   */
  lessee?: string;
  /**
   * Labels the node running the build must carry, all of them, matched
   * exactly. The template it makes is not bound to them: every sandbox
   * created from it is placed by its own labels.
   */
  nodeLabels?: Record<string, string>;
  /**
   * Secrets holding registry credentials, one per registry, for the build's
   * image pulls, alongside the one given to {@link TemplateBuilder.fromImage}.
   * Each must be stored for the build's `lessee`.
   */
  registrySecrets?: string[];
  /** Called for every build log line. */
  onBuildLogs?: (log: BuildLogEvent) => void;
}

export type BuildLogEvent =
  | { type: "step"; command: string }
  | { type: "stdout"; data: string }
  | { type: "stderr"; data: string }
  | { type: "done"; template: string; sizeBytes: number; digest: string };

/** What a finished build reports. */
export interface BuildResult {
  template: string;
  sizeBytes: number;
  /** The build, `sha256:<hex>`. Create from exactly this build with `${template}@${digest}`. */
  digest: string;
}

export interface TemplateInfo {
  name: string;
  sizeBytes: number;
  /** True when it has a ready warm snapshot at some shape: creates asking for that vCPU and memory size restore it instead of booting. */
  warm: boolean;
  /** Imported from Sandbox Kits: creates run their lifecycle. */
  kit: boolean;
  /** Sandboxes from it run systemd under the agent. */
  systemd: boolean;
  /** `linux`, `windows` or `macos`. */
  guestOs: string;
  /** The hypervisor every sandbox from this template runs under. */
  hypervisor: string;
  /**
   * The kernel its sandboxes boot. `null` for a template booted from firmware
   * or installed whole (Windows, macOS).
   */
  kernel: KernelInfo | null;
  /** The tag this row is for; `""` for a build no tag points at yet. */
  tag: string;
  /** The build, `sha256:<hex>`; `""` for one still building. */
  digest: string;
  /** `building`, `ready` or `failed`. */
  status: string;
}

/** Prints build logs the way a build tool would. */
export function defaultBuildLogger(
  write: (line: string) => void = (line) => process.stdout.write(line),
): (log: BuildLogEvent) => void {
  return (log) => {
    switch (log.type) {
      case "step":
        write(`\n→ ${log.command}\n`);
        break;
      case "stdout":
      case "stderr":
        write(log.data);
        break;
      case "done":
        write(`\n✓ built ${log.template} (${(log.sizeBytes / 1e6).toFixed(1)} MB) ${log.digest}\n`);
        break;
    }
  };
}

/**
 * Describes a guest image as a base plus a list of steps.
 *
 * Steps run in a real sandbox and the resulting filesystem becomes the image,
 * so anything a command can do is fair game: there is no separate build
 * language to learn.
 *
 * ```ts
 * const template = Template()
 *   .fromImage("alpine:3.20")
 *   .runCmd("apk add --no-cache python3 py3-pip")
 *   .pipInstall(["cowsay", "requests"]);
 *
 * await Template.build(template, "python-tools", {
 *   onBuildLogs: defaultBuildLogger(),
 * });
 * ```
 */
export class TemplateBuilder {
  private base = "";
  private image = "";
  private ipsw = "";
  private disk = "";
  private diskNode = "";
  private tpm = false;
  private display: DisplayResolution | undefined;
  private readonly steps: BuildStep[] = [];
  private registrySecrets: string[] = [];

  /**
   * Sets the burrow template to start from. A build needs a base: this,
   * {@link fromImage}, {@link fromIpsw} or {@link fromDisk}.
   */
  fromTemplate(name: string): this {
    this.base = name;
    this.image = "";
    this.ipsw = "";
    this.disk = "";
    this.registrySecrets = [];
    return this;
  }

  /**
   * Imports an installed Windows disk, made by `scripts/windows`, as a Cloud
   * Hypervisor template: `disk` is its file name in the imports directory
   * under `node`'s data directory. `tpm` gives each sandbox a TPM 2.0 of its
   * own, as Windows 11 expects. `display` gives each sandbox a display of
   * that resolution, with a keyboard and a tablet. The template takes no
   * steps, and its build is distributed to other nodes like any other.
   */
  fromDisk(
    disk: string,
    node: string,
    options: { tpm?: boolean; display?: DisplayResolution } = {},
  ): this {
    this.disk = disk;
    this.diskNode = node;
    this.tpm = options.tpm ?? false;
    this.display = options.display;
    this.image = "";
    this.ipsw = "";
    this.registrySecrets = [];
    return this;
  }

  /**
   * Installs macOS from a restore image on a Mac node: a path on that node,
   * or `"latest"`, which the node downloads from Apple and keeps. The
   * template runs under `vz` and takes no steps; build on it with
   * {@link fromTemplate} to add some.
   */
  fromIpsw(source: string): this {
    this.ipsw = source;
    this.image = "";
    this.registrySecrets = [];
    return this;
  }

  /**
   * Starts from an OCI image, e.g. `"python:3.12-slim"` or
   * `"ghcr.io/org/tool@sha256:..."`.
   *
   * Its layers become the root filesystem and burrow's agent is installed as
   * init, so the image's environment and working directory carry over but
   * nothing belonging to a container runtime (entrypoint, user, signal
   * handling) does.
   *
   * `registrySecret` names a secret holding credentials for the image's
   * registry, stored with {@link Burrow.setRegistrySecret} for the build's
   * lessee.
   */
  fromImage(reference: string, options: { registrySecret?: string } = {}): this {
    this.image = reference;
    this.ipsw = "";
    this.registrySecrets = options.registrySecret ? [options.registrySecret] : [];
    return this;
  }

  /** Runs a shell command. */
  /**
   * Gives each sandbox a display of that resolution, with a keyboard and a
   * tablet. A Linux template needs a kernel with virtio-gpu and virtio-input
   * built in, which the node picks when none is named. A build on a template with a display keeps it.
   */
  withDisplay(display: DisplayResolution): this {
    this.display = display;
    return this;
  }

  runCmd(...commands: string[]): this {
    for (const command of commands) {
      if (command.trim()) this.steps.push({ run: command });
    }
    return this;
  }

  /** Installs Python packages with pip. */
  pipInstall(packages: string[] | string): this {
    const list = toList(packages);
    return list.length ? this.runCmd(`pip install --no-cache-dir ${list.join(" ")}`) : this;
  }

  /** Installs Node packages globally, so they are on `PATH` for sandboxes. */
  npmInstall(packages: string[] | string): this {
    const list = toList(packages);
    return list.length ? this.runCmd(`npm install -g ${list.join(" ")}`) : this;
  }

  /** Installs system packages with apt. */
  aptInstall(packages: string[] | string): this {
    const list = toList(packages);
    if (!list.length) return this;
    return this.runCmd(
      `apt-get update && apt-get install -y --no-install-recommends ${list.join(" ")} && rm -rf /var/lib/apt/lists/*`,
    );
  }

  /** Installs system packages with apk (Alpine). */
  apkInstall(packages: string[] | string): this {
    const list = toList(packages);
    return list.length ? this.runCmd(`apk add --no-cache ${list.join(" ")}`) : this;
  }

  /** Writes a file into the image. */
  writeFile(path: string, contents: string): this {
    // Base64 so quotes, newlines and shell metacharacters survive the command.
    const encoded = Buffer.from(contents, "utf8").toString("base64");
    return this.runCmd(
      `mkdir -p "$(dirname ${quote(path)})" && echo ${quote(encoded)} | base64 -d > ${quote(path)}`,
    );
  }

  /** Creates a directory in the image. */
  mkdir(path: string): this {
    return this.runCmd(`mkdir -p ${quote(path)}`);
  }

  /** The steps this template will run, in order. */
  get plan(): ReadonlyArray<BuildStep> {
    return this.steps;
  }

  /** @internal The `BuildTemplateRequest` this builder describes. */
  toRequest(name: string, options: BuildOptions) {
    if (!this.base && !this.image && !this.ipsw && !this.disk) {
      throw new BurrowError(
        "a template build needs a base: call fromTemplate, fromImage, fromIpsw or fromDisk",
        "invalid_argument",
      );
    }
    return {
      name,
      // An OCI base takes the place of a template base; sending both would
      // leave the node to guess which was meant.
      from: this.image || this.ipsw || this.disk ? "" : this.base,
      fromImage: this.image,
      fromIpsw: this.ipsw,
      fromDisk: this.disk,
      nodeId: this.diskNode,
      isTpm: this.tpm,
      display: this.display,
      steps: this.steps,
      // Zero is the node's default for the guest being built.
      vcpus: options.vcpus ?? 0,
      memMib: options.memoryMib ?? 0,
      allowDomains: options.allowDomains ?? [],
      isSystemd: options.systemd ?? false,
      hypervisor: options.hypervisor ?? "",
      kernel: options.kernel ?? "",
      diskMib: options.diskMib ?? 0,
      lessee: options.lessee ?? "",
      nodeLabels: options.nodeLabels ?? {},
      registrySecrets: [...new Set([...this.registrySecrets, ...(options.registrySecrets ?? [])])],
    };
  }
}

/** @internal One `BuildLog` message as a {@link BuildLogEvent}. */
export function toBuildEvent(raw: any): BuildLogEvent | undefined {
  if (raw.step) return { type: "step", command: raw.step };
  if (raw.stdout?.length) {
    return { type: "stdout", data: Buffer.from(raw.stdout).toString("utf8") };
  }
  if (raw.stderr?.length) {
    return { type: "stderr", data: Buffer.from(raw.stderr).toString("utf8") };
  }
  if (raw.done) {
    return {
      type: "done",
      template: raw.done.template,
      sizeBytes: Number(raw.done.sizeBytes ?? 0),
      digest: raw.done.digest ?? "",
    };
  }
  return undefined;
}

/** @internal One `TemplateInfo` message. */
export function toTemplateInfo(raw: any): TemplateInfo {
  return {
    name: raw.name,
    sizeBytes: Number(raw.sizeBytes ?? 0),
    warm: Boolean(raw.isWarm),
    kit: Boolean(raw.isKit),
    systemd: Boolean(raw.isSystemd),
    guestOs: raw.guestOs ?? "",
    hypervisor: raw.hypervisor ?? "",
    kernel: toKernelInfo(raw.kernel),
    tag: raw.tag ?? "",
    digest: raw.digest ?? "",
    status: raw.status ?? "",
  };
}

function toList(packages: string[] | string): string[] {
  return (Array.isArray(packages) ? packages : [packages]).filter(Boolean);
}

function quote(value: string): string {
  return `'${value.replace(/'/g, `'\\''`)}'`;
}

interface TemplateFactory {
  (): TemplateBuilder;
  /**
   * Builds a template and publishes it under `name`. `timeoutMs` is the
   * build's deadline, 30 minutes by default.
   */
  build(
    template: TemplateBuilder,
    name: string,
    options?: BuildOptions & ConnectionOptions,
  ): Promise<BuildResult>;
  /** Lists the templates available across the fleet. */
  list(options?: TransportOptions & CallOptions): Promise<TemplateInfo[]>;
  /** Deletes a template. */
  delete(name: string, options?: TransportOptions & CallOptions): Promise<void>;
}

const factory = (() => new TemplateBuilder()) as TemplateFactory;

factory.build = (template, name, options = {}) =>
  withConnection(options, (burrow) => burrow.templates.build(template, name, options));

factory.list = (options = {}) =>
  withClient(options, (burrow) => burrow.templates.list(options));

factory.delete = (name, options = {}) =>
  withClient(options, (burrow) => burrow.templates.delete(name, options));

export const Template = factory;
