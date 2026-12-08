import type { SettingsStore, UserSettings } from "../session/session";
import type { NativeBridgeBackend, PairOptions } from "./native-bridge";
import { BackendError, type StandaloneBackend } from "./standalone";
import type {
  BackendMode,
  BackendStatus,
  ItemSelection,
  LoginSecret,
  MatchSummary,
  TotpCode,
  VaultBackend,
} from "./types";

export interface BackendManagerOptions {
  standalone: StandaloneBackend;
  nativeBridge: NativeBridgeBackend;
  settingsStore: SettingsStore;
}

export class BackendManager {
  readonly standalone: StandaloneBackend;
  readonly nativeBridge: NativeBridgeBackend;
  private readonly settingsStore: SettingsStore;

  constructor(options: BackendManagerOptions) {
    this.standalone = options.standalone;
    this.nativeBridge = options.nativeBridge;
    this.settingsStore = options.settingsStore;
  }

  async getMode(): Promise<BackendMode> {
    const settings = await this.settingsStore.load();
    return settings.backendMode;
  }

  async getActiveBackend(): Promise<VaultBackend> {
    const mode = await this.getMode();
    return mode === "native-bridge" ? this.nativeBridge : this.standalone;
  }

  async requireStandalone(): Promise<StandaloneBackend> {
    const mode = await this.getMode();
    if (mode !== "standalone") {
      throw new BackendError("INVALID_INPUT", "Operation is only available in Standalone mode.");
    }
    return this.standalone;
  }

  async setMode(mode: BackendMode): Promise<BackendStatus> {
    const current = await this.settingsStore.load();
    if (current.backendMode !== mode) {
      if (mode === "native-bridge") {
        await this.standalone.lock();
      } else {
        this.nativeBridge.disconnect();
      }
      await this.settingsStore.update({ backendMode: mode });
    }
    const active = mode === "native-bridge" ? this.nativeBridge : this.standalone;
    return active.getStatus();
  }

  async getSettings(): Promise<UserSettings> {
    return this.settingsStore.load();
  }

  async updateSettings(patch: Partial<UserSettings>): Promise<UserSettings> {
    const current = await this.settingsStore.load();
    if (patch.backendMode !== undefined && patch.backendMode !== current.backendMode) {
      if (patch.backendMode === "native-bridge") {
        await this.standalone.lock();
      } else {
        this.nativeBridge.disconnect();
      }
    }
    return this.standalone.updateSettings(patch);
  }

  async getStatus(): Promise<BackendStatus> {
    const active = await this.getActiveBackend();
    return active.getStatus();
  }

  async requestUnlock(input?: { masterPassword?: string }): Promise<BackendStatus> {
    const active = await this.getActiveBackend();
    return active.requestUnlock(input);
  }

  async listMatches(url: string): Promise<MatchSummary[]> {
    const active = await this.getActiveBackend();
    return active.listMatches(url);
  }

  async getLoginSecret(selection: ItemSelection): Promise<LoginSecret> {
    const active = await this.getActiveBackend();
    return active.getLoginSecret(selection);
  }

  async getTotp(selection: ItemSelection): Promise<TotpCode> {
    const active = await this.getActiveBackend();
    return active.getTotp(selection);
  }

  async pairBridge(options?: PairOptions): Promise<BackendStatus> {
    return this.nativeBridge.pair(options);
  }

  async unpairBridge(): Promise<BackendStatus> {
    return this.nativeBridge.unpair();
  }
}
