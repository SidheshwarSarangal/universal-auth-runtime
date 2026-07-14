import { AuthRuntimeError } from "./errors";
import type { ProviderAdapter } from "./types";

const providerPattern = /^[a-z][a-z0-9._:-]{0,127}$/;

export function normalizeProviderId(providerId: string): string {
  const normalized = providerId.trim().toLowerCase();
  if (!providerPattern.test(normalized)) {
    throw new AuthRuntimeError("INVALID_CONFIG", "Provider ID is invalid.");
  }
  return normalized;
}

export class ProviderRegistry {
  private readonly providers = new Map<string, ProviderAdapter>();

  register(adapter: ProviderAdapter): void {
    const id = normalizeProviderId(adapter.id);
    if (this.providers.has(id)) throw new AuthRuntimeError("INVALID_CONFIG", `Provider '${id}' already exists.`);
    if (!adapter.browser && !adapter.oauth && !adapter.api) {
      throw new AuthRuntimeError("INVALID_CONFIG", "Provider must support at least one method.");
    }
    this.providers.set(id, Object.freeze({ ...adapter, id }));
  }

  get(providerId: string): ProviderAdapter {
    const id = normalizeProviderId(providerId);
    const provider = this.providers.get(id);
    if (!provider) throw new AuthRuntimeError("PROVIDER_NOT_FOUND", `Provider '${id}' is not registered.`);
    return provider;
  }

  has(providerId: string): boolean {
    return this.providers.has(normalizeProviderId(providerId));
  }
}

