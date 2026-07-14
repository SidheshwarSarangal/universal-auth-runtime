import { AuthRuntimeError } from "./errors";

export class OperationCoordinator {
  private readonly active = new Map<string, Promise<unknown>>();

  async exclusive<T>(key: string, operation: () => Promise<T>, joinExisting = false): Promise<T> {
    const existing = this.active.get(key);
    if (existing) {
      if (joinExisting) return existing as Promise<T>;
      throw new AuthRuntimeError("OPERATION_BUSY", "An authentication operation is already active.", true);
    }
    const running = operation();
    this.active.set(key, running);
    try {
      return await running;
    } finally {
      if (this.active.get(key) === running) this.active.delete(key);
    }
  }

  isActive(key: string): boolean {
    return this.active.has(key);
  }
}

export class Semaphore {
  private active = 0;
  private readonly waiting: Array<() => void> = [];

  constructor(private readonly maximum: number) {}

  async use<T>(operation: () => Promise<T>, signal?: AbortSignal): Promise<T> {
    await this.acquire(signal);
    try {
      return await operation();
    } finally {
      this.release();
    }
  }

  private async acquire(signal?: AbortSignal): Promise<void> {
    if (signal?.aborted) throw new AuthRuntimeError("OPERATION_ABORTED", "Operation was cancelled.");
    if (this.active < this.maximum) {
      this.active += 1;
      return;
    }
    await new Promise<void>((resolve, reject) => {
      const enter = (): void => {
        signal?.removeEventListener("abort", abort);
        this.active += 1;
        resolve();
      };
      const abort = (): void => {
        const index = this.waiting.indexOf(enter);
        if (index >= 0) this.waiting.splice(index, 1);
        reject(new AuthRuntimeError("OPERATION_ABORTED", "Operation was cancelled."));
      };
      this.waiting.push(enter);
      signal?.addEventListener("abort", abort, { once: true });
    });
  }

  private release(): void {
    this.active -= 1;
    this.waiting.shift()?.();
  }
}

