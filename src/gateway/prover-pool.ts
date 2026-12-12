import { ChildProcess, spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { ProofArtifactOptions, PrivaPurchaseAuthInputs, PrivaPurchaseAuthProofPayload, ZkAuthProofInputs, ZkAuthProofPayload } from '../sdk/types.js';

export type AuthenticateProverJob = {
  kind: 'authenticate';
  inputs: ZkAuthProofInputs;
  artifactOpts?: ProofArtifactOptions;
};

export type PrivaProverJob = {
  kind: 'priva';
  inputs: PrivaPurchaseAuthInputs;
  artifactOpts?: Pick<ProofArtifactOptions, 'artifactsDir'>;
};

export type ProverJob = AuthenticateProverJob | PrivaProverJob;

export interface ProverPoolOptions {
  maxWorkers: number;
  maxQueueDepth: number;
  jobTimeoutMs: number;
}

interface ResourceSample {
  kind: 'resources';
  rss: number;
  cpuMicros: number;
}

interface JobResult {
  jobId: number;
  ok: boolean;
  result?: ZkAuthProofPayload | PrivaPurchaseAuthProofPayload;
  error?: string;
}

export interface ProverExecutor {
  resources?(): { workers: number; reporting: number; rss: number; cpuSeconds: number; retired: number };
  run(job: AuthenticateProverJob): Promise<ZkAuthProofPayload>;
  run(job: PrivaProverJob): Promise<PrivaPurchaseAuthProofPayload>;
  close(): Promise<void>;
}

interface PendingJob {
  id: number;
  job: ProverJob;
  resolve: (value: ZkAuthProofPayload | PrivaPurchaseAuthProofPayload) => void;
  reject: (error: Error) => void;
  timer?: NodeJS.Timeout;
}

interface WorkerSlot {
  worker: ChildProcess;
  current?: PendingJob;
  usage?: ResourceSample & { receivedAt: number };
}

/**
 * Bounded child-process prover pool. Proof generation is deliberately kept out
 * of the HTTP event loop; queue admission and per-job timeouts are enforced at
 * both the gateway and worker boundary.
 */
export class ProverPool implements ProverExecutor {
  private readonly options: ProverPoolOptions;
  private readonly slots: WorkerSlot[] = [];
  private readonly queue: PendingJob[] = [];
  private retired = 0;
  private cpuMicros = 0;
  private nextJobId = 1;
  private closing?: Promise<void>;

  constructor(options: ProverPoolOptions) {
    if (!Number.isSafeInteger(options.maxWorkers) || options.maxWorkers < 1) throw new Error('maxWorkers must be a positive integer');
    if (!Number.isSafeInteger(options.maxQueueDepth) || options.maxQueueDepth < 0) throw new Error('maxQueueDepth must be a non-negative integer');
    if (!Number.isSafeInteger(options.jobTimeoutMs) || options.jobTimeoutMs < 1000) throw new Error('jobTimeoutMs must be an integer >= 1000');
    this.options = options;
  }

  resources() {
    let rss = 0;
    let reporting = 0;
    const now = performance.now();
    for (const { usage } of this.slots) {
      if (usage && now - usage.receivedAt <= 15_000) {
        reporting++;
        rss += usage.rss;
      }
    }
    return { workers: this.workerCount, reporting, rss, cpuSeconds: this.cpuMicros / 1e6, retired: this.retired };
  }

  get activeJobs(): number { return this.slots.filter((slot) => slot.current !== undefined).length; }
  get queuedJobs(): number { return this.queue.length; }
  get workerCount(): number { return this.slots.length; }

  run(job: AuthenticateProverJob): Promise<ZkAuthProofPayload>;
  run(job: PrivaProverJob): Promise<PrivaPurchaseAuthProofPayload>;
  run(job: ProverJob): Promise<ZkAuthProofPayload | PrivaPurchaseAuthProofPayload> {
    if (this.closing) return Promise.reject(new Error('prover pool is closed'));
    if (this.queue.length >= this.options.maxQueueDepth && this.slots.every((slot) => slot.current !== undefined) && this.slots.length >= this.options.maxWorkers) {
      return Promise.reject(new Error('prover busy; retry later'));
    }
    return new Promise((resolve, reject) => {
      this.queue.push({ id: this.nextJobId++, job, resolve, reject });
      this.dispatch();
    });
  }

  close(): Promise<void> {
    return this.closing ??= this.terminate();
  }

  private async terminate(): Promise<void> {
    const error = new Error('prover pool is closed');
    for (const pending of this.queue.splice(0)) pending.reject(error);
    await Promise.all(this.slots.splice(0).map(({ worker, current }) => {
      if (current) {
        clearTimeout(current.timer);
        current.reject(error);
      }
      return new Promise<void>((resolve) => {
        worker.ref(); // Keep shutdown alive until the child has been reaped.
        worker.once('close', () => resolve());
        worker.kill('SIGKILL');
      });
    }));
  }

  private dispatch(): void {
    if (this.closing) return;
    while (this.queue.length) {
      let slot = this.slots.find((candidate) => candidate.current === undefined);
      if (!slot && this.slots.length < this.options.maxWorkers) {
        slot = this.createSlot();
      }
      if (!slot) return;
      const pending = this.queue.shift()!;
      slot.current = pending;
      pending.timer = setTimeout(() => {
        if (slot.current === pending) this.retire(slot, 'proof generation timed out');
      }, this.options.jobTimeoutMs);
      try {
        slot.worker.send({ jobId: pending.id, ...pending.job }, (error) => {
          if (error && slot.current === pending) this.retire(slot, 'prover worker send failed');
        });
      } catch {
        clearTimeout(pending.timer);
        slot.current = undefined;
        pending.reject(new Error('prover worker serialization failed'));
      }
    }
  }

  private createSlot(): WorkerSlot {
    const workerPath = fileURLToPath(new URL('./prover-worker.js', import.meta.url));
    const slot: WorkerSlot = {
      worker: spawn(process.execPath, [workerPath], { stdio: ['ignore', 'ignore', 'ignore', 'ipc'] }),
    };
    slot.worker.unref();
    slot.worker.on('message', (message: ResourceSample | JobResult) => {
      if ('kind' in message) {
        if (message.kind !== 'resources' || !this.slots.includes(slot)) return;
        const previous = slot.usage?.cpuMicros ?? 0;
        if (!Number.isSafeInteger(message.cpuMicros) || message.cpuMicros < previous ||
            !Number.isSafeInteger(message.rss) || message.rss < 0) return;
        // Count CPU once per sample and retain the accumulated total across exits.
        this.cpuMicros += message.cpuMicros - previous;
        slot.usage = { ...message, receivedAt: performance.now() };
        return;
      }
      const pending = slot.current;
      if (!pending || pending.id !== message.jobId) return;
      if (pending.timer) clearTimeout(pending.timer);
      slot.current = undefined;
      if (message.ok && message.result) pending.resolve(message.result);
      else pending.reject(new Error(message.error || 'proof generation failed'));
      this.dispatch();
    });
    slot.worker.on('error', () => this.retire(slot, 'prover worker failed'));
    slot.worker.on('disconnect', () => this.retire(slot, 'prover worker disconnected'));
    slot.worker.on('exit', () => this.retire(slot, 'prover worker exited'));
    this.slots.push(slot);
    return slot;
  }

  private retire(slot: WorkerSlot, reason: string): void {
    const index = this.slots.indexOf(slot);
    if (index < 0) return; // disconnect, exit and send callbacks may race
    this.slots.splice(index, 1);
    this.retired++;
    if (slot.current) {
      clearTimeout(slot.current.timer);
      slot.current.reject(new Error(reason));
      slot.current = undefined;
    }
    if (slot.worker.exitCode === null && slot.worker.signalCode === null) {
      slot.worker.ref();
      slot.worker.kill('SIGKILL');
    }
    this.dispatch();
  }
}
