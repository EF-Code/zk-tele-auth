import { ZkAuthProofGenerator } from '../sdk/proof-generator.js';
import { PrivaPurchaseAuthProofGenerator } from '../sdk/priva-purchase.js';
import type { PrivaPurchaseAuthProofPayload, ZkAuthProofPayload } from '../sdk/types.js';
import type { ProverJob } from './prover-pool.js';

type Job = ProverJob & { jobId: number };

// Separate IPC messages let idle workers and long-running jobs report usage
// without attaching telemetry to proof payloads or blocking the HTTP handler.
function reportResources(): void {
  if (!process.connected) return;
  const { user, system } = process.cpuUsage();
  process.send?.({ kind: 'resources', rss: process.memoryUsage.rss(), cpuMicros: user + system });
}

reportResources();
setInterval(reportResources, 5000).unref();

process.on('message', async (job: Job) => {
  try {
    const result: ZkAuthProofPayload | PrivaPurchaseAuthProofPayload = job.kind === 'authenticate'
      ? await ZkAuthProofGenerator.generateProof(job.inputs, job.artifactOpts)
      : await PrivaPurchaseAuthProofGenerator.generateProof(job.inputs, job.artifactOpts);
    reportResources();
    process.send?.({ jobId: job.jobId, ok: true, result });
  } catch (error) {
    // Error messages are intentionally generic at the process boundary. The
    // gateway owns the client-facing error policy and never forwards secrets.
    process.send?.({
      jobId: job.jobId,
      ok: false,
      error: error instanceof Error ? error.message : 'proof generation failed',
    });
  }
});
