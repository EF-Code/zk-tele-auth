const bounds = [0.005, 0.01, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30, 60];

/** Fixed-size cumulative Prometheus histogram. No per-request samples retained. */
export class DurationHistogram {
  private readonly buckets = bounds.map(() => 0);
  private count = 0;
  private sum = 0;

  constructor(private readonly name: string) {}

  recordSince(start: number): void {
    const seconds = (performance.now() - start) / 1000;
    this.sum += seconds;
    this.count++;
    bounds.forEach((limit, i) => {
      if (seconds <= limit) this.buckets[i]++;
    });
  }

  lines(): string[] {
    return [
      `# TYPE ${this.name} histogram`,
      ...bounds.map((limit, i) => `${this.name}_bucket{le="${limit}"} ${this.buckets[i]}`),
      `${this.name}_bucket{le="+Inf"} ${this.count}`,
      `${this.name}_count ${this.count}`,
      `${this.name}_sum ${this.sum}`,
    ];
  }
}
