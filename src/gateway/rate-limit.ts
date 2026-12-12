/** One instance-wide bucket. Credits are measured in token-milliseconds. */
export class AdmissionBudget {
  private credit: number;
  private last: number;

  constructor(
    private readonly perMinute: number,
    private readonly burst: number,
    private readonly now = () => performance.now(),
  ) {
    for (const value of [perMinute, burst]) {
      if (!Number.isSafeInteger(value) || value < 1 || value > 1_000_000) {
        throw new Error('rate and burst must be integers in 1..1000000');
      }
    }
    this.credit = burst * 60_000;
    this.last = now();
  }

  /** Zero admits the request. Otherwise return whole seconds until a token is available. */
  take(): number {
    const current = this.now();
    this.credit = Math.min(this.burst * 60_000, this.credit + (current - this.last) * this.perMinute);
    this.last = current;
    if (this.credit < 60_000) return Math.ceil((60_000 - this.credit) / (1000 * this.perMinute));
    this.credit -= 60_000;
    return 0;
  }
}
