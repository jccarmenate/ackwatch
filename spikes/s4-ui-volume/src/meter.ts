/** Mide cada fotograma entre `start` y `stop`. */
export class Meter {
  /** La última fila pintada incluía alguna sin datos. */
  blank = false;
  private times: number[] = [];
  private blanks = 0;
  private last = 0;
  private running = false;

  start() {
    this.times = [];
    this.blanks = 0;
    this.last = 0;
    this.running = true;
    const tick = (now: number) => {
      if (!this.running) return;
      if (this.last) {
        this.times.push(now - this.last);
        if (this.blank) this.blanks++;
      }
      this.last = now;
      requestAnimationFrame(tick);
    };
    requestAnimationFrame(tick);
  }

  stop() {
    this.running = false;
    const fast = this.times.filter((t) => t <= 20).length;
    return {
      frames: this.times.length,
      pct_frames_le_20ms: round((fast * 100) / this.times.length),
      p50_frame_ms: percentile(this.times, 50),
      p99_frame_ms: percentile(this.times, 99),
      max_frame_ms: percentile(this.times, 100),
      blank_row_frames: this.blanks,
    };
  }
}

const round = (n: number) => Math.round(n * 100) / 100;

export function percentile(values: number[], p: number) {
  const sorted = [...values].sort((a, b) => a - b);
  return round(sorted[Math.floor(((sorted.length - 1) * p) / 100)] ?? 0);
}
