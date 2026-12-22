import { Channel, invoke } from "@tauri-apps/api/core";

export type Row = {
  no: number; ts_us: number; src: string; dst: string; proto: string;
  len: number; pid: number; proc: string; info: string;
};

export interface Source {
  get(index: number): Row | undefined;
  /** Pide lo que falte entre dos filas. */
  need(from: number, to: number, total: number): void;
  start(onTotal: (total: number) => void): void;
}

const PAGE = 200;
const MAX_PAGES = 20;

/** Las filas viven en Rust; aquí solo hay una caché de páginas. */
export class WindowSource implements Source {
  latencies: number[] = [];
  private pages = new Map<number, Row[]>();
  private wanted: number[] = [];
  private loading = false;
  constructor(private onLoad: () => void) {}

  get(index: number) {
    return this.pages.get(Math.floor(index / PAGE))?.[index % PAGE];
  }

  need(from: number, to: number, total: number) {
    this.wanted = [];
    for (let page = Math.floor(from / PAGE); page * PAGE < to; page++) {
      // Una página del final puede haberse pedido a medio llenar.
      const complete = Math.min(PAGE, total - page * PAGE);
      if ((this.pages.get(page)?.length ?? 0) < complete) this.wanted.push(page);
    }
    void this.pump();
  }

  /** Una petición cada vez: al desplazarse rápido, lo que ya no se ve no se pide. */
  private async pump() {
    if (this.loading) return;
    this.loading = true;
    for (let page; (page = this.wanted.shift()) !== undefined; ) {
      await this.load(page);
      this.onLoad();
    }
    this.loading = false;
  }

  private async load(page: number) {
    const start = performance.now();
    const rows = await invoke<Row[]>("get_rows", { start: page * PAGE, count: PAGE });
    this.latencies.push(performance.now() - start);
    this.pages.delete(page);
    this.pages.set(page, rows);
    if (this.pages.size > MAX_PAGES) this.pages.delete(this.pages.keys().next().value!);
  }

  start(onTotal: (total: number) => void) {
    const channel = new Channel<number>();
    // Se carga el final antes de anunciarlo: así "seguir la cola" no parpadea.
    channel.onmessage = async (total) => {
      const last = Math.floor((total - 1) / PAGE);
      await Promise.all([this.load(Math.max(0, last - 1)), this.load(last)]);
      onTotal(total);
    };
    void invoke("start_feed", { onTotal: channel });
  }
}

/** Todas las filas viajan a la interfaz y se quedan en ella. */
export class PushSource implements Source {
  latencies: number[] = [];
  private rows: Row[] = [];
  get(index: number) { return this.rows[index]; }
  need() {}
  start(onTotal: (total: number) => void) {
    const channel = new Channel<Row[]>();
    channel.onmessage = (batch) => {
      for (const row of batch) this.rows.push(row);
      onTotal(this.rows.length);
    };
    void invoke("start_push", { onBatch: channel });
  }
}
