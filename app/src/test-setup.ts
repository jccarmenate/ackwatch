import { cleanup } from "@testing-library/react";
import { afterEach, beforeEach } from "vitest";

// Node trae su propio localStorage, vacío, que tapa al de jsdom.
const stored = new Map<string, string>();
Object.defineProperty(globalThis, "localStorage", {
  value: {
    getItem: (key: string) => stored.get(key) ?? null,
    setItem: (key: string, value: string) => stored.set(key, value),
  },
});
const { setLang } = await import("./i18n");

// jsdom no maqueta: todo mide 600 px de alto.
Object.defineProperty(HTMLElement.prototype, "clientHeight", { configurable: true, value: 600 });
globalThis.ResizeObserver = class {
  constructor(private readonly changed: ResizeObserverCallback) {}
  observe() {
    this.changed([], this);
  }
  unobserve() {}
  disconnect() {}
};

beforeEach(() => setLang("es"));
afterEach(cleanup);
