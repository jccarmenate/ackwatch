import { act, renderHook } from "@testing-library/react";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { invoke } from "@tauri-apps/api/core";
import { usePoll } from "./usePoll";

vi.mock("@tauri-apps/api/core", () => ({ invoke: vi.fn() }));

const advance = (ms: number) => act(() => vi.advanceTimersByTimeAsync(ms));
const exported = (rows: number) => ({ evt: "exported", rows });
const hide = (hidden: boolean) => {
  Object.defineProperty(document, "hidden", { configurable: true, value: hidden });
  document.dispatchEvent(new Event("visibilitychange"));
};

beforeEach(() => {
  vi.useFakeTimers();
  vi.mocked(invoke).mockReset();
});
afterEach(() => {
  hide(false);
  vi.useRealTimers();
});

const answerAfter = (ms: number) => {
  const pending = { now: 0, max: 0 };
  vi.mocked(invoke).mockImplementation(async () => {
    pending.max = Math.max(pending.max, ++pending.now);
    await new Promise((done) => setTimeout(done, ms));
    pending.now--;
    return [exported(1)];
  });
  return pending;
};

it("hace una petición cada vez, también al cambiar de pregunta", async () => {
  const pending = answerAfter(1_000);
  const hook = renderHook(({ path }) => usePoll({ cmd: "open_capture", path }), { initialProps: { path: "a" } });
  await advance(3_000);
  hook.rerender({ path: "b" });
  hook.rerender({ path: "c" });
  await advance(3_000);
  expect(pending.max).toBe(1);
  const asked = vi.mocked(invoke).mock.calls.map(([, args]) => (args as { cmd: { path: string } }).cmd.path);
  expect(asked).toContain("a");
  expect(asked).not.toContain("b");
  expect(asked).toContain("c");
});

it("repite cada 250 ms", async () => {
  answerAfter(0);
  renderHook(() => usePoll({ cmd: "monitor_status" }));
  await advance(1_010);
  expect(vi.mocked(invoke).mock.calls.length).toBe(5);
});

it("no pregunta con la ventana oculta y lo hace enseguida al volver", async () => {
  answerAfter(0);
  hide(true);
  renderHook(() => usePoll({ cmd: "monitor_status" }));
  await advance(2_000);
  expect(invoke).not.toHaveBeenCalled();
  hide(false);
  await advance(1);
  expect(invoke).toHaveBeenCalledTimes(1);
});

it("descarta la respuesta a una pregunta que ya cambió", async () => {
  const answers: ((events: unknown[]) => void)[] = [];
  vi.mocked(invoke).mockImplementation(() => new Promise((done) => answers.push(done)));
  const hook = renderHook(({ path }) => usePoll({ cmd: "open_capture", path }), { initialProps: { path: "a" } });
  await advance(1);
  hook.rerender({ path: "b" });
  answers[0]([exported(1)]);
  await advance(1);
  expect(hook.result.current.event).toBeUndefined();
  answers[1]([exported(2)]);
  await advance(1);
  expect(hook.result.current.event).toEqual(exported(2));
});

it("si el motor falla, conserva lo último y lo dice", async () => {
  vi.mocked(invoke).mockResolvedValueOnce([exported(1)]).mockRejectedValue(new Error("sin motor"));
  const hook = renderHook(() => usePoll({ cmd: "monitor_status" }));
  await advance(300);
  expect(hook.result.current).toEqual({ event: exported(1), failed: true });
});
