import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { expect, it, vi } from "vitest";
import { canonical, fakeEngine } from "../fake-engine";
import type { Command, Query } from "../protocol";
import { ProcessDetail } from "./ProcessDetail";

vi.mock("@tauri-apps/api/core", () => ({ invoke: vi.fn() }));

const key = { pid: 4242, started_ms: 1766360000000 };
const show = () => render(<ProcessDetail process={key} onClose={vi.fn()} />);
const queries = (asked: Command[]) => asked.filter((cmd): cmd is { cmd: "query" } & Query => cmd.cmd === "query");

it("enseña quién es y pide solo sus conexiones y sus puertos", async () => {
  const asked = fakeEngine();
  show();
  await screen.findByRole("heading", { name: /chrome\.exe/ });
  expect(asked).toContainEqual({ cmd: "process_detail", process: key });
  screen.getByText("Cliente DNS");
  screen.getByText("512 B"); // tráfico dentro del equipo
  await waitFor(() => expect(queries(asked)[0]).toMatchObject({ view: "connections", process: key }));
  fireEvent.click(screen.getByRole("button", { name: "Puertos" }));
  await waitFor(() => expect(queries(asked)[queries(asked).length - 1]).toMatchObject({ view: "ports", process: key }));
});

it("la línea de comandos está plegada", async () => {
  fakeEngine();
  show();
  const command = await screen.findByText("chrome.exe --type=renderer");
  expect(command.closest("details")!.open).toBe(false);
});

it("si el proceso desaparece, lo dice y conserva lo último", async () => {
  const running = canonical("process_detail");
  const answers = { process_detail: { ...running, process: { ...running.process, state: "normal" as const } } };
  fakeEngine(answers);
  show();
  await screen.findByRole("heading", { name: /chrome\.exe/ });
  expect(screen.queryByText("Terminado")).toBeNull();
  fakeEngine({ process_detail: { evt: "error", code: "not_found", message: "x" } });
  await screen.findByText("Terminado");
  screen.getByText("Cliente DNS");
});

it("la gráfica dice los valores del instante señalado", async () => {
  fakeEngine({ process_detail: { ...canonical("process_detail"), down: [1536, 0], up: [0, 512] } });
  show();
  const chart = await screen.findByRole("group", { name: /Máximo: 1,5 KB\/s/ });
  expect(chart.textContent).toContain("ahora");
  fireEvent.keyDown(chart, { key: "ArrowLeft" });
  expect(chart.textContent).toContain("hace 1 s");
  expect(chart.textContent).toContain("1,5 KB/s");
  fireEvent.keyDown(chart, { key: "ArrowRight" });
  expect(chart.textContent).toContain("512 B/s");
});

it("sin medir no hay gráfica: un cero sería mentira", async () => {
  const measured = canonical("process_detail");
  const process = { ...measured.process, down_bytes: null, up_bytes: null, down_rate: null, up_rate: null };
  fakeEngine({ process_detail: { ...measured, process, down: [0, 0], up: [0, 0] } });
  show();
  await screen.findByRole("heading", { name: /chrome\.exe/ });
  expect(screen.queryByRole("group", { name: /Máximo/ })).toBeNull();
});

it("sin tráfico, el máximo es cero", async () => {
  fakeEngine({ process_detail: { ...canonical("process_detail"), down: [0, 0], up: [0, 0] } });
  show();
  const chart = await screen.findByRole("group", { name: /Máximo/ });
  expect(chart.textContent).not.toContain("1 B/s");
});
