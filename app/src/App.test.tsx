import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { expect, it, vi } from "vitest";
import { invoke } from "@tauri-apps/api/core";
import App from "./App";
import { basic, fakeEngine } from "./fake-engine";
import type { Command, Query } from "./protocol";

vi.mock("@tauri-apps/api/core", () => ({ invoke: vi.fn() }));

const tab = (name: RegExp) => within(screen.getByRole("navigation")).getByRole("button", { name });
const queries = (asked: Command[]) => asked.filter((cmd): cmd is { cmd: "query" } & Query => cmd.cmd === "query");
const cells = async (text: string) => {
  const row = (await screen.findByText(text)).closest<HTMLElement>("[role=row]")!;
  return within(row).getAllByRole("gridcell").map((cell) => cell.textContent);
};
const age = expect.stringMatching(/^\d+ d$/);

it("procesos", async () => {
  fakeEngine();
  render(<App />);
  expect(await cells("chrome.exe")).toEqual([
    "chrome.exe", "4242", "1,5 KB/s", "200 B/s", "", "1 MB", "2 KB", "12", "1", "Válida, Google LLC", "PC\\juan",
  ]);
  expect(await cells("System")).toEqual(["Systemnuevo", "4", "—", "—", "", "—", "—", "0", "6", "—", "—"]);
});

it("conexiones", async () => {
  fakeEngine();
  render(<App />);
  await screen.findByRole("navigation");
  fireEvent.click(tab(/Conexiones/));
  expect(await cells("93.184.216.34:443")).toEqual([
    "chrome.exe", "TCP", "10.8.0.2:50000VPN", "93.184.216.34:443", "ESTABLISHED", "1 MB", "2 KB", "23 ms", "1", age,
  ]);
  expect(await cells("[::1]:53")).toEqual([
    "—cerrado", "UDP", "[::1]:5353Local", "[::1]:53", "—", "—", "—", "—", "—", age,
  ]);
});

it("puertos", async () => {
  fakeEngine();
  render(<App />);
  await screen.findByRole("navigation");
  fireEvent.click(tab(/Puertos/));
  expect(await cells("445")).toEqual(["445", "TCP", "0.0.0.0", "Red", "System", "4"]);
  expect(await cells("1900")).toEqual(["1900nuevo", "UDP", "::1", "Solo este equipo", "—", "—"]);
});

it("enseña el total, los recuentos y la VPN; los eventos perdidos, solo si los hay", async () => {
  fakeEngine();
  render(<App />);
  expect((await screen.findByLabelText("Bajada total")).textContent).toBe("1,5 KB/s");
  expect(screen.getByLabelText("Subida total").textContent).toBe("0");
  expect(tab(/Procesos/).textContent).toBe("Procesos312");
  expect(screen.getByText("Vigilancia completa")).toBeTruthy();
  expect(screen.getByText("VPN activa")).toBeTruthy();
  expect(screen.queryByText(/eventos perdidos/)).toBeNull();
});

it("en modo básico avisa en Procesos y Conexiones, pero no en Puertos", async () => {
  fakeEngine({ monitor_status: basic("not_elevated") });
  render(<App />);
  const notice = /Sin permisos de administrador/;
  await screen.findByText(notice);
  fireEvent.click(tab(/Conexiones/));
  screen.getByText(notice);
  fireEvent.click(tab(/Puertos/));
  expect(screen.queryByText(notice)).toBeNull();
  expect(screen.getByLabelText("Bajada total").textContent).toBe("—");
});

it("busca al dejar de escribir y conserva la búsqueda al cambiar de pestaña", async () => {
  const asked = fakeEngine();
  render(<App />);
  await screen.findByText("chrome.exe");
  const search = screen.getByRole("searchbox");
  fireEvent.keyDown(window, { key: "f", ctrlKey: true });
  expect(document.activeElement).toBe(search);
  fireEvent.change(search, { target: { value: "c" } });
  fireEvent.change(search, { target: { value: "chrome" } });
  await waitFor(() => expect(queries(asked).some((query) => query.filter === "chrome")).toBe(true));
  expect(queries(asked).some((query) => query.filter === "c")).toBe(false);
  fireEvent.click(tab(/Puertos/));
  await waitFor(() => {
    const last = queries(asked)[queries(asked).length - 1];
    expect([last.view, last.filter]).toEqual(["ports", "chrome"]);
  });
});

it("cambia de idioma y de tema", async () => {
  fakeEngine();
  render(<App />);
  await screen.findByText("chrome.exe");
  fireEvent.change(screen.getByLabelText("Tema"), { target: { value: "dark" } });
  expect(document.documentElement.style.colorScheme).toBe("dark");
  expect(localStorage.getItem("theme")).toBe("dark");
  fireEvent.change(screen.getByLabelText("Idioma"), { target: { value: "en" } });
  expect(tab(/Processes/)).toBeTruthy();
  expect((await cells("chrome.exe"))[2]).toBe("1.5 KB/s");
});

it("avisa si la ventana y el motor no son de la misma versión", async () => {
  fakeEngine({ welcome: { evt: "error", code: "protocol_mismatch", message: "x" } });
  render(<App />);
  expect((await screen.findByRole("alert")).textContent).toMatch(/versiones distintas/);
});

it.each([
  ["no responde", () => Promise.reject(new Error("sin motor"))],
  ["responde algo desconocido", () => Promise.resolve([{ evt: "nope" }])],
  ["no devuelve ningún evento", () => Promise.resolve([])],
])("avisa si el motor %s", async (_, answer) => {
  vi.mocked(invoke).mockImplementation(answer);
  render(<App />);
  expect((await screen.findByRole("alert")).textContent).toMatch(/no responde/);
});

it("Entrar sobre una conexión abre su proceso y Escape lo cierra", async () => {
  fakeEngine();
  render(<App />);
  await screen.findByRole("navigation");
  fireEvent.click(tab(/Conexiones/));
  const row = await screen.findByText("93.184.216.34:443");
  screen.getByRole("grid").focus();
  fireEvent.doubleClick(row);
  const panel = await screen.findByRole("complementary", { name: "Detalle de chrome.exe" });
  expect(document.activeElement).toBe(panel);
  fireEvent.keyDown(panel, { key: "Escape" });
  expect(screen.queryByRole("complementary")).toBeNull();
  expect(document.activeElement).toBe(screen.getByRole("grid"));
});

it("exporta lo buscado y ordenado, y dice cuántas filas", async () => {
  const asked = fakeEngine({}, { pick_csv_path: ["C:\\p.csv", ";"] });
  render(<App />);
  await screen.findByText("chrome.exe");
  fireEvent.click(screen.getByRole("button", { name: "PID" }));
  fireEvent.change(screen.getByRole("searchbox"), { target: { value: "chrome" } });
  await waitFor(() => expect(queries(asked).some((query) => query.filter === "chrome")).toBe(true));
  fireEvent.click(screen.getByRole("button", { name: "Exportar a CSV" }));
  await screen.findByText("600 filas exportadas");
  expect(asked.find((cmd) => cmd.cmd === "export_csv")).toEqual({
    cmd: "export_csv", path: "C:\\p.csv", separator: ";",
    query: { view: "processes", filter: "chrome", sort: { column: "pid", desc: true }, process: null, offset: 0, limit: 0 },
  });
});

it("no exporta si se cancela, y avisa si no se puede guardar", async () => {
  let asked = fakeEngine({}, { pick_csv_path: null });
  render(<App />);
  const button = await screen.findByRole("button", { name: "Exportar a CSV" });
  fireEvent.click(button);
  await waitFor(() => expect(invoke).toHaveBeenCalledWith("pick_csv_path", { suggested: "vigia-procesos.csv" }));
  await new Promise((done) => setTimeout(done, 50));
  expect(asked.some((cmd) => cmd.cmd === "export_csv")).toBe(false);
  asked = fakeEngine({ exported: { evt: "error", code: "io", message: "x" } }, { pick_csv_path: ["Z:\\p.csv", ";"] });
  fireEvent.click(button);
  await screen.findByText(/No se pudo guardar/);
});

it.each([
  ["not_elevated", true],
  ["already_running", false],
  ["etw_failed", false],
] as const)("con %s, el botón de administrador sale: %s", async (reason, offered) => {
  fakeEngine({ monitor_status: basic(reason) });
  render(<App />);
  await screen.findByText(/administrador para|administrador no|otra ventana de Vigía|no ha permitido/);
  const button = screen.queryByRole("button", { name: "Reiniciar como administrador" });
  expect(button !== null).toBe(offered);
  if (button) {
    fireEvent.click(button);
    expect(invoke).toHaveBeenCalledWith("relaunch_elevated");
  }
});
