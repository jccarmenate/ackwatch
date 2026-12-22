import { cleanup, render, screen } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { invoke } from "@tauri-apps/api/core";
import App from "./App";

vi.mock("@tauri-apps/api/core", () => ({ invoke: vi.fn() }));
afterEach(cleanup);

it("muestra la versión del motor", async () => {
  vi.mocked(invoke).mockResolvedValue([{ evt: "welcome", protocol: 1, engine_version: "0.0.0" }]);
  render(<App />);
  await screen.findByText("Motor 0.0.0 · protocolo 1");
  expect(invoke).toHaveBeenCalledWith("engine_command", { cmd: { cmd: "hello", protocol: 1 } });
});

it("muestra el error del motor", async () => {
  vi.mocked(invoke).mockResolvedValue([
    { evt: "error", code: "protocol_mismatch", message: "protocolo 2, se esperaba 1" },
  ]);
  render(<App />);
  const alert = await screen.findByRole("alert");
  expect(alert.textContent).toBe("Error del motor: protocolo 2, se esperaba 1");
});

it.each([
  ["no responde", () => Promise.reject(new Error("sin motor"))],
  ["responde algo desconocido", () => Promise.resolve([{ evt: "nope" }])],
  ["no devuelve ningún evento", () => Promise.resolve([])],
])("avisa si el motor %s", async (_, answer) => {
  vi.mocked(invoke).mockImplementation(answer);
  render(<App />);
  const alert = await screen.findByRole("alert");
  expect(alert.textContent).toBe("No se pudo contactar con el motor");
});
