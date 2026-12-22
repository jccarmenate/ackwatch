import { expect, it } from "vitest";
import fixture from "../../crates/vigia-protocol/tests/fixtures/messages.json";
import { isEvent, PROTOCOL_VERSION } from "./protocol";

it("acepta todos los eventos canónicos", () => {
  expect(fixture.events.length).toBeGreaterThan(0);
  for (const event of fixture.events) expect(isEvent(event)).toBe(true);
});

it("rechaza lo que no es un evento", () => {
  for (const other of [
    { evt: "nope" },
    { evt: "welcome", protocol: 1 },
    { evt: "capture_summary", packets: 1, bytes: 1, first_ts_us: "1", last_ts_us: null },
    { evt: "error", code: "nope", message: "" },
    null,
    "welcome",
  ]) {
    expect(isEvent(other)).toBe(false);
  }
});

it("la versión coincide con la de Rust", () => {
  expect(PROTOCOL_VERSION).toBe(fixture.commands[0].protocol);
});

it("rechaza filas que no son una lista y niveles desconocidos", () => {
  expect(isEvent({ evt: "process_rows", total: 1, offset: 0, rows: {} })).toBe(false);
  const status = fixture.events.find((e) => e.evt === "monitor_status");
  expect(isEvent({ ...status, level: "total" })).toBe(false);
});
