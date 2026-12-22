import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { useState } from "react";
import { beforeEach, expect, it, vi } from "vitest";
import { invoke } from "@tauri-apps/api/core";
import { DataTable, type ColumnDef } from "./DataTable";
import type { PortRow, Query, Sort } from "./protocol";

vi.mock("@tauri-apps/api/core", () => ({ invoke: vi.fn() }));

const row = (port: number, state: PortRow["state"] = "normal"): PortRow => ({
  process: null, process_name: `p${port}`, proto: "tcp", address: "::", port, exposure: "local", state,
});
const columns: ColumnDef<PortRow>[] = [
  { id: "port", label: "port", width: 80, align: "end", cell: (r) => r.port },
  { id: "name", label: "process", width: 200, cell: (r) => <b>{r.process_name}</b> },
];

let all: PortRow[];
const asked: Query[] = [];
beforeEach(() => {
  all = Array.from({ length: 5_000 }, (_, i) => row(i));
  asked.length = 0;
  vi.mocked(invoke).mockImplementation(async (_, args) => {
    const query = (args as { cmd: Query }).cmd;
    asked.push(query);
    const rows = all.slice(query.offset, query.offset + query.limit);
    return [{ evt: "port_rows", total: all.length, offset: query.offset, rows }];
  });
});

function Table({ onOpen }: { onOpen?: (row: PortRow) => void }) {
  const [sort, setSort] = useState<Sort | null>(null);
  return (
    <DataTable view="ports" columns={columns} filter="" sort={sort} onSort={setSort}
      rowKey={(r) => String(r.port)} onOpen={onOpen} />
  );
}

const rowOf = (port: number) => screen.getByText(`p${port}`).closest<HTMLElement>("[role=row]")!;
const selected = () => document.querySelector("[role=row][aria-selected=true]");

it("solo pinta lo visible", async () => {
  render(<Table />);
  await screen.findByText("p0");
  expect(screen.getAllByRole("row").length).toBeLessThan(80);
  expect(screen.getByRole("grid").getAttribute("aria-rowcount")).toBe("5001");
  expect(rowOf(0).getAttribute("aria-rowindex")).toBe("2");
});

it("al desplazarse pide lo que toca", async () => {
  render(<Table />);
  await screen.findByText("p0");
  fireEvent.scroll(screen.getByRole("grid"), { target: { scrollTop: 24 * 3_000 } });
  await screen.findByText("p3000");
  expect(screen.queryByText("p0")).toBeNull();
});

it("la selección sigue a la fila aunque cambie de sitio", async () => {
  render(<Table />);
  await screen.findByText("p3");
  fireEvent.click(rowOf(3));
  all = [row(3), ...all.filter((r) => r.port !== 3)];
  await waitFor(() => expect(rowOf(3).getAttribute("aria-rowindex")).toBe("2"));
  expect(selected()).toBe(rowOf(3));
  fireEvent.keyDown(screen.getByRole("grid"), { key: "ArrowDown" });
  expect(selected()).toBe(rowOf(0));
});

it("tres pulsaciones: descendente, ascendente y sin orden", async () => {
  render(<Table />);
  await screen.findByText("p0");
  const header = screen.getByRole("columnheader", { name: "Puerto" });
  const press = async (sort: Sort | null, aria: string | null) => {
    fireEvent.click(header.querySelector("button")!);
    expect(header.getAttribute("aria-sort")).toBe(aria);
    await waitFor(() => expect(asked[asked.length - 1].sort).toEqual(sort));
  };
  await press({ column: "port", desc: true }, "descending");
  await press({ column: "port", desc: false }, "ascending");
  await press(null, null);
});

it("se maneja con el teclado", async () => {
  const onOpen = vi.fn();
  render(<Table onOpen={onOpen} />);
  await screen.findByText("p0");
  const grid = screen.getByRole("grid");
  const press = (key: string) => fireEvent.keyDown(grid, { key });
  press("ArrowDown");
  expect(selected()).toBe(rowOf(0));
  press("PageDown");
  press("ArrowUp");
  press("Enter");
  expect(onOpen).toHaveBeenCalledWith(all[21]);
  // El final está fuera de lo cargado: se selecciona cuando llega.
  press("End");
  expect(grid.scrollTop).toBeGreaterThan(24 * 4_900);
  fireEvent.scroll(grid);
  await screen.findByText("p4999");
  await waitFor(() => expect(selected()).toBe(rowOf(4_999)));
  expect(grid.getAttribute("aria-activedescendant")).toBe(rowOf(4_999).id);
});

it("copia las filas seleccionadas", async () => {
  render(<Table />);
  await screen.findByText("p2");
  fireEvent.click(rowOf(1));
  fireEvent.click(rowOf(2), { ctrlKey: true });
  const setData = vi.fn();
  fireEvent.copy(screen.getByRole("grid"), { clipboardData: { setData } });
  expect(setData).toHaveBeenCalledWith("text/plain", "1\tp1\n2\tp2");
});

it("lo nuevo y lo cerrado también se dicen con texto", async () => {
  all = [row(1, "new"), row(2, "closed")];
  render(<Table />);
  await screen.findByText("p1");
  expect(rowOf(1).textContent).toContain("nuevo");
  expect(rowOf(2).textContent).toContain("cerrado");
});

it("sin resultados lo dice", async () => {
  all = [];
  render(<Table />);
  await screen.findByText("No hay nada que mostrar");
});
