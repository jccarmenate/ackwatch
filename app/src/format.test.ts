import { expect, it } from "vitest";
import { age, bytes, rate } from "./format";
import { setLang } from "./i18n";

it("velocidades", () => {
  expect([null, 0, 512, 1536, 12_900_000, 220_000_000].map(rate)).toEqual([
    "—", "0", "512 B/s", "1,5 KB/s", "12,3 MB/s", "210 MB/s",
  ]);
  setLang("en");
  expect(rate(1536)).toBe("1.5 KB/s");
});

it("volúmenes", () => {
  expect([null, 0, 1536, 5 * 1024 ** 4].map(bytes)).toEqual(["—", "0", "1,5 KB", "5 TB"]);
});

it("antigüedad", () => {
  const second = 1_000, minute = 60 * second, hour = 60 * minute;
  expect([0, 12 * second, 3 * minute, 2 * hour, 99 * hour].map((ms) => age(1_000, 1_000 + ms))).toEqual([
    "0 s", "12 s", "3 min", "2 h", "4 d",
  ]);
  // El reloj de la ventana puede ir un poco por detrás del del motor.
  expect(age(2_000, 1_000)).toBe("0 s");
});
