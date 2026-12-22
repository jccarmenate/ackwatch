import { expect, it } from "vitest";
import { setLang, t, texts } from "./i18n";

const variables = (text: string) => [...text.matchAll(/\{\w+\}/g)].map(String).sort();

it("los dos idiomas tienen los mismos textos con las mismas variables", () => {
  const { es, en } = texts;
  expect(Object.keys(en).sort()).toEqual(Object.keys(es).sort());
  for (const key of Object.keys(es) as (keyof typeof es)[]) {
    expect(variables(en[key]), key).toEqual(variables(es[key]));
  }
});

it("rellena las variables y recuerda el idioma elegido", () => {
  expect(t("exported", { rows: 600 })).toBe("600 filas exportadas");
  setLang("en");
  expect(t("exported", { rows: 600 })).toBe("600 rows exported");
  expect(localStorage.getItem("lang")).toBe("en");
  expect(document.documentElement.lang).toBe("en");
});
