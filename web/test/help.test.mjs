import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";

const files = (dir) => readdirSync(dir, { withFileTypes: true }).flatMap((f) => (f.isDirectory() ? files(join(dir, f.name)) : /\.tsx?$/.test(f.name) ? [join(dir, f.name)] : []));

/** The address of a heading, as MkDocs makes it. */
const slug = (title) => title.toLowerCase().replace(/[^\w\s-]/g, "").trim().replace(/[-\s]+/g, "-");

const root = new URL("../..", import.meta.url).pathname;
const headings = (page) => readFileSync(join(root, "docs", `${page}.md`), "utf8").split("\n").filter((l) => /^##+ /.test(l)).map((l) => slug(l.replace(/^#+ /, "").replace(/\{.*\}$/, "").replaceAll("`", "")));

test("question marks lead to pages and headings of the documentation that exist", () => {
  const wrong = [];
  let n = 0;
  for (const file of files(join(root, "web/src")))
    for (const [, doc] of readFileSync(file, "utf8").matchAll(/\bdoc: "([^"]*)"/g)) {
      n++;
      const [page, part] = doc.split("#");
      try {
        if (part && !headings(page).includes(part)) wrong.push(`${file}: ${page}.md has no heading ${part}`);
      } catch {
        wrong.push(`${file}: there is no docs/${page}.md`);
      }
    }
  assert.ok(n > 50);
  assert.deepEqual(wrong, []);
});
