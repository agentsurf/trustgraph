// Print "name<TAB>hash" for each canonical JSON vector. Used by audit-lint --vectors.

import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { CanonicalError, canonicalize, parseJson } from "./canonical.ts";

interface Vector {
  name: string;
  input: string;
  canonical?: string;
  refused?: boolean;
}

const file = process.argv[2];
if (file === undefined) {
  console.error("usage: vectors.ts <vector-file>");
  process.exit(2);
}
const vectors = JSON.parse(readFileSync(file, "utf8")) as Vector[];
for (const v of vectors) {
  let form: string;
  try {
    form = canonicalize(parseJson(v.input));
  } catch (err) {
    if (!(err instanceof CanonicalError)) throw err;
    console.log(`${v.name}\tREFUSED`);
    continue;
  }
  if (!v.refused && form !== v.canonical) {
    console.log(`${v.name}\tWRONG-FORM`);
    continue;
  }
  console.log(`${v.name}\t${createHash("sha256").update(form, "utf8").digest("hex")}`);
}
