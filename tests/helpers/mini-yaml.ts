/**
 * A strict parser for the small YAML subset used by action.yml and the README
 * workflow, so the tests need no YAML dependency. Block maps and lists, plain
 * and double-quoted scalars, `|` blocks, `[a, b]` and comments. Scalars stay
 * strings. Anything else throws, so an unsupported construct fails the test
 * instead of being misread.
 */
export type YamlValue = string | YamlValue[] | YamlMap;
export interface YamlMap {
  [key: string]: YamlValue;
}

const KEY = /^([\w-]+):(?: +(.*))?$/;

export function parseYaml(text: string): YamlValue {
  const lines = text.split("\n");
  let pos = 0;

  const fail = (message: string): never => {
    throw new Error(`mini-yaml: line ${pos + 1}: ${message}`);
  };
  const indentOf = (line: string) => line.length - line.trimStart().length;
  const skipBlank = () => {
    while (pos < lines.length && /^\s*(#.*)?$/.test(lines[pos]!)) pos++;
  };

  function scalar(raw: string): YamlValue {
    if (raw.startsWith('"')) {
      const m = /^"([^"\\]*)"(?: +#.*)?$/.exec(raw);
      return m ? m[1]! : fail("unsupported quoted scalar");
    }
    const value = raw.replace(/ +#.*$/, "").trimEnd();
    if (value.startsWith("[")) {
      if (!/^\[[\w.\/, -]*\]$/.test(value)) fail("unsupported flow list");
      return value.slice(1, -1).split(",").map((s) => s.trim()).filter(Boolean);
    }
    if (/^[&*!|>{}%@`'?,\]]/.test(value) || /:( |$)/.test(value)) fail(`unsupported scalar ${value}`);
    return value;
  }

  function literal(parent: number): string {
    const out: string[] = [];
    let indent = -1;
    for (; pos < lines.length; pos++) {
      const line = lines[pos]!;
      if (line.trim() === "") {
        out.push("");
        continue;
      }
      if (indent < 0) indent = indentOf(line);
      if (indentOf(line) <= parent) break;
      if (indentOf(line) < indent) fail("bad indentation in block scalar");
      out.push(line.slice(indent));
    }
    return `${out.join("\n").trimEnd()}\n`;
  }

  function block(indent: number): YamlValue {
    const isList = lines[pos]!.slice(indent).startsWith("- ");
    const items: YamlValue[] = [];
    const entries: YamlMap = {};
    for (skipBlank(); pos < lines.length; skipBlank()) {
      const line = lines[pos]!;
      if (line.includes("\t")) fail("tab");
      if (indentOf(line) < indent) break;
      if (indentOf(line) > indent) fail("unexpected indentation");
      const body = line.slice(indent);
      if (isList) {
        if (!body.startsWith("- ")) fail("expected a list item");
        const rest = body.slice(2);
        if (KEY.test(rest)) {
          lines[pos] = `${" ".repeat(indent + 2)}${rest}`;
          items.push(block(indent + 2));
        } else {
          items.push(scalar(rest));
          pos++;
        }
        continue;
      }
      const m = KEY.exec(body) ?? fail("expected `key: value`");
      const key = m[1]!;
      if (Object.hasOwn(entries, key)) fail(`duplicate key ${key}`);
      const value = (m[2] ?? "").replace(/^#.*/, "");
      if (value !== "" && value !== "|") {
        entries[key] = scalar(value);
        pos++;
        continue;
      }
      pos++;
      if (value === "|") {
        entries[key] = literal(indent);
        continue;
      }
      skipBlank();
      const next = pos < lines.length ? indentOf(lines[pos]!) : -1;
      entries[key] = next > indent ? block(next) : fail(`${key} has no value`);
    }
    return isList ? items : entries;
  }

  skipBlank();
  const result = block(0);
  if (pos < lines.length) fail("unexpected content");
  return result;
}
