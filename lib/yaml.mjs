// 轻量零依赖 YAML 解析器与安全序列化器，覆盖 Clash / Mihomo 订阅与运行时配置所需的完整子集。
// 在 Bun 运行时下解析优先使用内置 Bun.YAML.parse；在 Node.js 或容错回退路径使用内置纯 JS 解析器。

/**
 * 将 Clash YAML 字符串解析为 JS 对象。
 */
export function parseYaml(input) {
  const text = String(input ?? "").replace(/^\uFEFF/, "");
  if (!text.trim()) return null;

  if (typeof globalThis.Bun?.YAML?.parse === "function") {
    try {
      return globalThis.Bun.YAML.parse(text);
    } catch {
      // 回退到容错纯 JS 解析器（某些机场订阅 YAML 含有轻微非标准语法）
    }
  }
  return parseYamlFallback(text);
}

/**
 * 从大型完整 Clash 配置文件中单独提取 `proxies:` 区块，避免其它区块（如 dns/rules）的奇异语法干扰节点解析。
 */
export function extractClashProxiesSection(input) {
  const lines = String(input ?? "").replace(/^\uFEFF/, "").split(/\r?\n/);
  let start = -1;
  let baseIndent = 0;

  for (let i = 0; i < lines.length; i++) {
    const normalized = expandLeadingTabs(lines[i]);
    const m = /^(\s*)proxies\s*:\s*(?:#.*)?$/.exec(normalized);
    if (m) {
      start = i;
      baseIndent = m[1].length;
      break;
    }
  }
  if (start < 0) return null;

  const out = [expandLeadingTabs(lines[start])];
  for (let i = start + 1; i < lines.length; i++) {
    const normalized = expandLeadingTabs(lines[i]);
    const trimmed = normalized.trim();
    if (!trimmed || trimmed.startsWith("#")) {
      out.push(normalized);
      continue;
    }
    const indent = countIndent(normalized);
    // 遇到同级或更浅的非序列顶层键（如 proxy-groups: / rules:），说明 proxies 区块结束
    if (indent <= baseIndent && !(trimmed === "-" || trimmed.startsWith("- ") || trimmed.startsWith("-\t"))) {
      break;
    }
    out.push(normalized);
  }
  return out.join("\n");
}

/**
 * 将任意 JS 值安全序列化为 Mihomo / YAML 1.2 兼容的 YAML 文本。
 * 所有字符串统一 JSON 风格引号转义，彻底杜绝节点名/密码中的特殊字符导致 YAML 注入或语法破坏。
 */
export function stringifyYaml(value, indent = 0) {
  const pad = " ".repeat(indent);
  if (value === null || value === undefined) return "null";
  if (typeof value === "boolean") return value ? "true" : "false";
  if (typeof value === "number") return Number.isFinite(value) ? String(value) : "0";
  if (typeof value === "string") return JSON.stringify(value);

  if (Array.isArray(value)) {
    if (value.length === 0) return "[]";
    const lines = [];
    for (const item of value) {
      if (item !== null && typeof item === "object" && !Array.isArray(item)) {
        const entries = Object.entries(item).filter(([, v]) => v !== undefined);
        if (entries.length === 0) {
          lines.push(`${pad}- {}`);
        } else {
          const [firstKey, firstVal] = entries[0];
          lines.push(`${pad}- ${formatKey(firstKey)}:${formatFieldValue(firstVal, indent + 2)}`);
          for (let i = 1; i < entries.length; i++) {
            const [k, v] = entries[i];
            lines.push(`${pad}  ${formatKey(k)}:${formatFieldValue(v, indent + 2)}`);
          }
        }
      } else if (Array.isArray(item)) {
        if (item.length === 0) {
          lines.push(`${pad}- []`);
        } else {
          lines.push(`${pad}-`);
          lines.push(stringifyYaml(item, indent + 2));
        }
      } else {
        lines.push(`${pad}- ${stringifyYaml(item, indent + 2)}`);
      }
    }
    return lines.join("\n");
  }

  const entries = Object.entries(value).filter(([, v]) => v !== undefined);
  if (entries.length === 0) return "{}";
  const lines = [];
  for (const [k, v] of entries) {
    lines.push(`${pad}${formatKey(k)}:${formatFieldValue(v, indent)}`);
  }
  return lines.join("\n");
}

function formatKey(key) {
  const s = String(key);
  if (/^[A-Za-z0-9_.-]+$/.test(s)) return s;
  return JSON.stringify(s);
}

function formatFieldValue(val, parentIndent) {
  if (val === null || val === undefined) return " null";
  if (typeof val !== "object") return " " + stringifyYaml(val, parentIndent + 2);
  if (Array.isArray(val)) {
    if (val.length === 0) return " []";
    return "\n" + stringifyYaml(val, parentIndent + 2);
  }
  const entries = Object.entries(val).filter(([, v]) => v !== undefined);
  if (entries.length === 0) return " {}";
  return "\n" + stringifyYaml(val, parentIndent + 2);
}

// ---- 纯 JS YAML 解析器（支持缩进映射、列表、单行/多行 flow、块级标量、单双引号、数字/布尔、注释） ----

function expandLeadingTabs(line) {
  let i = 0;
  let spaces = "";
  while (i < line.length && (line[i] === " " || line[i] === "\t")) {
    spaces += line[i] === "\t" ? "  " : " ";
    i++;
  }
  return spaces + line.slice(i);
}

function parseYamlFallback(text) {
  const rawLines = text.split(/\r?\n/);
  const lines = [];
  for (let i = 0; i < rawLines.length; i++) {
    const expanded = expandLeadingTabs(rawLines[i]);
    const stripped = stripComment(expanded);
    const trimmed = stripped.trim();
    if (!trimmed || trimmed === "---" || trimmed === "...") continue;
    lines.push({
      indent: countIndent(expanded),
      text: trimmed,
      raw: expanded,
    });
  }
  if (lines.length === 0) return null;
  const ctx = { lines, idx: 0 };
  return parseBlock(ctx, lines[0].indent);
}

function countIndent(line) {
  let n = 0;
  while (n < line.length && line[n] === " ") n++;
  return n;
}

function stripComment(line) {
  let quote = "";
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (quote) {
      if (ch === "\\" && quote === '"') {
        i++;
      } else if (ch === quote) {
        quote = "";
      }
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
      continue;
    }
    if (ch === "#" && (i === 0 || /\s/.test(line[i - 1]))) {
      return line.slice(0, i);
    }
  }
  return line;
}

function isSequenceLine(text) {
  return text === "-" || text.startsWith("- ") || text.startsWith("-\t");
}

function parseBlock(ctx, minIndent) {
  if (ctx.idx >= ctx.lines.length) return null;
  const first = ctx.lines[ctx.idx];
  if (first.indent < minIndent) return null;

  if (isSequenceLine(first.text)) {
    return parseSequence(ctx, first.indent);
  }
  if (first.text.startsWith("{") || first.text.startsWith("[")) {
    const flowText = readMultilineFlow(ctx, first.text);
    return parseFlow(flowText);
  }
  if (findKeyValueSplit(first.text) >= 0) {
    return parseMapping(ctx, first.indent);
  }
  ctx.idx++;
  return parseScalar(first.text);
}

function readMultilineFlow(ctx, firstText) {
  ctx.idx++;
  let acc = firstText;
  while (!isFlowBalanced(acc) && ctx.idx < ctx.lines.length) {
    acc += " " + ctx.lines[ctx.idx++].text;
  }
  return acc;
}

function isFlowBalanced(text) {
  let quote = "";
  let depth = 0;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (quote) {
      if (ch === "\\" && quote === '"') i++;
      else if (ch === quote) quote = "";
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
      continue;
    }
    if (ch === "{" || ch === "[") depth++;
    else if (ch === "}" || ch === "]") depth--;
  }
  return depth <= 0 && !quote;
}

function parseSequence(ctx, seqIndent) {
  const out = [];
  while (ctx.idx < ctx.lines.length) {
    const cur = ctx.lines[ctx.idx];
    if (cur.indent !== seqIndent || !isSequenceLine(cur.text)) break;

    const afterDash = cur.text === "-" ? "" : cur.text.slice(1);
    const rest = afterDash.trim();
    const dashOffset = cur.text === "-" ? 2 : 1 + (afterDash.length - afterDash.trimStart().length);
    ctx.idx++;

    if (!rest) {
      if (ctx.idx < ctx.lines.length && ctx.lines[ctx.idx].indent > seqIndent) {
        out.push(parseBlock(ctx, ctx.lines[ctx.idx].indent));
      } else {
        out.push(null);
      }
      continue;
    }

    if (rest.startsWith("{") || rest.startsWith("[")) {
      let acc = rest;
      while (!isFlowBalanced(acc) && ctx.idx < ctx.lines.length) {
        acc += " " + ctx.lines[ctx.idx++].text;
      }
      out.push(parseFlow(acc));
      continue;
    }

    const splitIdx = findKeyValueSplit(rest);
    if (splitIdx >= 0) {
      // 动态计算行内对象后续键的缩进列（兼容 `- name:`、`-   name:` 等任意空格数）
      let itemIndent = seqIndent + dashOffset;
      if (ctx.idx < ctx.lines.length && ctx.lines[ctx.idx].indent > seqIndent && !isSequenceLine(ctx.lines[ctx.idx].text)) {
        itemIndent = ctx.lines[ctx.idx].indent;
      }
      const obj = {};
      assignMappingLine(obj, rest, splitIdx, ctx, itemIndent);
      while (ctx.idx < ctx.lines.length) {
        const next = ctx.lines[ctx.idx];
        if (next.indent < itemIndent) break;
        if (next.indent === seqIndent && isSequenceLine(next.text)) break;
        if (next.indent > itemIndent) {
          ctx.idx++;
          continue;
        }
        const s = findKeyValueSplit(next.text);
        if (s < 0) break;
        ctx.idx++;
        assignMappingLine(obj, next.text, s, ctx, itemIndent);
      }
      out.push(obj);
      continue;
    }

    out.push(parseScalar(rest));
  }
  return out;
}

function parseMapping(ctx, mapIndent) {
  const obj = {};
  while (ctx.idx < ctx.lines.length) {
    const cur = ctx.lines[ctx.idx];
    if (cur.indent < mapIndent) break;
    if (cur.indent > mapIndent) {
      ctx.idx++;
      continue;
    }
    if (isSequenceLine(cur.text)) break;
    const splitIdx = findKeyValueSplit(cur.text);
    if (splitIdx < 0) {
      ctx.idx++;
      continue;
    }
    ctx.idx++;
    assignMappingLine(obj, cur.text, splitIdx, ctx, mapIndent);
  }
  return obj;
}

function assignMappingLine(obj, text, splitIdx, ctx, parentIndent) {
  const rawKey = text.slice(0, splitIdx).trim();
  const key = unquoteKey(rawKey);
  let rest = text.slice(splitIdx + 1).trim();

  // 去掉简单 YAML anchor 标记（如 `&base`）
  if (/^&[A-Za-z0-9_-]+(\s|$)/.test(rest)) {
    rest = rest.replace(/^&[A-Za-z0-9_-]+\s*/, "");
  }

  // 块级字符串标量（| / |- / > / >-）
  if (/^[|>][+-]?\d*$/.test(rest)) {
    const folded = rest.startsWith(">");
    const blockLines = [];
    let blockIndent = -1;
    while (ctx.idx < ctx.lines.length) {
      const next = ctx.lines[ctx.idx];
      if (next.indent <= parentIndent) break;
      if (blockIndent < 0) blockIndent = next.indent;
      blockLines.push(next.raw.slice(Math.min(blockIndent, next.raw.length)));
      ctx.idx++;
    }
    obj[key] = blockLines.join(folded ? " " : "\n");
    return;
  }

  if (!rest) {
    if (ctx.idx < ctx.lines.length) {
      const next = ctx.lines[ctx.idx];
      if (next.indent > parentIndent) {
        obj[key] = parseBlock(ctx, next.indent);
        return;
      }
      // YAML 允许序列 `-` 与其父键同缩进
      if (next.indent === parentIndent && isSequenceLine(next.text)) {
        obj[key] = parseSequence(ctx, next.indent);
        return;
      }
    }
    obj[key] = null;
    return;
  }

  if (rest.startsWith("{") || rest.startsWith("[")) {
    let acc = rest;
    while (!isFlowBalanced(acc) && ctx.idx < ctx.lines.length) {
      acc += " " + ctx.lines[ctx.idx++].text;
    }
    obj[key] = parseFlow(acc);
    return;
  }
  obj[key] = parseScalar(rest);
}

function findKeyValueSplit(text) {
  let quote = "";
  let depth = 0;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (quote) {
      if (ch === "\\" && quote === '"') i++;
      else if (ch === quote) quote = "";
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
      continue;
    }
    if (ch === "{" || ch === "[") {
      depth++;
      continue;
    }
    if (ch === "}" || ch === "]") {
      if (depth > 0) depth--;
      continue;
    }
    if (depth === 0 && ch === ":") {
      const next = text[i + 1];
      if (next === undefined || next === " " || next === "\t") {
        return i;
      }
    }
  }
  return -1;
}

function unquoteKey(raw) {
  if (raw.length >= 2 && ((raw[0] === '"' && raw.endsWith('"')) || (raw[0] === "'" && raw.endsWith("'")))) {
    return parseScalar(raw);
  }
  return raw;
}

function parseFlow(text) {
  const trimmed = text.trim();
  try {
    return JSON.parse(trimmed);
  } catch {}
  const parser = { s: trimmed, i: 0 };
  return readFlowValue(parser);
}

function skipWs(p) {
  while (p.i < p.s.length && /\s/.test(p.s[p.i])) p.i++;
}

function readFlowValue(p) {
  skipWs(p);
  if (p.i >= p.s.length) return null;
  const ch = p.s[p.i];
  if (ch === "{") return readFlowMap(p);
  if (ch === "[") return readFlowSeq(p);
  if (ch === '"' || ch === "'") return readQuoted(p);
  const start = p.i;
  while (p.i < p.s.length && !/[,\]\}]/.test(p.s[p.i])) {
    p.i++;
  }
  return parseScalar(p.s.slice(start, p.i).trim());
}

function readFlowMap(p) {
  const out = {};
  p.i++; // '{'
  while (p.i < p.s.length) {
    skipWs(p);
    if (p.s[p.i] === "}") {
      p.i++;
      break;
    }
    let key = "";
    if (p.s[p.i] === '"' || p.s[p.i] === "'") {
      key = String(readQuoted(p));
      skipWs(p);
      if (p.s[p.i] === ":") p.i++;
    } else {
      const start = p.i;
      while (p.i < p.s.length && p.s[p.i] !== ":" && p.s[p.i] !== "}" && p.s[p.i] !== ",") {
        p.i++;
      }
      key = p.s.slice(start, p.i).trim();
      if (p.s[p.i] === ":") p.i++;
    }
    skipWs(p);
    const val = p.s[p.i] === "," || p.s[p.i] === "}" ? null : readFlowValue(p);
    if (key !== "") out[key] = val;
    skipWs(p);
    if (p.s[p.i] === ",") p.i++;
  }
  return out;
}

function readFlowSeq(p) {
  const out = [];
  p.i++; // '['
  while (p.i < p.s.length) {
    skipWs(p);
    if (p.s[p.i] === "]") {
      p.i++;
      break;
    }
    out.push(readFlowValue(p));
    skipWs(p);
    if (p.s[p.i] === ",") p.i++;
  }
  return out;
}

function readQuoted(p) {
  const q = p.s[p.i++];
  let out = "";
  while (p.i < p.s.length) {
    const ch = p.s[p.i++];
    if (q === "'" && ch === "'") {
      if (p.s[p.i] === "'") {
        out += "'";
        p.i++;
        continue;
      }
      break;
    }
    if (q === '"' && ch === "\\") {
      const next = p.s[p.i++] ?? "";
      const esc = { n: "\n", r: "\r", t: "\t", '"': '"', "\\": "\\", "/": "/" };
      if (next === "u") {
        const hex = p.s.slice(p.i, p.i + 4);
        if (/^[0-9a-fA-F]{4}$/.test(hex)) {
          out += String.fromCharCode(parseInt(hex, 16));
          p.i += 4;
          continue;
        }
      }
      out += esc[next] ?? next;
      continue;
    }
    if (ch === q) break;
    out += ch;
  }
  return out;
}

function parseScalar(raw) {
  const s = String(raw ?? "").trim();
  if (s === "" || s === "~" || s === "null" || s === "Null" || s === "NULL") return null;
  if (s === "true" || s === "True" || s === "TRUE") return true;
  if (s === "false" || s === "False" || s === "FALSE") return false;
  if (s.length >= 2 && s[0] === '"' && s.endsWith('"')) {
    try {
      return JSON.parse(s);
    } catch {
      return s.slice(1, -1);
    }
  }
  if (s.length >= 2 && s[0] === "'" && s.endsWith("'")) {
    return s.slice(1, -1).replace(/''/g, "'");
  }
  if (/^-?(?:0|[1-9][0-9]*)$/.test(s)) {
    const n = Number(s);
    if (Number.isSafeInteger(n)) return n;
    return s;
  }
  if (/^-?(?:0|[1-9][0-9]*)\.[0-9]+$/.test(s)) {
    const n = Number(s);
    if (Number.isFinite(n)) return n;
  }
  return s;
}
