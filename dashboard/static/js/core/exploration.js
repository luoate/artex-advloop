import { beijingTime } from "./dom.js";

const SVG_NS = "http://www.w3.org/2000/svg";

export const GRAPH_KINDS = {
  task: { label: "根任务", glyph: "任", color: "#64748b" },
  begin: { label: "起点", glyph: "起", color: "#64748b" },
  goal: { label: "目标", glyph: "标", color: "#10b981" },
  intent: { label: "意图", glyph: "意", color: "#3b82f6" },
  fact: { label: "事实", glyph: "事", color: "#f59e0b" },
  finding: { label: "漏洞", glyph: "漏", color: "#f43f5e" },
  hint: { label: "提示", glyph: "提", color: "#8b5cf6" },
  digest: { label: "归并", glyph: "归", color: "#14b8a6" },
};

export const GRAPH_RELS = {
  spawns: { label: "派生", color: "#10b981" },
  derived_from: { label: "意图链", color: "#6366f1" },
  yields: { label: "产出", color: "#f59e0b" },
  proves: { label: "证明", color: "#ef4444" },
};

export const GRAPH_STATES = {
  goal: { open: "开放中", met: "已达成", abandoned: "已放弃" },
  intent: {
    open: "待执行", running: "执行中", paused: "暂停", done: "完成",
    blocked: "受阻", exhausted: "耗尽", stopped: "停止",
  },
  finding: { confirmed: "已确认", dismissed: "已忽略" },
  hint: { active: "有效", consumed: "已使用" },
  fact: { origin: "起点" },
};

const GRAPH_FIELDS = {
  task: ["summary", "description"],
  begin: ["summary", "description"],
  goal: ["text"],
  hint: ["text", "body", "summary"],
  intent: ["summary"],
  fact: ["summary", "detail"],
  finding: ["name", "summary"],
  digest: ["body"],
};

const DEFAULT_GEOMETRY = {
  nodeW: 236,
  nodeH: 128,
  colW: 332,
  rowH: 164,
  pad: 34,
};

export function graphKind(node) {
  return node.type === "fact" && node.state === "origin" ? "begin" : node.type;
}

export function parsePayload(value) {
  if (typeof value !== "string" || !value.trim()) return null;
  try {
    const parsed = JSON.parse(value);
    return parsed && typeof parsed === "object" ? parsed : null;
  } catch {
    return null;
  }
}

export function nodeSummary(node) {
  const payload = parsePayload(node.payload);
  if (payload) {
    for (const field of GRAPH_FIELDS[graphKind(node)] || []) {
      const value = payload[field];
      if (typeof value === "string" && value.trim()) return value;
    }
  }
  return typeof node.payload === "string" ? node.payload : "";
}

export function graphStateLabel(node) {
  return GRAPH_STATES[node.type]?.[node.state] || node.state || "—";
}

export function computeGraphLayout(nodes, edges, geometry = {}) {
  const geom = { ...DEFAULT_GEOMETRY, ...geometry };
  const order = nodes.map((node) => node.id);
  const known = new Set(order);
  const valid = edges.filter((edge) => known.has(edge.src) && known.has(edge.dst));
  const out = new Map();
  const back = new Set();
  const seen = new Map();
  const touch = (map, key, value) => (map.has(key) ? map.get(key).push(value) : map.set(key, [value]));
  for (const edge of valid) touch(out, edge.src, edge.dst);

  for (const root of order) {
    if ((seen.get(root) || 0) !== 0) continue;
    const stack = [{ id: root, index: 0 }];
    seen.set(root, 1);
    while (stack.length) {
      const top = stack[stack.length - 1];
      const next = out.get(top.id) || [];
      if (top.index >= next.length) {
        seen.set(top.id, 2);
        stack.pop();
        continue;
      }
      const id = next[top.index++];
      const state = seen.get(id) || 0;
      if (state === 1) back.add(`${top.id}->${id}`);
      else if (state === 0) {
        seen.set(id, 1);
        stack.push({ id, index: 0 });
      }
    }
  }

  const succ = new Map();
  const indeg = new Map(order.map((id) => [id, 0]));
  for (const edge of valid) {
    if (back.has(`${edge.src}->${edge.dst}`)) continue;
    touch(succ, edge.src, edge.dst);
    indeg.set(edge.dst, (indeg.get(edge.dst) || 0) + 1);
  }
  const layer = new Map(order.map((id) => [id, 0]));
  const queue = order.filter((id) => (indeg.get(id) || 0) === 0);
  for (let index = 0; index < queue.length; index++) {
    const source = queue[index];
    for (const target of succ.get(source) || []) {
      layer.set(target, Math.max(layer.get(target) || 0, (layer.get(source) || 0) + 1));
      const left = (indeg.get(target) || 0) - 1;
      indeg.set(target, left);
      if (left === 0) queue.push(target);
    }
  }

  const maxLayer = Math.max(0, ...layer.values());
  const columns = Array.from({ length: maxLayer + 1 }, () => []);
  for (const nodeId of order) columns[layer.get(nodeId) || 0].push(nodeId);
  const columnOf = new Map();
  columns.forEach((ids, column) => ids.forEach((nodeId) => columnOf.set(nodeId, column)));
  const neighbors = new Map();
  for (const edge of valid) {
    const from = columnOf.get(edge.src);
    const to = columnOf.get(edge.dst);
    if (from === undefined || to === undefined || Math.abs(from - to) !== 1) continue;
    touch(neighbors, edge.src, edge.dst);
    touch(neighbors, edge.dst, edge.src);
  }
  const sweep = (direction) => {
    const start = direction === 1 ? 1 : columns.length - 2;
    const end = direction === 1 ? columns.length : -1;
    for (let column = start; column !== end; column += direction) {
      const reference = columns[column - direction];
      const refIndex = new Map(reference.map((nodeId, index) => [nodeId, index]));
      const scored = columns[column].map((nodeId, index) => {
        const near = (neighbors.get(nodeId) || [])
          .map((other) => refIndex.get(other))
          .filter((value) => value !== undefined);
        const bary = near.length ? near.reduce((sum, value) => sum + value, 0) / near.length : index;
        return { id: nodeId, bary, index };
      });
      scored.sort((a, b) => a.bary - b.bary || a.index - b.index);
      columns[column] = scored.map((item) => item.id);
    }
  };
  for (let round = 0; round < 4 && columns.length > 1; round++) {
    sweep(1);
    sweep(-1);
  }

  const widest = Math.max(1, ...columns.map((ids) => ids.length));
  const middle = ((widest - 1) * geom.rowH) / 2;
  const positions = new Map();
  columns.forEach((ids, column) => {
    const top = middle - ((ids.length - 1) * geom.rowH) / 2;
    ids.forEach((nodeId, index) => positions.set(nodeId, {
      x: column * geom.colW,
      y: top + index * geom.rowH,
    }));
  });
  return positions;
}

function svgEl(name, attrs = {}) {
  const node = document.createElementNS(SVG_NS, name);
  for (const [key, value] of Object.entries(attrs)) node.setAttribute(key, value);
  return node;
}

export function renderGraphLegend(container, { compact = false } = {}) {
  if (!container) return;
  const nodes = [
    ["begin", "起点"], ["goal", "目标"], ["intent", "意图"],
    ["fact", "事实"], ["finding", "漏洞"], ["hint", "提示"],
  ];
  const items = nodes.map(([kind, label]) => {
    const meta = GRAPH_KINDS[kind];
    return `<span><i style="background:${meta.color}"></i>${label}</span>`;
  });
  const edges = compact ? [] : Object.values(GRAPH_RELS).map((meta) =>
    `<span class="rel"><i style="background:${meta.color}"></i>${meta.label}</span>`);
  container.innerHTML = items.concat(edges).join("");
}

/**
 * Draw the exploration DAG into a canvas/edges/nodes trio.
 * Returns the canvas size so callers can adjust surrounding scroll areas.
 */
export function drawExplorationGraph(graph, refs, options = {}) {
  const nodes = graph?.nodes || [];
  const edges = graph?.edges || [];
  const geometry = { ...DEFAULT_GEOMETRY, ...(options.geometry || {}) };
  const positions = computeGraphLayout(nodes, edges, geometry);
  let minY = Infinity;
  positions.forEach((point) => { minY = Math.min(minY, point.y); });
  if (!Number.isFinite(minY)) minY = 0;
  let maxX = 0;
  let maxY = 0;
  positions.forEach((point) => {
    point.x += geometry.pad;
    point.y += geometry.pad - minY;
    maxX = Math.max(maxX, point.x + geometry.nodeW);
    maxY = Math.max(maxY, point.y + geometry.nodeH);
  });
  const width = maxX + geometry.pad;
  const height = maxY + geometry.pad;

  refs.canvas.style.width = `${width}px`;
  refs.canvas.style.height = `${height}px`;

  const svg = refs.edgesSvg;
  const prefix = options.idPrefix || "graph";
  const defs = svgEl("defs");
  for (const [rel, meta] of Object.entries(GRAPH_RELS)) {
    const marker = svgEl("marker", {
      id: `${prefix}-arrow-${rel}`, viewBox: "0 0 10 10", refX: "9", refY: "5",
      markerWidth: "7", markerHeight: "7", orient: "auto-start-reverse",
    });
    marker.append(svgEl("path", { d: "M0,0 L10,5 L0,10 z", fill: meta.color }));
    defs.append(marker);
  }
  svg.replaceChildren(defs);
  svg.setAttribute("width", String(width));
  svg.setAttribute("height", String(height));

  for (const edge of edges) {
    const from = positions.get(edge.src);
    const to = positions.get(edge.dst);
    const meta = GRAPH_RELS[edge.rel];
    if (!from || !to || !meta) continue;
    const x1 = from.x + geometry.nodeW;
    const y1 = from.y + geometry.nodeH / 2;
    const x2 = to.x;
    const y2 = to.y + geometry.nodeH / 2;
    let path;
    let labelX;
    let labelY;
    if (x2 <= x1) {
      const lift = Math.min(y1, y2) - geometry.nodeH / 2;
      path = `M ${x1} ${y1} C ${x1 + 110} ${y1}, ${x2 - 110} ${lift}, ${x2} ${y2}`;
      labelX = (x1 + x2) / 2;
      labelY = lift + 8;
    } else {
      const bend = Math.max(58, (x2 - x1) / 2);
      path = `M ${x1} ${y1} C ${x1 + bend} ${y1}, ${x2 - bend} ${y2}, ${x2} ${y2}`;
      labelX = (x1 + x2) / 2;
      labelY = (y1 + y2) / 2 - 8;
    }
    svg.append(svgEl("path", {
      d: path, fill: "none", stroke: meta.color, "stroke-width": "1.6",
      "stroke-opacity": "0.78", "marker-end": `url(#${prefix}-arrow-${edge.rel})`,
    }));
    const label = svgEl("text", {
      x: labelX, y: labelY, "text-anchor": "middle", class: "graph-edge-label", fill: meta.color,
    });
    label.textContent = meta.label;
    svg.append(label);
  }

  refs.nodesEl.replaceChildren();
  for (const node of nodes) {
    const point = positions.get(node.id);
    if (!point) continue;
    const kind = graphKind(node);
    const meta = GRAPH_KINDS[kind] || GRAPH_KINDS.intent;
    const button = document.createElement("button");
    button.type = "button";
    button.className = "g-node" + (options.compact ? " compact" : "");
    button.dataset.node = node.id;
    button.setAttribute("aria-pressed", String(node.id === options.selectedId));
    button.style.left = `${Math.round(point.x)}px`;
    button.style.top = `${Math.round(point.y)}px`;
    button.style.width = `${geometry.nodeW}px`;
    button.style.minHeight = `${geometry.nodeH}px`;
    button.style.setProperty("--kind", meta.color);
    const head = document.createElement("span");
    head.className = "g-node-head";
    head.append(el("span", meta.glyph, "g-glyph"), el("span", meta.label, "g-kind"));
    if ((node.type === "goal" || node.type === "intent") && node.priority > 0) {
      head.append(el("span", "P" + node.priority, "g-prio"));
    }
    head.append(el("span", "#" + node.id, "g-id"));
    const summary = el("span", nodeSummary(node) || meta.label, "g-summary");
    summary.title = nodeSummary(node) || meta.label;
    const foot = document.createElement("span");
    foot.className = "g-node-foot";
    foot.append(el("span", graphStateLabel(node), "tag"));
    if (node.origin) foot.append(el("span", node.origin, "g-origin"));
    button.append(head, summary, foot);
    if (options.onActivate) button.addEventListener("click", () => options.onActivate(node));
    refs.nodesEl.append(button);
  }
  return { width, height };
}

function labelForField(key) {
  return ({
    name: "名称", summary: "摘要", evidence: "证据 / PoC", detail: "详情",
    text: "内容", description: "描述", body: "正文",
  })[key] || key;
}

function renderPayloadField(key, value) {
  if (value === null || value === undefined || value === "") return null;
  const field = document.createElement("div");
  field.className = "graph-field";
  field.append(el("div", labelForField(key), "graph-field-label"));
  if (typeof value === "string") {
    field.append(el("div", value, "graph-text"));
  } else if (value && typeof value === "object" && typeof value.poc === "string") {
    field.append(el("div", value.poc, "graph-text"));
    const rest = { ...value };
    delete rest.poc;
    if (Object.keys(rest).length) {
      const more = document.createElement("pre");
      more.textContent = JSON.stringify(rest, null, 2);
      field.append(more);
    }
  } else {
    const pre = document.createElement("pre");
    pre.textContent = JSON.stringify(value, null, 2);
    field.append(pre);
  }
  return field;
}

/**
 * Render one exploration node's detail into `body`. Shared by the full graph
 * page and the overview's inline detail so both stay consistent.
 */
export function renderExplorationDetail(node, graph, body, titleNode) {
  const kind = graphKind(node);
  const meta = GRAPH_KINDS[kind] || GRAPH_KINDS.intent;
  if (titleNode) titleNode.textContent = `${meta.label} · #${node.id}`;
  body.replaceChildren();
  const info = document.createElement("dl");
  info.className = "kv graph-kv";
  const rows = [
    ["类型", meta.label],
    ["状态", graphStateLabel(node)],
    ["优先级", node.priority ?? "—"],
    ["来源", node.origin || "—"],
    ["时间", node.ts ? beijingTime(node.ts) : "—"],
  ];
  if (node.inherited && node.source_task_id) rows.push(["继承自", `#${node.source_task_id}`]);
  for (const [key, value] of rows) info.append(el("dt", key), el("dd", String(value)));
  body.append(info);

  const content = document.createElement("section");
  content.className = "graph-content";
  content.append(el("h4", "探索内容"));
  const payload = parsePayload(node.payload);
  if (payload) {
    const fields = kind === "finding"
      ? ["name", "summary", "evidence", "detail"]
      : ["summary", "detail", "text", "description", "body"];
    let shown = 0;
    for (const key of fields) {
      if (!(key in payload)) continue;
      const field = renderPayloadField(key, payload[key]);
      if (field) {
        content.append(field);
        shown++;
      }
    }
    if (!shown) content.append(el("p", nodeSummary(node) || "（空）", "graph-text"));
  } else {
    content.append(el("p", node.payload || "（空）", "graph-text"));
  }
  body.append(content);

  const related = (graph?.edges || []).filter((edge) => edge.src === node.id || edge.dst === node.id);
  if (related.length) {
    const section = document.createElement("section");
    section.className = "graph-content";
    section.append(el("h4", "关联"));
    const list = document.createElement("ul");
    list.className = "graph-rel-list";
    for (const edge of related) {
      const outgoing = edge.src === node.id;
      const other = outgoing ? edge.dst : edge.src;
      const rel = GRAPH_RELS[edge.rel] || { label: edge.rel, color: "#64748b" };
      const item = document.createElement("li");
      const tag = el("span", rel.label, "tag");
      tag.style.color = rel.color;
      item.append(tag, el("span", outgoing ? `#${node.id} → #${other}` : `#${other} → #${node.id}`, "mono"));
      list.append(item);
    }
    section.append(list);
    body.append(section);
  }

  const raw = document.createElement("details");
  raw.className = "graph-raw";
  raw.append(el("summary", "原始节点 JSON"));
  const pre = document.createElement("pre");
  pre.textContent = payload ? JSON.stringify(payload, null, 2) : (node.payload || "");
  raw.append(pre);
  body.append(raw);
}

function el(tag, text, className) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  node.textContent = text;
  return node;
}
