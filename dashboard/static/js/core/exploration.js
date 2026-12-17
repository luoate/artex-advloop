/*
 * 模块：dashboard/static/js/core/exploration.js
 * 职责：ARTEX 探索链路（攻击链路图）的数据映射、布局计算与可视化渲染。包括：
 * 1. 定义图节点类型（GRAPH_KINDS）、边关系（GRAPH_RELS）、状态文案（GRAPH_STATES）与摘要字段优先级（GRAPH_FIELDS）；
 * 2. 解析节点 payload、提取节点摘要与状态标签；
 * 3. computeGraphLayout：对探索 DAG 做去环、拓扑分层、重心法排序与坐标计算；
 * 4. drawExplorationGraph：把布局结果绘制为 SVG 连线 + 绝对定位节点按钮；
 * 5. enableGraphPan：为滚动视口提供鼠标拖拽平移与点击抑制；
 * 6. renderExplorationDetail：渲染节点详情（基本信息、探索内容、关联边、原始 JSON）。
 * 数据来源：后端返回的 exploration graph 对象包含 nodes（type/state/payload/priority/origin/ts 等）与 edges（src/dst/rel）。
 */

// DOM 与时间工具：beijingTime 将节点时间戳格式化为北京时间。
import { beijingTime } from "./dom.js";

// SVG 命名空间常量：创建 SVG 元素（path/marker/text/defs）时必须使用 createElementNS。
const SVG_NS = "http://www.w3.org/2000/svg";

// 图节点类型元数据：key 为节点类型，label 为中文类型名，glyph 为节点左上角单字徽记，color 为类型主题色。
// 颜色与 base.css/review.css 的状态色系保持一致：goal 绿、intent 蓝、fact 橙棕、finding 红、hint 紫、digest 蓝绿。
export const GRAPH_KINDS = {
  task: { label: "根任务", glyph: "任", color: "#546a8c" },
  begin: { label: "起点", glyph: "起", color: "#7183a3" },
  goal: { label: "目标", glyph: "标", color: "#1d7a50" },
  intent: { label: "意图", glyph: "意", color: "#2559c9" },
  fact: { label: "事实", glyph: "事", color: "#a35a12" },
  finding: { label: "漏洞", glyph: "漏", color: "#b03a32" },
  hint: { label: "提示", glyph: "提", color: "#6a5a8a" },
  digest: { label: "归并", glyph: "归", color: "#337ba0" },
};

// 边关系元数据：spawns（派生）、derived_from（意图链）、yields（产出）、proves（证明）。
// color 同时用于 SVG 连线/箭头填充、边标签文字颜色与详情中的关系标签颜色。
export const GRAPH_RELS = {
  spawns: { label: "派生", color: "#1d7a50" },
  derived_from: { label: "意图链", color: "#5d6f9f" },
  yields: { label: "产出", color: "#a35a12" },
  proves: { label: "证明", color: "#b03a32" },
};

// 节点状态到中文文案的映射表，按节点类型分组（不同类型的状态枚举含义不同）。
// 未命中时 graphStateLabel 会退回原始状态值，再退回破折号。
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

// 各节点类型从 payload JSON 中提取摘要/标题的字段优先级顺序：取第一个非空字符串。
// 例如 finding 优先 name 再 summary，digest 优先 body；没有命中时回退到原始 payload 字符串。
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

// 默认几何参数（像素）：节点宽高、列间距 colW、行间距 rowH、画布四周内边距 pad。
// 与 pages.css 中 .g-node 默认 width:236px/min-height:128px 对齐；调用方可通过 options.geometry 覆盖。
const DEFAULT_GEOMETRY = {
  nodeW: 236,
  nodeH: 128,
  colW: 332,
  rowH: 164,
  pad: 34,
};

/**
 * 返回节点在渲染与摘要提取时使用的“视觉类型”。
 * 特例：state 为 origin 的 fact 节点视为 begin（起点），用以区分输入事实与探索过程中产生的事实。
 * @param {object} node 探索图节点。
 * @returns {string} GRAPH_KINDS 中对应的类型键。
 */
export function graphKind(node) {
  return node.type === "fact" && node.state === "origin" ? "begin" : node.type;
}

/**
 * 安全解析节点的 payload 字段。
 * payload 可能直接是对象，也可能是 JSON 字符串；类型不符、空白或解析失败时返回 null。
 * @param {*} value 原始 payload。
 * @returns {object|null} 解析后的对象；非对象 JSON（数组/字符串/数字）或解析失败时返回 null。
 */
export function parsePayload(value) {
  if (typeof value !== "string" || !value.trim()) return null;
  try {
    const parsed = JSON.parse(value);
    // 仅接受普通对象（排除 null、数组及基础类型），供后续按字段名安全取值。
    return parsed && typeof parsed === "object" ? parsed : null;
  } catch {
    return null;
  }
}

/**
 * 提取节点用于卡片展示的摘要文本。
 * 若 payload 可解析为对象，则按 GRAPH_FIELDS[type] 的优先级取首个非空字符串字段；
 * 否则回退到原始 payload 字符串（若是字符串）；都没有则返回空字符串。
 * @param {object} node 图节点。
 * @returns {string} 摘要文本（可能为空，由调用方补充默认类型名）。
 */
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

/**
 * 将节点状态转换为中文可读标签。
 * 按原始 node.type 查 GRAPH_STATES（注意不是 graphKind，origin fact 仍按 fact 表查），未命中时回退原始状态值或 "—"。
 * @param {object} node 图节点。
 * @returns {string} 状态显示文本。
 */
export function graphStateLabel(node) {
  return GRAPH_STATES[node.type]?.[node.state] || node.state || "—";
}

/**
 * 计算探索图的分层布局坐标（从左到右的列布局）。
 * 算法步骤：
 * 1. 过滤两端节点都存在的有效边；
 * 2. 用三色 DFS 检测回边（back edge），对环/回边不参与后续拓扑分层，避免死循环；
 * 3. Kahn 拓扑排序计算每个节点的层号 layer（最长路径分层），保证主方向边由左向右；
 * 4. 将同层节点放入同一列，并对相邻层之间的边执行 4 轮双向重心法（barycenter）排序，减少连线交叉；
 * 5. 以最宽列居中为基准，把节点按列号与行号换算为像素坐标：x = column * colW，y = top + index * rowH。
 * @param {object[]} nodes 节点数组（顺序会用于初始列内排序，应保持稳定输入）。
 * @param {object[]} edges 边数组，元素含 src、dst、rel。
 * @param {object} [geometry={}] 可覆盖 DEFAULT_GEOMETRY 的几何参数（nodeW/nodeH/colW/rowH/pad）。
 * @returns {Map<string, {x:number, y:number}>} 节点 id 到左上角坐标的映射（未加内边距，由 drawExplorationGraph 平移）。
 */
export function computeGraphLayout(nodes, edges, geometry = {}) {
  // 合并默认几何参数与调用方覆盖值。
  const geom = { ...DEFAULT_GEOMETRY, ...geometry };
  // 节点顺序数组（保持输入顺序）与已知节点集合，用于过滤悬空边。
  const order = nodes.map((node) => node.id);
  const known = new Set(order);
  const valid = edges.filter((edge) => known.has(edge.src) && known.has(edge.dst));
  // out：邻接表 src -> [dst...]；back：需要忽略的回边集合（"src->dst"）；seen：DFS 访问状态（0 未访问/1 访问中/2 已完成）。
  const out = new Map();
  const back = new Set();
  const seen = new Map();
  // 向 Map 的数组值追加元素；键不存在时先初始化为新数组。
  const touch = (map, key, value) => (map.has(key) ? map.get(key).push(value) : map.set(key, [value]));
  for (const edge of valid) touch(out, edge.src, edge.dst);

  // 三色 DFS 检测回边：遇到“访问中”的节点说明存在环，该边记为回边；环边不参与拓扑排序。
  for (const root of order) {
    if ((seen.get(root) || 0) !== 0) continue;
    // 显式栈保存 {id, index}，避免递归深度过大导致调用栈溢出。
    const stack = [{ id: root, index: 0 }];
    seen.set(root, 1);
    while (stack.length) {
      const top = stack[stack.length - 1];
      const next = out.get(top.id) || [];
      // 当前节点的所有出边已检查完毕：标记完成并出栈。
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

  // 构建去除回边后的 DAG：succ 邻接表 + indeg 入度表（用于 Kahn 拓扑排序）。
  const succ = new Map();
  const indeg = new Map(order.map((id) => [id, 0]));
  for (const edge of valid) {
    if (back.has(`${edge.src}->${edge.dst}`)) continue;
    touch(succ, edge.src, edge.dst);
    indeg.set(edge.dst, (indeg.get(edge.dst) || 0) + 1);
  }
  // layer 记录节点最长路径层号；初始为 0，从所有入度为 0 的节点开始按队列推进。
  const layer = new Map(order.map((id) => [id, 0]));
  const queue = order.filter((id) => (indeg.get(id) || 0) === 0);
  for (let index = 0; index < queue.length; index++) {
    const source = queue[index];
    for (const target of succ.get(source) || []) {
      // 关键路径思想：目标层号 = max(现有层号, 来源层号 + 1)，确保边尽量跨到下一列。
      layer.set(target, Math.max(layer.get(target) || 0, (layer.get(source) || 0) + 1));
      // 入度减一，归零时入队，保证所有前驱都已处理后再确定目标的最终层号。
      const left = (indeg.get(target) || 0) - 1;
      indeg.set(target, left);
      if (left === 0) queue.push(target);
    }
  }

  // 按层号把所有节点分列；层号取最大值生成 columns 数组（每列存节点 id 数组）。
  const maxLayer = Math.max(0, ...layer.values());
  const columns = Array.from({ length: maxLayer + 1 }, () => []);
  for (const nodeId of order) columns[layer.get(nodeId) || 0].push(nodeId);
  // columnOf：节点 id -> 列号，便于筛选“相邻列之间”的边用于重心排序。
  const columnOf = new Map();
  columns.forEach((ids, column) => ids.forEach((nodeId) => columnOf.set(nodeId, column)));
  // neighbors：仅保留跨相邻列（|from-to|===1）的无向邻接关系，作为重心法排序的参考邻接。
  const neighbors = new Map();
  for (const edge of valid) {
    const from = columnOf.get(edge.src);
    const to = columnOf.get(edge.dst);
    if (from === undefined || to === undefined || Math.abs(from - to) !== 1) continue;
    touch(neighbors, edge.src, edge.dst);
    touch(neighbors, edge.dst, edge.src);
  }
  // 重心法单次扫描：以相邻列（reference）中的节点位置为参考，把当前列节点按邻居平均索引排序。
  // direction=1 从左到右扫描（跳过第 0 列），direction=-1 从右到左扫描（跳过最后一列）。
  const sweep = (direction) => {
    const start = direction === 1 ? 1 : columns.length - 2;
    const end = direction === 1 ? columns.length : -1;
    for (let column = start; column !== end; column += direction) {
      const reference = columns[column - direction];
      const refIndex = new Map(reference.map((nodeId, index) => [nodeId, index]));
      const scored = columns[column].map((nodeId, index) => {
        // 找出当前节点在参考列中的邻居索引；没有相邻列邻居时用自身原索引作为重心，保持原位。
        const near = (neighbors.get(nodeId) || [])
          .map((other) => refIndex.get(other))
          .filter((value) => value !== undefined);
        const bary = near.length ? near.reduce((sum, value) => sum + value, 0) / near.length : index;
        return { id: nodeId, bary, index };
      });
      // 按重心升序排序；重心相同则用原始索引保证稳定排序，结果可复现。
      scored.sort((a, b) => a.bary - b.bary || a.index - b.index);
      columns[column] = scored.map((item) => item.id);
    }
  };
  // 最多 4 轮来回扫描：轮数固定以控制复杂度，列数不足 2 时无需排序。
  for (let round = 0; round < 4 && columns.length > 1; round++) {
    sweep(1);
    sweep(-1);
  }

  // 垂直居中：以最宽列占用的总高度为基准计算中线 middle，每列按自身节点数在垂直方向居中排列。
  const widest = Math.max(1, ...columns.map((ids) => ids.length));
  const middle = ((widest - 1) * geom.rowH) / 2;
  const positions = new Map();
  columns.forEach((ids, column) => {
    // 该列首节点的 y 起点：让列的中点与 middle 对齐。
    const top = middle - ((ids.length - 1) * geom.rowH) / 2;
    ids.forEach((nodeId, index) => positions.set(nodeId, {
      // x 按列号等距展开；y 在列内按行间距递增。
      x: column * geom.colW,
      y: top + index * geom.rowH,
    }));
  });
  return positions;
}

/**
 * 创建 SVG 命名空间下的元素并批量设置属性。
 * 普通 HTML 的 document.createElement 对 SVG 标签无效，必须使用 createElementNS(SVG_NS, name)。
 * @param {string} name SVG 标签名（如 "path"、"marker"、"text"）。
 * @param {Object<string, string|number>} [attrs={}] 要设置的属性键值。
 * @returns {SVGElement} 新建的 SVG 元素。
 */
function svgEl(name, attrs = {}) {
  const node = document.createElementNS(SVG_NS, name);
  for (const [key, value] of Object.entries(attrs)) node.setAttribute(key, value);
  return node;
}

/**
 * 渲染图例到指定容器。
 * 节点图例固定展示起点/目标/意图/事实/漏洞/提示六类（色块为方形）；
 * compact 为 false 时追加关系图例（派生/意图链/产出/证明，色块为圆形，通过 span.rel 样式区分）。
 * @param {HTMLElement|null} container 图例容器（如 #overviewGraphLegend）。
 * @param {{compact?: boolean}} [options={}] compact=true 时只显示节点图例，适合空间受限的总览页。
 * @returns {void}
 */
export function renderGraphLegend(container, { compact = false } = {}) {
  if (!container) return;
  // 节点图例条目：[GRAPH_KINDS 键, 中文显示名]，顺序固定为探索逻辑顺序。
  const nodes = [
    ["begin", "起点"], ["goal", "目标"], ["intent", "意图"],
    ["fact", "事实"], ["finding", "漏洞"], ["hint", "提示"],
  ];
  // 生成节点图例 HTML：内联背景色使用对应类型的主题色。
  const items = nodes.map(([kind, label]) => {
    const meta = GRAPH_KINDS[kind];
    return `<span><i style="background:${meta.color}"></i>${label}</span>`;
  });
  // 非紧凑模式追加边关系图例；Object.values(GRAPH_RELS) 顺序为 spawns/derived_from/yields/proves。
  const edges = compact ? [] : Object.values(GRAPH_RELS).map((meta) =>
    `<span class="rel"><i style="background:${meta.color}"></i>${meta.label}</span>`);
  // 图例内容全部来自本地静态常量，无用户输入，可直接拼接 innerHTML。
  container.innerHTML = items.concat(edges).join("");
}

/**
 * 将探索 DAG 绘制到“画布/边层/节点层”三件套中。
 * 流程：
 * 1. 调用 computeGraphLayout 计算列布局坐标；
 * 2. 计算所有节点包围盒的最小 y，并把坐标整体平移 (pad, pad - minY)，使最上方节点距画布边缘 pad；
 * 3. 据此计算画布总宽高（最大右/下边界 + pad）并设置 canvas 尺寸；
 * 4. 在 SVG 中重建按关系类型区分的箭头 marker（defs）与每条边的贝塞尔路径、关系标签；
 * 5. 为每个节点创建可点击的 button.g-node（含类型徽记、优先级、ID、摘要、状态、来源），
 *    标记 aria-pressed 选中态并绑定 onActivate 回调。
 * @param {{nodes?: object[], edges?: object[]}} graph 探索图数据。
 * @param {{canvas: HTMLElement, edgesSvg: SVGElement, nodesEl: HTMLElement}} refs 三个渲染容器的引用。
 * @param {object} [options={}] 配置项：geometry（覆盖默认几何参数）、idPrefix（SVG marker id 前缀，防止同页多图冲突）、
 *                               compact（紧凑节点样式）、selectedId（当前选中节点 id）、onActivate（节点点击回调）。
 * @returns {{width: number, height: number}} 计算得到的画布像素宽高，供调用方调整外层滚动区域或缩放。
 */
export function drawExplorationGraph(graph, refs, options = {}) {
  // 容错处理：缺少节点或边时使用空数组。
  const nodes = graph?.nodes || [];
  const edges = graph?.edges || [];
  // 合并默认几何参数与调用方传入的覆盖参数。
  const geometry = { ...DEFAULT_GEOMETRY, ...(options.geometry || {}) };
  const positions = computeGraphLayout(nodes, edges, geometry);
  // 布局坐标以最宽列为基准垂直居中，y 可能为负数；先求最小 y 以便整体平移到正坐标区域。
  let minY = Infinity;
  positions.forEach((point) => { minY = Math.min(minY, point.y); });
  // 空图时 minY 仍为 Infinity，回退为 0。
  if (!Number.isFinite(minY)) minY = 0;
  // 平移所有节点：x 增加 pad；y 先减 minY 消除负坐标，再加 pad 作为顶部留白。
  // 同时累计画布所需的最大右边界/下边界（包含节点自身宽高）。
  let maxX = 0;
  let maxY = 0;
  positions.forEach((point) => {
    point.x += geometry.pad;
    point.y += geometry.pad - minY;
    maxX = Math.max(maxX, point.x + geometry.nodeW);
    maxY = Math.max(maxY, point.y + geometry.nodeH);
  });
  // 四周保留 pad 内边距，得到画布宽高。
  const width = maxX + geometry.pad;
  const height = maxY + geometry.pad;

  // 显式设置画布像素尺寸，使节点绝对定位与滚动范围匹配。
  refs.canvas.style.width = `${width}px`;
  refs.canvas.style.height = `${height}px`;

  const svg = refs.edgesSvg;
  // marker id 前缀：同一页面可能存在多张图（总览 + 完整图谱页），用前缀避免 defs id 冲突。
  const prefix = options.idPrefix || "graph";
  // 重建 defs：为每种关系创建独立颜色的箭头 marker，marker-end 通过 id 引用。
  const defs = svgEl("defs");
  for (const [rel, meta] of Object.entries(GRAPH_RELS)) {
    // refX=9/refY=5 使箭头尖端贴合路径终点；orient=auto-start-reverse 让箭头自动旋转到路径切线方向。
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

  // 使用 DocumentFragment 批量插入所有边路径与标签，减少实时 DOM 重排。
  const edgeFragment = document.createDocumentFragment();
  for (const edge of edges) {
    const from = positions.get(edge.src);
    const to = positions.get(edge.dst);
    const meta = GRAPH_RELS[edge.rel];
    // 跳过端点缺失或未知关系类型的边。
    if (!from || !to || !meta) continue;
    // 起点固定在源节点右边缘中点；终点固定在目标节点左边缘中点（默认从左向右连接）。
    const x1 = from.x + geometry.nodeW;
    const y1 = from.y + geometry.nodeH / 2;
    const x2 = to.x;
    const y2 = to.y + geometry.nodeH / 2;
    let path;
    let labelX;
    let labelY;
    if (x2 <= x1) {
      // 回边或同列/逆序边（终点起点不在右侧）：用三次贝塞尔向上拱起绕行。
      // lift 取两节点中心中较高的位置再上移半个节点高，避免曲线穿过节点；控制点水平偏移 ±110 让弧线圆滑。
      const lift = Math.min(y1, y2) - geometry.nodeH / 2;
      path = `M ${x1} ${y1} C ${x1 + 110} ${y1}, ${x2 - 110} ${lift}, ${x2} ${y2}`;
      labelX = (x1 + x2) / 2;
      labelY = lift + 8;
    } else {
      // 常规前向边：控制点水平偏移取 58 与半跨距的较大值，保证长距离边有足够弧度、短边不过度弯曲。
      const bend = Math.max(58, (x2 - x1) / 2);
      path = `M ${x1} ${y1} C ${x1 + bend} ${y1}, ${x2 - bend} ${y2}, ${x2} ${y2}`;
      labelX = (x1 + x2) / 2;
      labelY = (y1 + y2) / 2 - 8;
    }
    // 绘制边路径：无填充、1.6px 关系色描边、78% 不透明度，并在末端挂上对应关系箭头。
    edgeFragment.append(svgEl("path", {
      d: path, fill: "none", stroke: meta.color, "stroke-width": "1.6",
      "stroke-opacity": "0.78", "marker-end": `url(#${prefix}-arrow-${edge.rel})`,
    }));
    // 在边的中点附近绘制关系文字标签，text-anchor=middle 让文字水平居中于坐标。
    const label = svgEl("text", {
      x: labelX, y: labelY, "text-anchor": "middle", class: "graph-edge-label", fill: meta.color,
    });
    label.textContent = meta.label;
    edgeFragment.append(label);
  }
  svg.append(edgeFragment);

  // 批量构建节点层按钮。
  const nodeFragment = document.createDocumentFragment();
  for (const node of nodes) {
    const point = positions.get(node.id);
    if (!point) continue;
    const kind = graphKind(node);
    // 未知类型回退到 intent 的样式，保证节点仍可渲染。
    const meta = GRAPH_KINDS[kind] || GRAPH_KINDS.intent;
    // 使用 button 元素承载节点，天然可获得键盘 Tab 聚焦、Enter/Space 激活与禁用语义。
    const button = document.createElement("button");
    button.type = "button";
    button.className = "g-node" + (options.compact ? " compact" : "");
    button.dataset.node = node.id;
    // aria-pressed 表示节点当前是否被选中（供 CSS 绘制选中轮廓）。
    button.setAttribute("aria-pressed", String(node.id === options.selectedId));
    // 节点绝对定位：left/top 四舍五入取整避免亚像素模糊；宽高与布局几何参数保持一致。
    button.style.left = `${Math.round(point.x)}px`;
    button.style.top = `${Math.round(point.y)}px`;
    button.style.width = `${geometry.nodeW}px`;
    button.style.minHeight = `${geometry.nodeH}px`;
    // --kind 自定义属性供 CSS 绘制左侧 4px 类型色条与类型徽记背景。
    button.style.setProperty("--kind", meta.color);
    // 头部：类型徽记 + 类型名称；goal/intent 且 priority>0 时追加 "P<优先级>" 标签；最后追加 "#<id>"。
    const head = document.createElement("span");
    head.className = "g-node-head";
    head.append(el("span", meta.glyph, "g-glyph"), el("span", meta.label, "g-kind"));
    if ((node.type === "goal" || node.type === "intent") && node.priority > 0) {
      head.append(el("span", "P" + node.priority, "g-prio"));
    }
    head.append(el("span", "#" + node.id, "g-id"));
    // 摘要为空时回退为类型名；设置 title 让截断前用户可悬停查看全文。
    const summaryText = nodeSummary(node) || meta.label;
    const summary = el("span", summaryText, "g-summary");
    summary.title = summaryText;
    // 底部：状态标签 + 可选来源（origin）等宽小字。
    const foot = document.createElement("span");
    foot.className = "g-node-foot";
    foot.append(el("span", graphStateLabel(node), "tag"));
    if (node.origin) foot.append(el("span", node.origin, "g-origin"));
    button.append(head, summary, foot);
    // 点击回调由调用方提供（通常是选中节点并渲染详情），这里只透传节点对象。
    if (options.onActivate) button.addEventListener("click", () => options.onActivate(node));
    nodeFragment.append(button);
  }
  refs.nodesEl.replaceChildren(nodeFragment);
  return { width, height };
}

/**
 * 为图谱滚动视口启用鼠标“拖拽平移”（把拖拽位移换算为 scrollLeft/scrollTop 的变化）。
 * 交互约定：
 * - 仅处理鼠标/笔指针（触摸交给浏览器原生惯性滚动）；
 * - 仅响应主键（鼠标左键），内容未溢出时不启用；
 * - 移动距离小于 5px 视为点击而非拖拽，保留节点点击操作；
 * - 超过阈值后进入 is-dragging 状态并调用 setPointerCapture，保证指针移出视口仍能持续拖动；
 * - 拖拽结束后在捕获阶段吞掉紧随其后的一次 click，防止误触节点或链接。
 * 幂等：通过 dataset.panReady 标记确保同一元素只绑定一次监听器。
 * @param {HTMLElement|null} scroll 可滚动视口元素（如 #overviewGraphScroll）。
 * @returns {void}
 */
export function enableGraphPan(scroll) {
  // 空元素或已初始化过的元素直接返回，避免重复绑定事件。
  if (!scroll || scroll.dataset.panReady === "1") return;
  scroll.dataset.panReady = "1";
  // 当前活动指针状态：pointerId 为 null 表示未按下；start* 记录按下时的指针位置与滚动偏移；moved 记录是否已越过拖拽阈值。
  let pointerId = null;
  let startX = 0;
  let startY = 0;
  let startLeft = 0;
  let startTop = 0;
  let moved = false;
  // 标记“刚结束一次拖拽”，用于在随后的 click 捕获阶段抑制误点击。
  let suppressClick = false;

  // 按下事件：过滤触摸与鼠标非左键；内容无需滚动时不进入拖拽；记录起点与当前滚动位置。
  scroll.addEventListener("pointerdown", (event) => {
    if (event.pointerType === "touch") return;
    if (event.pointerType === "mouse" && event.button !== 0) return;
    // 横纵都无溢出时拖拽没有意义（scrollWidth/scrollHeight 未超过可视尺寸）。
    if (scroll.scrollWidth <= scroll.clientWidth && scroll.scrollHeight <= scroll.clientHeight) return;
    pointerId = event.pointerId;
    startX = event.clientX;
    startY = event.clientY;
    startLeft = scroll.scrollLeft;
    startTop = scroll.scrollTop;
    moved = false;
  });

  // 移动事件：只跟踪已记录的同一指针；用欧氏距离判断是否超过 5px 拖拽阈值。
  scroll.addEventListener("pointermove", (event) => {
    if (pointerId === null || event.pointerId !== pointerId) return;
    const dx = event.clientX - startX;
    const dy = event.clientY - startY;
    if (!moved && Math.hypot(dx, dy) < 5) return;
    if (!moved) {
      // 首次越过阈值：进入拖拽态并捕获指针（合成事件可能不支持捕获，忽略异常）。
      moved = true;
      scroll.classList.add("is-dragging");
      try { scroll.setPointerCapture(pointerId); } catch { /* 合成事件上指针捕获可能失败，可安全忽略 */ }
    }
    // 内容跟随指针方向移动：指针右移 dx>0 时内容也应右移，因此 scrollLeft 减小 dx；y 方向同理。
    scroll.scrollLeft = startLeft - dx;
    scroll.scrollTop = startTop - dy;
    // 阻止文本选择或浏览器默认拖拽行为。
    event.preventDefault();
  });

  // 统一结束处理：pointerup 与 pointercancel 共用；仅当确实发生过拖拽时才清理状态并抑制随后 click。
  const finish = (event) => {
    if (pointerId === null) return;
    if (event && event.pointerId !== undefined && event.pointerId !== pointerId) return;
    const dragged = moved;
    pointerId = null;
    moved = false;
    // 未真正拖拽（只是按下并松开）时不设置点击抑制，保证节点点击正常触发。
    if (!dragged) return;
    scroll.classList.remove("is-dragging");
    try {
      if (scroll.hasPointerCapture(event.pointerId)) scroll.releasePointerCapture(event.pointerId);
    } catch { /* 释放捕获失败时忽略即可 */ }
    // 在下一轮事件循环（setTimeout 0）重置，使本次拖拽产生的 click 在捕获阶段被拦截。
    suppressClick = true;
    window.setTimeout(() => { suppressClick = false; }, 0);
  };
  scroll.addEventListener("pointerup", finish);
  scroll.addEventListener("pointercancel", finish);
  // 捕获阶段监听 click：若刚完成拖拽则阻止事件继续传播，避免松手位置恰好落在节点按钮上触发选中。
  scroll.addEventListener("click", (event) => {
    if (!suppressClick) return;
    event.preventDefault();
    event.stopPropagation();
    suppressClick = false;
  }, true);
  // 禁止浏览器原生拖拽（如拖动选中文本/图像产生的 ghost image）。
  scroll.addEventListener("dragstart", (event) => event.preventDefault());
}

/**
 * 将 payload 字段键名映射为中文显示标签，未知字段原样返回键名。
 * @param {string} key payload 字段名。
 * @returns {string} 中文标签或原键名。
 */
function labelForField(key) {
  return ({
    name: "名称", summary: "摘要", evidence: "证据 / PoC", detail: "详情",
    text: "内容", description: "描述", body: "正文",
  })[key] || key;
}

/**
 * 将一个 payload 字段渲染为详情面板中的 .graph-field 元素。
 * 渲染规则：
 * - null/undefined/空字符串不渲染，返回 null；
 * - 字符串直接作为纯文本正文（.graph-text）；
 * - 对象且包含字符串 poc 字段时：先展示 poc 文本，再把除 poc 外的其余键以格式化 JSON 追加到 pre；
 * - 其他对象/数组：整体 JSON.stringify(…, null, 2) 放入 pre 等宽展示。
 * @param {string} key 字段名（用于生成中文标签）。
 * @param {*} value 字段值。
 * @returns {HTMLElement|null} 渲染出的字段容器；值为空时返回 null。
 */
function renderPayloadField(key, value) {
  if (value === null || value === undefined || value === "") return null;
  const field = document.createElement("div");
  field.className = "graph-field";
  field.append(el("div", labelForField(key), "graph-field-label"));
  if (typeof value === "string") {
    field.append(el("div", value, "graph-text"));
  } else if (value && typeof value === "object" && typeof value.poc === "string") {
    // finding 的 evidence 常见结构：{ poc: "...", ...其他元数据 }，优先把 PoC 作为可读正文展示。
    field.append(el("div", value.poc, "graph-text"));
    // 复制对象并移除已展示的 poc，若仍有其他字段则美化输出剩余 JSON。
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
 * 将单个探索节点的详情渲染到指定容器中（完整图谱页与总览内嵌详情共用，保证两处展示一致）。
 * 结构：标题（类型 · #id）→ 基本信息 dl（类型/状态/优先级/来源/时间，可选继承来源）→
 * “探索内容”（按 finding 或普通节点选择字段顺序展示，缺省时显示摘要或“（空）”）→
 * “关联”（列出所有与节点相连的入边/出边及关系标签）→ 可折叠的“原始节点 JSON”。
 * 所有文本均通过 textContent 写入；payload 仅在解析成功时按字段展示。
 * @param {object} node 当前选中的探索节点。
 * @param {{edges?: object[]}|null|undefined} graph 完整图数据，用于查找关联边。
 * @param {HTMLElement} body 详情内容容器（如 #overviewNodeDetail）。
 * @param {HTMLElement|null} [titleNode] 详情标题元素（如 #overviewNodeDetailTitle）；为空时不更新标题。
 * @returns {void}
 */
export function renderExplorationDetail(node, graph, body, titleNode) {
  const kind = graphKind(node);
  // 未知节点类型回退为 intent 元数据，避免读取 undefined。
  const meta = GRAPH_KINDS[kind] || GRAPH_KINDS.intent;
  // 标题格式：中文类型名 + 节点编号。
  if (titleNode) titleNode.textContent = `${meta.label} · #${node.id}`;
  body.replaceChildren();
  // 基本信息键值表：使用 base.css 的 .kv 网格，并附加 graph-kv 控制外边距。
  const info = document.createElement("dl");
  info.className = "kv graph-kv";
  const rows = [
    ["类型", meta.label],
    ["状态", graphStateLabel(node)],
    ["优先级", node.priority ?? "—"],
    ["来源", node.origin || "—"],
    ["时间", node.ts ? beijingTime(node.ts) : "—"],
  ];
  // 跨任务继承的节点显示其源任务编号，帮助追溯节点来源。
  if (node.inherited && node.source_task_id) rows.push(["继承自", `#${node.source_task_id}`]);
  for (const [key, value] of rows) info.append(el("dt", key), el("dd", String(value)));
  body.append(info);

  // 探索内容区：根据节点类型决定字段展示顺序。
  const content = document.createElement("section");
  content.className = "graph-content";
  content.append(el("h4", "探索内容"));
  const payload = parsePayload(node.payload);
  if (payload) {
    // finding 优先展示漏洞名称/摘要/证据/详情；其他节点按通用叙述字段顺序展示。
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
    // payload 为对象但所有优先字段都为空时，回退到 nodeSummary 或空占位文本，避免内容区空白。
    if (!shown) content.append(el("p", nodeSummary(node) || "（空）", "graph-text"));
  } else {
    // payload 非 JSON 时直接按原始字符串（或空占位）展示。
    content.append(el("p", node.payload || "（空）", "graph-text"));
  }
  body.append(content);

  // 关联边区：筛选所有以当前节点为起点或终点的边，渲染为“关系标签 + #from → #to”。
  const related = (graph?.edges || []).filter((edge) => edge.src === node.id || edge.dst === node.id);
  if (related.length) {
    const section = document.createElement("section");
    section.className = "graph-content";
    section.append(el("h4", "关联"));
    const list = document.createElement("ul");
    list.className = "graph-rel-list";
    for (const edge of related) {
      const outgoing = edge.src === node.id;
      // 出边取 dst 作为另一端，入边取 src；方向仅影响显示顺序，关系本身无向展示。
      const other = outgoing ? edge.dst : edge.src;
      // 未知关系类型使用中性灰回退，保证仍能显示关系名。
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

  // 原始 JSON 折叠区：默认收起；payload 能解析为对象时格式化缩进展示，否则显示原始字符串。
  const raw = document.createElement("details");
  raw.className = "graph-raw";
  raw.append(el("summary", "原始节点 JSON"));
  const pre = document.createElement("pre");
  pre.textContent = payload ? JSON.stringify(payload, null, 2) : (node.payload || "");
  raw.append(pre);
  body.append(raw);
}

/**
 * 模块内部简易元素创建函数：创建指定标签、类名与文本内容的元素（比 dom.js 的 el 更严格，始终写入文本）。
 * @param {string} tag HTML 标签名。
 * @param {string} text 文本内容。
 * @param {string} [className] 可选类名。
 * @returns {HTMLElement} 新建元素。
 */
function el(tag, text, className) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  node.textContent = text;
  return node;
}
