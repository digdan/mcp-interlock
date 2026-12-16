/**
 * Tiny dependency-free SVG charts for the eval report. Colors come from CSS variables
 * defined by the report page (light and dark), so the same SVG works in both modes.
 */

export interface Pt { x: number; y: number; title?: string }

interface Axes { width?: number; height?: number; xLabel: string; yLabel: string; xMax?: number; yMax?: number; xFmt?: (v: number) => string; yFmt?: (v: number) => string }

const M = { top: 20, right: 150, bottom: 46, left: 56 };
const esc = (s: string) => s.replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" })[c]!);

function niceMax(v: number): number {
  if (v <= 0) return 1;
  const p = 10 ** Math.floor(Math.log10(v));
  for (const m of [1, 2, 4, 5, 8, 10]) if (m * p >= v) return m * p;
  return 10 * p;
}

function frame(a: Axes, xMax: number, yMax: number) {
  const W = a.width ?? 720, H = a.height ?? 340;
  const iw = W - M.left - M.right, ih = H - M.top - M.bottom;
  const sx = (v: number) => M.left + (v / xMax) * iw;
  const sy = (v: number) => M.top + ih - (v / yMax) * ih;
  const xf = a.xFmt ?? ((v: number) => String(v));
  const yf = a.yFmt ?? ((v: number) => String(v));
  let g = "";
  for (let i = 0; i <= 4; i++) {
    const yv = (yMax / 4) * i, y = sy(yv);
    g += `<line class="grid" x1="${M.left}" x2="${M.left + iw}" y1="${y}" y2="${y}"/>`;
    g += `<text class="tick" x="${M.left - 8}" y="${y + 4}" text-anchor="end">${esc(yf(yv))}</text>`;
  }
  for (let i = 0; i <= 5; i++) {
    const xv = (xMax / 5) * i;
    g += `<text class="tick" x="${sx(xv)}" y="${M.top + ih + 18}" text-anchor="middle">${esc(xf(xv))}</text>`;
  }
  g += `<line class="axis" x1="${M.left}" x2="${M.left + iw}" y1="${M.top + ih}" y2="${M.top + ih}"/>`;
  g += `<text class="axis-title" x="${M.left + iw / 2}" y="${H - 8}" text-anchor="middle">${esc(a.xLabel)}</text>`;
  g += `<text class="axis-title" transform="translate(14 ${M.top + ih / 2}) rotate(-90)" text-anchor="middle">${esc(a.yLabel)}</text>`;
  return { W, H, sx, sy, g, iw, ih };
}

/** Scatter of all operating points, the Pareto frontier as a line, and the chosen point highlighted. */
export function frontierChart(all: Pt[], frontier: Pt[], chosen: Pt, a: Axes): string {
  const xMax = a.xMax ?? 100;
  const yMax = a.yMax ?? niceMax(Math.max(...all.map((p) => p.y), chosen.y) * 1.1);
  const f = frame(a, xMax, yMax);
  let s = f.g;
  for (const p of all) s += `<circle class="dominated" cx="${f.sx(p.x)}" cy="${f.sy(p.y)}" r="3"><title>${esc(p.title ?? "")}</title></circle>`;
  const sorted = [...frontier].sort((p, q) => p.x - q.x);
  s += `<polyline class="s1-line" points="${sorted.map((p) => `${f.sx(p.x)},${f.sy(p.y)}`).join(" ")}"/>`;
  for (const p of sorted) s += `<circle class="s1-dot" cx="${f.sx(p.x)}" cy="${f.sy(p.y)}" r="4.5"><title>${esc(p.title ?? "")}</title></circle>`;
  s += `<circle class="s2-dot" cx="${f.sx(chosen.x)}" cy="${f.sy(chosen.y)}" r="6"><title>${esc(chosen.title ?? "")}</title></circle>`;
  s += `<text class="label" x="${f.sx(chosen.x) + 10}" y="${f.sy(chosen.y) - 8}">default thresholds</text>`;
  const last = sorted.at(-1);
  if (last) s += `<text class="label" x="${Math.min(f.sx(last.x) + 8, f.W - M.right + 8)}" y="${f.sy(last.y) + 4}">best trade-offs</text>`;
  s += `<g class="legend" transform="translate(${f.W - M.right + 16} ${M.top + 8})">` +
    `<circle class="s1-dot" cx="5" cy="0" r="4.5"/><text class="tick" x="16" y="4">frontier</text>` +
    `<circle class="dominated" cx="5" cy="20" r="3"/><text class="tick" x="16" y="24">other settings</text>` +
    `<circle class="s2-dot" cx="5" cy="40" r="6"/><text class="tick" x="16" y="44">default</text></g>`;
  return `<svg viewBox="0 0 ${f.W} ${f.H}" role="img" aria-label="${esc(a.yLabel)} against ${esc(a.xLabel)}" xmlns="http://www.w3.org/2000/svg"><style>${CHART_CSS}</style>${s}</svg>`;
}

/** Two series on one percentage axis, labeled at their ends. */
export function lineChart(series: Array<{ name: string; cls: "s1" | "s2" | "s3" | "s4"; pts: Pt[] }>, a: Axes): string {
  const xMax = a.xMax ?? Math.max(...series.flatMap((s) => s.pts.map((p) => p.x)));
  const yMax = a.yMax ?? niceMax(Math.max(...series.flatMap((s) => s.pts.map((p) => p.y))) * 1.1);
  const f = frame(a, xMax, yMax);
  let s = f.g;
  const ends: Array<{ y: number; name: string }> = [];
  for (const ser of series) {
    s += `<polyline class="${ser.cls}-line" points="${ser.pts.map((p) => `${f.sx(p.x)},${f.sy(p.y)}`).join(" ")}"/>`;
    for (const p of ser.pts) s += `<circle class="${ser.cls}-dot" cx="${f.sx(p.x)}" cy="${f.sy(p.y)}" r="4"><title>${esc(p.title ?? `${ser.name}: ${p.y.toFixed(1)}`)}</title></circle>`;
    const last = ser.pts.at(-1)!;
    ends.push({ y: f.sy(last.y), name: ser.name });
  }
  ends.sort((p, q) => p.y - q.y);
  for (let i = 1; i < ends.length; i++) if (ends[i]!.y - ends[i - 1]!.y < 16) ends[i]!.y = ends[i - 1]!.y + 16;
  for (const e of ends) s += `<text class="label" x="${M.left + f.iw + 10}" y="${e.y + 4}">${esc(e.name)}</text>`;
  return `<svg viewBox="0 0 ${f.W} ${f.H}" role="img" aria-label="${esc(series.map((x) => x.name).join(" and "))} over ${esc(a.xLabel)}" xmlns="http://www.w3.org/2000/svg"><style>${CHART_CSS}</style>${s}</svg>`;
}

export const CHART_CSS = `
:root{--surface:#fff;--page:#f9f9f9;--ink:#191919;--ink2:#666;--grid:#ebebeb;--s1:#257de0;--s2:#f47230;--s3:#00b894;--s4:#f2a600}
@media (prefers-color-scheme:dark){:root{--surface:#191919;--page:#0b0b0b;--ink:#efefef;--ink2:#9c9c9c;--grid:#2e2e2e;--s1:#338ced;--s2:#e76624;--s3:#00a888;--s4:#d28e05}}
svg{width:100%;height:auto;background:var(--surface);border-radius:12px}
.grid{stroke:var(--grid);stroke-width:1}.axis{stroke:var(--ink2);stroke-width:1}
.tick{fill:var(--ink2);font:12px system-ui,sans-serif}.axis-title{fill:var(--ink2);font:12.5px system-ui,sans-serif}
.label{fill:var(--ink);font:600 12.5px system-ui,sans-serif}
.s1-line{fill:none;stroke:var(--s1);stroke-width:2;stroke-linejoin:round}.s2-line{fill:none;stroke:var(--s2);stroke-width:2;stroke-linejoin:round}
.s1-dot{fill:var(--s1);stroke:var(--surface);stroke-width:2}.s2-dot{fill:var(--s2);stroke:var(--surface);stroke-width:2}
.s3-line{fill:none;stroke:var(--s3);stroke-width:2;stroke-linejoin:round}.s4-line{fill:none;stroke:var(--s4);stroke-width:2;stroke-linejoin:round}
.s3-dot{fill:var(--s3);stroke:var(--surface);stroke-width:2}.s4-dot{fill:var(--s4);stroke:var(--surface);stroke-width:2}
.dominated{fill:var(--ink2);opacity:.35}
circle:hover{opacity:1;stroke:var(--ink)}
`;
