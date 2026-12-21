/**
 * Openix Air Purifier Card: zero-dependency ES module for Home Assistant.
 *
 * - Winix C545 illustration that mirrors the real unit: air quality light bar,
 *   clean-air streams that speed up with the fan, PlasmaWave shimmer.
 * - One compact layout for phones (two or more purifiers per screen) that opens up
 *   on wide dashboards via container queries. The card sizes itself to its content.
 * - Built once, then patched in place: animations never restart on a state change.
 * - Follows the active Home Assistant theme (dark, light, flat or glass).
 */

const CARD_VERSION = "0.5.0";

const AQI_LABEL = { good: "Good", fair: "Fair", poor: "Poor", very_poor: "Very poor" };
const BRIGHTNESS_LEVELS = [
  { id: "off", label: "Off" },
  { id: "low", label: "Low" },
  { id: "medium", label: "Med" },
  { id: "high", label: "High" },
];

// flow: seconds per airflow cycle (0 = no flow), strength: stream opacity
const SPEEDS = {
  off: { label: "Off", flow: 0, strength: 0 },
  sleep: { label: "Sleep", flow: 5.4, strength: 0.34 },
  low: { label: "Low", flow: 3.3, strength: 0.56 },
  medium: { label: "Medium", flow: 2.1, strength: 0.74 },
  high: { label: "High", flow: 1.35, strength: 0.88 },
  turbo: { label: "Turbo", flow: 0.82, strength: 1 },
};

const MODES = [
  { id: "auto", label: "Auto", preset: "auto" },
  { id: "sleep", label: "Sleep", preset: "sleep" },
  { id: "low", label: "Low", percentage: 25 },
  { id: "medium", label: "Med", percentage: 50 },
  { id: "high", label: "High", percentage: 75 },
  { id: "turbo", label: "Turbo", percentage: 100 },
];

const PENDING_TIMEOUT_MS = 8000;

function fire(node, type, detail) {
  node.dispatchEvent(new CustomEvent(type, { detail, bubbles: true, composed: true }));
}

function buildHalftoneDots() {
  // C545 perforated front: 19 x 21 dots, thinning out toward the top and the edges
  const cols = 19;
  const rows = 21;
  const x0 = 56;
  const y0 = 104;
  const dx = (164 - x0) / (cols - 1);
  const dy = (228 - y0) / (rows - 1);
  const parts = [];
  for (let r = 0; r < rows; r++) {
    for (let c = 0; c < cols; c++) {
      const edge = Math.abs((c - (cols - 1) / 2) / ((cols - 1) / 2));
      let radius = 1.65;
      let opacity = 0.88;
      if (r < 5) {
        const hash = ((r * 37 + c * 19 + r * c * 7 + 3) % 13) / 13;
        if (hash < 0.16 + (4 - r) * 0.18 + edge * 0.22) continue;
        radius = 0.72 + r * 0.19;
        opacity = 0.42 + r * 0.1;
      } else if (edge > 0.9) {
        radius = 0.95;
        opacity = 0.56;
      } else if (edge > 0.76) {
        radius = 1.32;
        opacity = 0.76;
      }
      parts.push(
        `<circle cx="${(x0 + c * dx).toFixed(1)}" cy="${(y0 + r * dy).toFixed(1)}" r="${radius.toFixed(2)}" opacity="${opacity.toFixed(2)}"/>`
      );
    }
  }
  return parts.join("");
}

const HALFTONE_DOTS = buildHalftoneDots();

function buildC710Slats() {
  // C710/C610 360-degree cylindrical lower intake: 25 vertical slats with cosine foreshortening
  const count = 25;
  const cx = 110;
  const rxTop = 58.2;
  const rxBot = 60.2;
  const parts = [];
  for (let i = 0; i < count; i++) {
    const t = -1 + (2 * i) / (count - 1); // -1 .. +1
    const angle = t * (Math.PI * 0.44); // -79 deg .. +79 deg
    const s = Math.sin(angle);
    const c = Math.cos(angle);
    const x1 = cx + rxTop * s;
    const x2 = cx + rxBot * s;
    const y1 = 136 + 7.5 * c;
    const y2 = 231 + 10.5 * c;
    const width = Math.max(0.95, 2.35 * c);
    const opacity = 0.55 + 0.35 * c;
    parts.push(
      `<line x1="${x1.toFixed(1)}" y1="${y1.toFixed(1)}" x2="${x2.toFixed(1)}" y2="${y2.toFixed(1)}" stroke-width="${width.toFixed(2)}" opacity="${opacity.toFixed(2)}"/>`
    );
  }
  return parts.join("");
}

const C710_SLATS = buildC710Slats();

function c710Svg(uid, charcoal) {
  const body = charcoal
    ? ["#222933", "#39424f", "#2c3440", "#1b2129"]
    : ["#dfe4ec", "#ffffff", "#eff2f7", "#cfd6e0"];
  const rim = charcoal ? "rgba(255,255,255,0.12)" : "rgba(15,23,42,0.16)";
  const slatStroke = charcoal ? "#0d1117" : "#1c2430";
  const ventBg = charcoal ? "#11161d" : "#1b222c";
  const louver = charcoal ? "rgba(255,255,255,0.12)" : "rgba(255,255,255,0.16)";
  return `
    <svg class="ox-svg" viewBox="30 12 160 242" aria-hidden="true">
      <defs>
        <linearGradient id="${uid}-c710-body" x1="0" y1="0" x2="1" y2="0">
          <stop offset="0%" stop-color="${body[0]}"/>
          <stop offset="30%" stop-color="${body[1]}"/>
          <stop offset="72%" stop-color="${body[2]}"/>
          <stop offset="100%" stop-color="${body[3]}"/>
        </linearGradient>
      </defs>
      <ellipse class="ox-aura" cx="110" cy="58" rx="68" ry="28"/>
      <g class="ox-streams" fill="none" stroke-linecap="round">
        <path class="ox-stream" d="M88 48 C82 38 94 30 88 18" stroke-width="2.6"/>
        <path class="ox-stream s2" d="M110 46 C116 36 104 26 110 13" stroke-width="3"/>
        <path class="ox-stream s3" d="M132 48 C138 38 126 30 132 18" stroke-width="2.6"/>
      </g>
      <g class="ox-ions">
        <circle class="ox-ion" cx="98" cy="40" r="1.9"/>
        <circle class="ox-ion i2" cx="122" cy="38" r="2.2"/>
        <circle class="ox-ion i3" cx="110" cy="30" r="1.7"/>
      </g>
      <!-- Floor contact shadow -->
      <ellipse cx="110" cy="245" rx="62" ry="7.5" fill="rgba(0,0,0,0.16)"/>
      <!-- Cylindrical body (slight upward taper, rounded bottom curve) -->
      <path d="M52 58 L49 233 A61 11.5 0 0 0 171 233 L168 58 Z"
            fill="url(#${uid}-c710-body)" stroke="${rim}" stroke-width="1.2"/>
      <!-- 360-degree vertical slatted lower intake grille -->
      <g stroke="${slatStroke}" stroke-linecap="round">${C710_SLATS}</g>
      <!-- Subtle curved seam between solid upper cylinder & slatted lower intake -->
      <path d="M50.3 136 A59.7 8 0 0 0 169.7 136" fill="none" stroke="${rim}" stroke-width="0.9"/>
      <!-- Top recessed circular exhaust deck -->
      <ellipse cx="110" cy="58" rx="58" ry="10.5" fill="${charcoal ? "#2b333e" : "#eef2f6"}" stroke="${rim}" stroke-width="1.2"/>
      <ellipse cx="110" cy="58" rx="49" ry="7.8" fill="${ventBg}"/>
      <ellipse cx="110" cy="58" rx="33" ry="5.0" fill="none" stroke="${louver}" stroke-width="1"/>
      <ellipse cx="110" cy="58" rx="18" ry="2.7" fill="none" stroke="${louver}" stroke-width="1"/>
      <!-- Glowing circular top AQI LED ring -->
      <ellipse class="ox-led-ring" cx="110" cy="58" rx="52.5" ry="8.7" fill="none" stroke-width="2.4"/>
      <!-- Minimalist centered wordmark -->
      <text x="110" y="99" text-anchor="middle" font-family="system-ui, -apple-system, sans-serif"
            font-size="8.4" font-weight="700" letter-spacing="1.9"
            fill="${charcoal ? "rgba(226,232,240,0.44)" : "rgba(30,41,59,0.54)"}">WINIX</text>
      <text x="110" y="108" text-anchor="middle" font-family="system-ui, -apple-system, sans-serif"
            font-size="4.3" font-weight="600" letter-spacing="0.8"
            fill="${charcoal ? "rgba(226,232,240,0.28)" : "rgba(30,41,59,0.34)"}">PLASMAWAVE</text>
    </svg>`;
}

function isCylinderModel(model, styleOverride) {
  if (styleOverride === "cylinder") return true;
  if (styleOverride === "flat") return false;
  return typeof model === "string" && /^(c[67]10|t500|t800|t810|t1000|tower|zero_?compact)/i.test(model);
}

function purifierSvg(uid, charcoal, model, styleOverride) {
  if (isCylinderModel(model, styleOverride)) {
    return c710Svg(uid, charcoal);
  }
  const body = charcoal ? ["#38414e", "#2b333e", "#1e242d"] : ["#f7f8fa", "#eceff4", "#dfe4ec"];
  const hood = charcoal ? ["#465161", "#333c48"] : ["#ffffff", "#f1f4f8"];
  const rim = charcoal ? "rgba(255,255,255,0.10)" : "rgba(15,23,42,0.16)";
  return `
    <svg class="ox-svg" viewBox="30 12 160 242" aria-hidden="true">
      <defs>
        <linearGradient id="${uid}-body" x1="0" y1="0" x2="1" y2="1">
          <stop offset="0%" stop-color="${body[0]}"/>
          <stop offset="55%" stop-color="${body[1]}"/>
          <stop offset="100%" stop-color="${body[2]}"/>
        </linearGradient>
        <linearGradient id="${uid}-hood" x1="0" y1="0" x2="0" y2="1">
          <stop offset="0%" stop-color="${hood[0]}"/>
          <stop offset="100%" stop-color="${hood[1]}"/>
        </linearGradient>
      </defs>
      <ellipse class="ox-aura" cx="110" cy="66" rx="70" ry="34"/>
      <g class="ox-streams" fill="none" stroke-linecap="round">
        <path class="ox-stream" d="M86 52 C80 42 92 34 86 22" stroke-width="2.6"/>
        <path class="ox-stream s2" d="M110 50 C116 40 104 30 110 16" stroke-width="3"/>
        <path class="ox-stream s3" d="M134 52 C140 42 128 34 134 22" stroke-width="2.6"/>
      </g>
      <g class="ox-ions">
        <circle class="ox-ion" cx="98" cy="44" r="1.9"/>
        <circle class="ox-ion i2" cx="122" cy="42" r="2.2"/>
        <circle class="ox-ion i3" cx="110" cy="34" r="1.7"/>
      </g>
      <ellipse cx="110" cy="247" rx="66" ry="6" fill="rgba(0,0,0,0.14)"/>
      <rect x="61" y="236" width="13" height="9" rx="3" fill="${charcoal ? "#1a2028" : "#c6cdd7"}"/>
      <rect x="146" y="236" width="13" height="9" rx="3" fill="${charcoal ? "#1a2028" : "#c6cdd7"}"/>
      <rect x="44" y="54" width="132" height="186" rx="18" fill="url(#${uid}-body)" stroke="${rim}" stroke-width="1.2"/>
      <path d="M45.5 72 Q45.5 54.5 63 54.5 L157 54.5 Q174.5 54.5 174.5 72 L174.5 76 L45.5 76 Z" fill="url(#${uid}-hood)"/>
      <line x1="47" y1="74" x2="173" y2="74" stroke="${rim}" stroke-width="1"/>
      <rect x="62" y="58.5" width="46" height="3" rx="1.5" fill="${charcoal ? "rgba(0,0,0,0.35)" : "rgba(15,23,42,0.08)"}"/>
      <rect class="ox-led" x="128" y="61" width="24" height="3.8" rx="1.9"/>
      <circle class="ox-pip ox-pip-power" cx="116" cy="67.5" r="1.2"/>
      <circle class="ox-pip ox-pip-auto" cx="124" cy="67.5" r="1.2"/>
      <circle class="ox-pip ox-pip-plasma" cx="132" cy="67.5" r="1.2"/>
      <circle class="ox-pip ox-pip-link" cx="140" cy="67.5" r="1.2"/>
      <rect x="157" y="65.5" width="3.5" height="2.2" rx="1" fill="${charcoal ? "#0f172a" : "#334155"}" opacity="0.7"/>
      <text x="110" y="92" text-anchor="middle" font-family="system-ui, -apple-system, sans-serif"
            font-size="8.2" font-weight="700" letter-spacing="1.8"
            fill="${charcoal ? "rgba(226,232,240,0.42)" : "rgba(30,41,59,0.52)"}">WINIX</text>
      <g fill="${charcoal ? "#0d1117" : "#1c2430"}">${HALFTONE_DOTS}</g>
      <line x1="46.5" y1="74" x2="46.5" y2="224" stroke="rgba(255,255,255,0.36)" stroke-width="1"/>
    </svg>`;
}

const STYLES = `
:host {
  display: block;
  container-type: inline-size;
  --ox-accent: #38bdf8;
  --ox-accent-ink: #062134;
  --ox-good: #38bdf8;
  --ox-fair: #f59e0b;
  --ox-poor: #ef4444;
  --ox-ok: #43a96a;
  --ox-idle: color-mix(in srgb, var(--primary-text-color) 32%, transparent);
  --ox-surface: color-mix(in srgb, var(--primary-text-color) 4.5%, transparent);
  --ox-surface-hover: color-mix(in srgb, var(--primary-text-color) 8.5%, transparent);
  --ox-border: color-mix(in srgb, var(--primary-text-color) 10%, transparent);
  --ox-border-strong: color-mix(in srgb, var(--primary-text-color) 18%, transparent);
  --ox-track: color-mix(in srgb, var(--primary-text-color) 18%, transparent);
  --ox-radius: var(--ha-card-border-radius, 14px);
  --ox-ease: cubic-bezier(0.16, 1, 0.3, 1);
  --ox-aqi: var(--ox-idle);
}
:host([data-theme="light"]) {
  --ox-accent: #0284c7;
  --ox-accent-ink: #ffffff;
  --ox-good: #0284c7;
  --ox-fair: #b45309;
  --ox-poor: #dc2626;
  --ox-ok: #2f855a;
  --ox-surface: color-mix(in srgb, var(--primary-text-color) 3.8%, transparent);
  --ox-surface-hover: color-mix(in srgb, var(--primary-text-color) 7.5%, transparent);
  --ox-border: color-mix(in srgb, var(--primary-text-color) 11%, transparent);
}
:host([data-aqi="good"]) { --ox-aqi: var(--ox-good); }
:host([data-aqi="fair"]) { --ox-aqi: var(--ox-fair); }
:host([data-aqi="poor"]) { --ox-aqi: var(--ox-poor); }
:host([data-aqi="very_poor"]) { --ox-aqi: var(--ox-poor); }
.ox-bright-row { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 6px; margin-top: 8px; }
.ox-bright-btn { appearance: none; border: 1px solid var(--ox-border); background: var(--ox-surface); color: var(--primary-text-color); border-radius: 10px; padding: 7px 6px; font: inherit; font-size: 0.82rem; font-weight: 500; cursor: pointer; }
.ox-bright-btn[aria-checked="true"] { background: var(--ox-accent); color: var(--ox-accent-ink); border-color: transparent; font-weight: 600; }
.ox-bright-btn:disabled { opacity: 0.45; cursor: default; }

*, *::before, *::after { box-sizing: border-box; }

ha-card {
  overflow: hidden;
  border-radius: var(--ox-radius);
  font-family: var(--ha-font-family-body, var(--paper-font-body1_-_font-family, Roboto, system-ui, sans-serif));
  color: var(--primary-text-color);
  max-width: 100%;
}
.ox-shell {
  display: grid;
  grid-template-columns: minmax(0, 1fr);
  gap: 14px;
  padding: 16px;
}

/* Header */
.ox-header { display: flex; align-items: center; gap: 12px; min-width: 0; }
.ox-heading { min-width: 0; flex: 1; }
.ox-title {
  margin: 0;
  font-size: 16px;
  font-weight: 600;
  line-height: 1.25;
  letter-spacing: -0.01em;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
.ox-subtitle {
  margin: 3px 0 0;
  display: flex;
  align-items: center;
  gap: 7px;
  min-width: 0;
  font-size: 13px;
  line-height: 1.3;
  color: var(--secondary-text-color);
}
.ox-subtext { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.ox-dot {
  width: 8px;
  height: 8px;
  border-radius: 50%;
  flex-shrink: 0;
  background: var(--ox-idle);
  transition: background 240ms ease;
}
:host([data-power="on"]) .ox-dot { background: var(--ox-aqi); }
:host([data-link="offline"]) .ox-dot,
:host([data-link="missing"]) .ox-dot { background: var(--error-color, #ef4444); }

.ox-icon-btn {
  appearance: none;
  border: 1px solid var(--ox-border);
  background: var(--ox-surface);
  color: var(--primary-text-color);
  width: 44px;
  height: 44px;
  border-radius: 13px;
  display: grid;
  place-items: center;
  padding: 0;
  cursor: pointer;
  flex-shrink: 0;
  transition: background 150ms ease, border-color 150ms ease, color 150ms ease, transform 120ms ease;
}
.ox-icon-btn:hover:not(:disabled) { background: var(--ox-surface-hover); border-color: var(--ox-border-strong); }
.ox-icon-btn:active:not(:disabled) { transform: scale(0.95); }
.ox-power[aria-pressed="true"] {
  background: color-mix(in srgb, var(--ox-accent) 16%, transparent);
  border-color: color-mix(in srgb, var(--ox-accent) 42%, transparent);
  color: var(--ox-accent);
}
.ox-power[aria-pressed="true"]:hover:not(:disabled) {
  background: color-mix(in srgb, var(--ox-accent) 24%, transparent);
  border-color: color-mix(in srgb, var(--ox-accent) 60%, transparent);
}

/* Body: illustration + facts */
.ox-body {
  display: grid;
  grid-template-columns: 88px minmax(0, 1fr);
  align-items: center;
  gap: 14px;
  min-width: 0;
}
.ox-stage {
  appearance: none;
  border: 0;
  background: transparent;
  padding: 0;
  margin: 0;
  width: 100%;
  cursor: pointer;
  border-radius: 14px;
  transition: transform 180ms var(--ox-ease), opacity 240ms ease;
}
.ox-stage:hover { transform: translateY(-2px); }
.ox-stage:active { transform: scale(0.98); }
:host(:not([data-power="on"])) .ox-stage { opacity: 0.86; }
:host([data-link="offline"]) .ox-stage,
:host([data-link="missing"]) .ox-stage { opacity: 0.5; filter: grayscale(0.5); }
.ox-svg { display: block; width: 100%; height: auto; overflow: visible; }

.ox-aura { fill: var(--ox-aqi); opacity: 0; filter: blur(16px); transition: opacity 400ms ease, fill 400ms ease; }
:host([data-power="on"]) .ox-aura { opacity: 0.32; }
:host([data-mode="sleep"]) .ox-aura { opacity: 0.12; }

.ox-led { fill: var(--ox-idle); transition: fill 300ms ease, opacity 300ms ease; }
:host([data-power="on"]) .ox-led { fill: var(--ox-aqi); filter: drop-shadow(0 0 3px var(--ox-aqi)); }
:host([data-mode="sleep"]) .ox-led { opacity: 0.5; filter: none; }

.ox-led-ring { stroke: var(--ox-idle); opacity: 0.4; transition: stroke 300ms ease, opacity 300ms ease; }
:host([data-power="on"]) .ox-led-ring { stroke: var(--ox-aqi); opacity: 0.95; filter: drop-shadow(0 0 3px var(--ox-aqi)); }
:host([data-power="on"][data-brightness="medium"]) .ox-led-ring { opacity: 0.72; }
:host([data-power="on"][data-brightness="low"]) .ox-led-ring { opacity: 0.45; filter: none; }
:host([data-power="on"][data-brightness="off"]) .ox-led-ring,
:host([data-mode="sleep"]) .ox-led-ring { opacity: 0.12; filter: none; }

.ox-pip { fill: color-mix(in srgb, #94a3b8 34%, transparent); transition: fill 240ms ease; }
:host([data-power="on"]) .ox-pip-power { fill: #94a3b8; }
:host([data-power="on"][data-mode="auto"]) .ox-pip-auto { fill: var(--ox-aqi); }
:host([data-power="on"][data-plasma="on"]) .ox-pip-plasma { fill: var(--ox-good); }
:host([data-link="ok"]) .ox-pip-link { fill: var(--ox-good); }

.ox-streams { stroke: var(--ox-aqi); opacity: 0; transition: opacity 400ms ease; }
:host([data-power="on"]) .ox-streams { opacity: var(--ox-flow-strength, 0.7); }
.ox-stream { stroke-dasharray: 18 60; stroke-dashoffset: 18; animation: ox-flow var(--ox-flow, 2.2s) linear infinite; animation-play-state: paused; }
:host([data-power="on"]) .ox-stream { animation-play-state: running; }
.ox-stream.s2 { animation-delay: calc(var(--ox-flow, 2.2s) * -0.33); }
.ox-stream.s3 { animation-delay: calc(var(--ox-flow, 2.2s) * -0.66); }

.ox-ions { fill: var(--ox-good); display: none; }
:host([data-power="on"][data-plasma="on"]) .ox-ions { display: inline; }
.ox-ion { opacity: 0; animation: ox-ion 2.6s ease-in-out infinite; }
.ox-ion.i2 { animation-delay: -0.9s; }
.ox-ion.i3 { animation-delay: -1.7s; }

@keyframes ox-flow {
  0% { stroke-dashoffset: 18; opacity: 0; }
  25% { opacity: 1; }
  70% { opacity: 1; }
  100% { stroke-dashoffset: -36; opacity: 0; }
}
@keyframes ox-ion {
  0% { transform: translateY(6px); opacity: 0; }
  35% { opacity: 0.9; }
  100% { transform: translateY(-12px); opacity: 0; }
}
@keyframes ox-pulse {
  0%, 100% { opacity: 1; }
  50% { opacity: 0.55; }
}

.ox-facts {
  display: grid;
  min-width: 0;
  padding: 2px 12px;
  border-radius: 12px;
  background: var(--ox-surface);
}
.ox-fact {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  min-height: 42px;
  min-width: 0;
  font-size: 14px;
  line-height: 1.3;
}
.ox-fact + .ox-fact { border-top: 1px solid var(--ox-border); }
.ox-fact[hidden], .ox-facts[hidden] { display: none; }
.ox-fact-label { color: var(--secondary-text-color); min-width: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.ox-fact-value {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  font-weight: 600;
  font-variant-numeric: tabular-nums;
  white-space: nowrap;
}
.ox-aq-dot { width: 8px; height: 8px; border-radius: 50%; background: var(--ox-aqi); transition: background 240ms ease; }
:host(:not([data-power="on"])) .ox-aq-value { color: var(--secondary-text-color); font-weight: 500; }
:host(:not([data-power="on"])) .ox-aq-dot { background: var(--ox-idle); }

.ox-meter { display: block; width: 44px; height: 5px; border-radius: 999px; background: var(--ox-track); overflow: hidden; }
.ox-meter-fill { display: block; height: 100%; border-radius: inherit; background: var(--ox-ok); transition: width 320ms var(--ox-ease), background 240ms ease; }
.ox-fact[data-level="low"] .ox-meter-fill { background: var(--ox-fair); }
.ox-fact[data-level="replace"] .ox-meter-fill { background: var(--ox-poor); }
.ox-fact[data-level="replace"] .ox-filter-value { color: var(--ox-poor); }

.ox-switch {
  appearance: none;
  border: 0;
  padding: 0;
  margin: 0;
  position: relative;
  width: 48px;
  height: 28px;
  border-radius: 999px;
  background: var(--ox-track);
  cursor: pointer;
  flex-shrink: 0;
  transition: background 180ms var(--ox-ease);
}
.ox-switch::before { content: ""; position: absolute; inset: -8px 0; }
.ox-switch::after {
  content: "";
  position: absolute;
  top: 3px;
  left: 3px;
  width: 22px;
  height: 22px;
  border-radius: 50%;
  background: #ffffff;
  box-shadow: 0 1px 3px rgba(0, 0, 0, 0.32);
  transition: transform 180ms var(--ox-ease);
}
.ox-switch[aria-checked="true"] { background: var(--ox-accent); }
.ox-switch[aria-checked="true"]::after { transform: translateX(20px); }

/* Mode selector */
.ox-modes {
  display: grid;
  grid-template-columns: repeat(6, minmax(0, 1fr));
  gap: 4px;
  padding: 4px;
  border-radius: 14px;
  background: var(--ox-surface);
}
.ox-mode {
  appearance: none;
  position: relative;
  border: 0;
  background: transparent;
  color: var(--primary-text-color);
  min-height: 40px;
  min-width: 0;
  padding: 0 2px;
  border-radius: 10px;
  font: inherit;
  font-size: 13px;
  font-weight: 600;
  white-space: nowrap;
  cursor: pointer;
  transition: background 160ms ease, color 160ms ease, transform 110ms ease;
}
.ox-mode:hover:not(:disabled):not([aria-checked="true"]) { background: var(--ox-surface-hover); }
.ox-mode:active:not(:disabled) { transform: scale(0.96); }
.ox-mode[aria-checked="true"] { background: var(--ox-accent); color: var(--ox-accent-ink); }
/* In Auto, a small mark shows the speed the purifier picked */
.ox-mode[data-running="true"]::after {
  content: "";
  position: absolute;
  left: 50%;
  bottom: 5px;
  width: 4px;
  height: 4px;
  margin-left: -2px;
  border-radius: 50%;
  background: var(--ox-accent);
}

.ox-icon-btn:disabled, .ox-mode:disabled, .ox-switch:disabled { opacity: 0.42; cursor: not-allowed; }
.ox-icon-btn:focus-visible, .ox-mode:focus-visible, .ox-switch:focus-visible,
.ox-stage:focus-visible, .ox-link:focus-visible {
  outline: 2px solid var(--ox-accent);
  outline-offset: 2px;
}
.is-pending { animation: ox-pulse 900ms ease-in-out infinite; }

@container (min-width: 460px) {
  .ox-shell { gap: 16px; padding: 20px; }
  .ox-title { font-size: 18px; letter-spacing: -0.015em; }
  .ox-body { grid-template-columns: 120px minmax(0, 1fr); gap: 20px; }
  .ox-fact { min-height: 46px; }
  .ox-mode { min-height: 42px; font-size: 14px; }
  .ox-meter { width: 72px; }
}
@container (max-width: 299px) {
  .ox-shell { padding: 12px; gap: 12px; }
  .ox-body { grid-template-columns: minmax(0, 1fr); }
  .ox-stage { max-width: 104px; margin: 0 auto; }
  .ox-modes { grid-template-columns: repeat(3, minmax(0, 1fr)); }
}

/* Details sheet (native dialog: top layer, so it is never clipped by the card) */
.ox-sheet {
  width: min(420px, calc(100vw - 32px));
  max-width: 100%;
  max-height: min(86dvh, 640px);
  padding: 0;
  border: 1px solid var(--ox-border);
  border-radius: 20px;
  color: var(--primary-text-color);
  background:
    linear-gradient(var(--ha-card-background, transparent), var(--ha-card-background, transparent)),
    var(--primary-background-color, #111418);
  box-shadow: 0 24px 48px rgba(0, 0, 0, 0.42);
  font-family: var(--ha-font-family-body, var(--paper-font-body1_-_font-family, Roboto, system-ui, sans-serif));
  overflow: hidden;
  outline: none;
}
.ox-sheet::backdrop { background: rgba(6, 10, 16, 0.6); backdrop-filter: blur(6px); }
.ox-sheet-body {
  display: grid;
  gap: 14px;
  padding: 18px;
  max-height: min(86dvh, 640px);
  overflow-y: auto;
  overflow-x: hidden;
}
.ox-sheet-head { display: flex; align-items: center; justify-content: space-between; gap: 12px; min-width: 0; }
.ox-sheet-title { margin: 0; font-size: 18px; font-weight: 600; line-height: 1.25; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.ox-sheet .ox-facts { padding: 2px 14px; }
.ox-sheet .ox-fact-label { white-space: normal; }
.ox-link {
  appearance: none;
  border: 1px solid var(--ox-border);
  background: var(--ox-surface);
  color: var(--primary-text-color);
  min-height: 44px;
  border-radius: 12px;
  font: inherit;
  font-size: 14px;
  font-weight: 600;
  cursor: pointer;
  transition: background 150ms ease, border-color 150ms ease;
}
.ox-link:hover { background: var(--ox-surface-hover); border-color: var(--ox-border-strong); }
@media (max-width: 680px) {
  .ox-sheet {
    width: 100%;
    max-width: 100%;
    margin: auto 0 0;
    border-radius: 20px 20px 0 0;
    border-bottom: 0;
  }
  .ox-sheet-body { padding-bottom: max(18px, env(safe-area-inset-bottom)); }
}

@media (prefers-reduced-motion: reduce) {
  .ox-stream, .ox-ion, .is-pending { animation: none !important; }
  .ox-stream { stroke-dasharray: none; stroke-dashoffset: 0; opacity: 0.4; }
  .ox-stage, .ox-icon-btn, .ox-mode { transition: none; }
}
`;

const POWER_ICON =
  '<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M18.36 6.64a9 9 0 1 1-12.73 0"/><line x1="12" y1="2" x2="12" y2="12"/></svg>';
const CLOSE_ICON =
  '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" aria-hidden="true"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg>';

class OpenixCard extends HTMLElement {
  constructor() {
    super();
    this.attachShadow({ mode: "open" });
    this._config = {};
    this._hass = null;
    this._el = null;
    this._siblings = null;
    this._entitiesRef = null;
    this._seen = new Map();
    this._pending = null;
    this._pendingTimer = null;
    this._uid = "ox" + Math.random().toString(36).slice(2, 7);
  }

  static getConfigElement() {
    return document.createElement("openix-card-editor");
  }

  static getStubConfig(hass) {
    const entities = hass?.entities || {};
    const fan = Object.keys(hass?.states || {}).find(
      (id) => id.startsWith("fan.") && entities[id]?.platform === "openix"
    );
    return { entity: fan || "fan.winix_c545" };
  }

  setConfig(config) {
    if (!config || !config.entity) {
      throw new Error("Select an Openix purifier.");
    }
    this._config = { finish: "white", show_filter: true, show_plasmawave: true, ...config };
    this._siblings = null;
    this._seen.clear();
    this._build();
    this._update();
  }

  set hass(hass) {
    const first = !this._hass;
    this._hass = hass;
    if (hass.entities !== this._entitiesRef) {
      this._entitiesRef = hass.entities;
      this._siblings = null;
    }
    // Home Assistant calls this for every state change in the house: only react to ours
    let changed = first || this._siblings === null;
    const dark = Boolean(hass.themes?.darkMode);
    if (dark !== this._dark) {
      this._dark = dark;
      changed = true;
    }
    for (const id of Object.values(this._getSiblings())) {
      if (typeof id !== "string") continue;
      const state = hass.states[id];
      if (this._seen.get(id) !== state) {
        this._seen.set(id, state);
        changed = true;
      }
    }
    if (changed) {
      this._reconcilePending();
      this._update();
    }
  }

  getCardSize() {
    return 6;
  }

  getGridOptions() {
    // rows "auto": the card sets its own height, so stacked cards can never overlap
    return { columns: 12, rows: "auto", min_columns: 6 };
  }

  disconnectedCallback() {
    this._clearPending();
    if (this._el?.sheet.open) this._el.sheet.close();
  }

  // ---------------------------------------------------------------- data

  _getSiblings() {
    if (this._siblings) return this._siblings;
    const fanId = this._config.entity;
    const out = { fan: fanId };
    const entities = this._hass?.entities || {};
    const deviceId = entities[fanId]?.device_id;
    out.deviceId = deviceId ? { id: deviceId } : null;
    if (deviceId) {
      const sensorKeys = {
        air_quality: "airQuality",
        air_quality_raw: "airRaw",
        pm25: "pm25",
        air_purification_index: "api",
        ambient_light: "ambientLight",
        filter_life: "filterLife",
        filter_hours: "filterHours",
      };
      for (const [eid, meta] of Object.entries(entities)) {
        if (meta?.device_id !== deviceId) continue;
        const key = meta.translation_key || "";
        if (eid.startsWith("switch.")) {
          if (key === "plasmawave") out.plasmawave = eid;
          else if (key === "restore_after_power_loss") out.restore = eid;
          else if (key === "sleep_mode") out.sleep = eid;
          else if (key === "child_lock") out.childLock = eid;
        } else if (eid.startsWith("select.") && key === "display_brightness") {
          out.brightness = eid;
        } else if (eid.startsWith("sensor.") && sensorKeys[key]) {
          out[sensorKeys[key]] = eid;
        } else if (eid.startsWith("binary_sensor.")) {
          if (key === "connected") out.connected = eid;
          else if (key === "filter_replacement") out.filterAlert = eid;
        }
      }
    }
    this._siblings = out;
    return out;
  }

  _model() {
    const hass = this._hass;
    const sib = this._getSiblings();
    const states = hass?.states || {};
    const fan = states[sib.fan];
    const name = this._config.name || fan?.attributes?.friendly_name || "Air purifier";
    if (!fan) {
      return { name, link: hass ? "missing" : "ok", on: false, modeId: null, speed: "off", sib };
    }

    const attrs = fan.attributes || {};
    const raw = (id) => {
      const st = id ? states[id] : null;
      return st && st.state !== "unavailable" && st.state !== "unknown" ? st.state : null;
    };
    const num = (id) => {
      const value = raw(id);
      const n = value === null ? NaN : Number(value);
      return Number.isFinite(n) ? n : null;
    };

    let link = "ok";
    if (fan.state === "unavailable") link = "offline";
    else if (sib.connected && states[sib.connected]?.state === "off") link = "reconnecting";
    else if (fan.state === "unknown") link = "syncing";

    let on = fan.state === "on";
    let speed = on ? attrs.fan_speed || "low" : "off";
    let auto = on && (attrs.preset_mode === "auto" || attrs.operating_mode === "auto");
    let plasma = sib.plasmawave ? states[sib.plasmawave]?.state === "on" : Boolean(attrs.plasmawave);
    let restore = sib.restore ? states[sib.restore]?.state === "on" : null;
    let childLock = sib.childLock ? states[sib.childLock]?.state === "on" : null;
    let brightness = sib.brightness ? raw(sib.brightness) : attrs.display_brightness ?? null;

    // Optimistic state: a tap shows its result at once, the purifier confirms ~100 ms later
    const p = this._pending;
    if (p && link === "ok") {
      if (p.kind === "power") {
        on = p.value;
        if (!on) speed = "off";
        else if (speed === "off") speed = "low";
      } else if (p.kind === "mode") {
        on = true;
        auto = p.value === "auto";
        if (p.value === "sleep") plasma = false;
        if (p.value !== "auto") speed = p.value;
        else if (speed === "off" || speed === "sleep") speed = "low";
      } else if (p.kind === "plasma") {
        plasma = p.value;
      } else if (p.kind === "restore") {
        restore = p.value;
      } else if (p.kind === "childLock") {
        childLock = p.value;
      } else if (p.kind === "brightness") {
        brightness = p.value;
      }
    }

    const aqiState = raw(sib.airQuality) ?? attrs.air_quality;
    const filterLife = num(sib.filterLife) ?? (typeof attrs.filter_life_percent === "number" ? attrs.filter_life_percent : null);
    const filterAlert = sib.filterAlert
      ? states[sib.filterAlert]?.state === "on"
      : filterLife !== null && filterLife <= 0;
    const device = sib.deviceId ? hass.devices?.[sib.deviceId.id] : null;

    return {
      name,
      link,
      on,
      speed,
      // Auto wins: in a dark room the purifier runs Auto at its sleep speed by itself
      modeId: !on ? null : auto ? "auto" : speed === "sleep" ? "sleep" : speed,
      plasma,
      restore,
      childLock,
      brightness,
      aqi: AQI_LABEL[aqiState] ? aqiState : null,
      airRaw: num(sib.airRaw),
      pm25: num(sib.pm25) ?? (typeof attrs.pm25 === "number" ? attrs.pm25 : null),
      api: num(sib.api) ?? (typeof attrs.air_purification_index === "number" ? attrs.air_purification_index : null),
      ambientLight: num(sib.ambientLight),
      filterLife: filterLife === null ? null : Math.max(0, Math.min(100, Math.round(filterLife))),
      filterHours: num(sib.filterHours),
      filterAlert,
      latencyMs: typeof attrs.last_command_latency_ms === "number" ? attrs.last_command_latency_ms : null,
      firmware: device?.sw_version || null,
      model: this._config.model || device?.model || "C545",
      sib,
    };
  }

  _statusText(m) {
    if (m.link === "missing") return "Entity not found";
    if (m.link === "offline") return "Offline";
    if (m.link === "reconnecting") return "Reconnecting…";
    if (m.link === "syncing") return "Connecting…";
    if (!m.on) return "Off";
    if (m.modeId === "sleep") return "Sleep";
    const speed = SPEEDS[m.speed]?.label || "";
    if (m.modeId === "auto" && m.speed === "sleep") return "Auto, sleep speed (room is dark)";
    return m.modeId === "auto" ? `Auto, ${speed.toLowerCase()}` : speed;
  }

  // ---------------------------------------------------------------- actions

  _setPending(pending) {
    this._clearPending();
    this._pending = pending;
    this._pendingTimer = setTimeout(() => {
      this._pending = null;
      this._pendingTimer = null;
      this._update();
    }, PENDING_TIMEOUT_MS);
    this._update();
  }

  _clearPending() {
    this._pending = null;
    if (this._pendingTimer) {
      clearTimeout(this._pendingTimer);
      this._pendingTimer = null;
    }
  }

  _reconcilePending() {
    const p = this._pending;
    if (!p) return;
    const sib = this._getSiblings();
    const states = this._hass?.states || {};
    const fan = states[sib.fan];
    if (!fan) return;
    const attrs = fan.attributes || {};
    let matched = false;
    if (p.kind === "power") {
      matched = (fan.state === "on") === p.value;
    } else if (p.kind === "mode") {
      if (p.value === "auto") {
        matched = fan.state === "on" && attrs.preset_mode === "auto";
      } else {
        // Sleep and the fixed speeds all show up as the fan_speed attribute
        matched = fan.state === "on" && attrs.preset_mode !== "auto" && attrs.fan_speed === p.value;
      }
    } else if (p.kind === "plasma") {
      matched = (states[sib.plasmawave]?.state === "on") === p.value;
    } else if (p.kind === "restore") {
      matched = (states[sib.restore]?.state === "on") === p.value;
    } else if (p.kind === "childLock") {
      matched = (states[sib.childLock]?.state === "on") === p.value;
    } else if (p.kind === "brightness") {
      matched = states[sib.brightness]?.state === p.value;
    }
    if (matched) this._clearPending();
  }

  _call(domain, service, data, pending) {
    if (!this._hass) return;
    this._setPending(pending);
    // Home Assistant shows the error toast itself; we only roll the optimistic state back
    Promise.resolve(this._hass.callService(domain, service, data)).catch(() => {
      if (this._pending === pending) {
        this._clearPending();
        this._update();
      }
    });
  }

  _togglePower() {
    const m = this._model();
    if (m.link !== "ok") return;
    const target = !m.on;
    this._call("fan", target ? "turn_on" : "turn_off", { entity_id: m.sib.fan }, { kind: "power", value: target });
  }

  _selectMode(mode) {
    const m = this._model();
    if (m.link !== "ok") return;
    const pending = { kind: "mode", value: mode.id };
    if (mode.id === "sleep" && m.sib.sleep) {
      // Sleep is its own switch entity (kept out of the fan's presets for HomeKit)
      this._call("switch", "turn_on", { entity_id: m.sib.sleep }, pending);
    } else if (mode.preset) {
      this._call("fan", "set_preset_mode", { entity_id: m.sib.fan, preset_mode: mode.preset }, pending);
    } else {
      this._call("fan", "set_percentage", { entity_id: m.sib.fan, percentage: mode.percentage }, pending);
    }
  }

  _toggleSwitch(kind) {
    const m = this._model();
    const entityId =
      kind === "plasma" ? m.sib.plasmawave : kind === "childLock" ? m.sib.childLock : m.sib.restore;
    if (!entityId) return;
    if (kind === "plasma" && (m.link !== "ok" || !m.on)) return;
    if (kind === "childLock" && m.link !== "ok") return;
    const current = kind === "plasma" ? m.plasma : kind === "childLock" ? m.childLock : m.restore;
    const target = !current;
    this._call("switch", target ? "turn_on" : "turn_off", { entity_id: entityId }, { kind, value: target });
  }

  _selectBrightness(level) {
    const m = this._model();
    if (!m.sib.brightness || m.link !== "ok") return;
    this._call(
      "select",
      "select_option",
      { entity_id: m.sib.brightness, option: level },
      { kind: "brightness", value: level }
    );
  }

  // ---------------------------------------------------------------- DOM

  _build() {
    const root = this.shadowRoot;
    const initialModel = this._model().model || "C545";
    const style = this._config.style || "auto";
    this._svgKey = `${initialModel}:${style}`;
    root.innerHTML = `
      <style>${STYLES}</style>
      <ha-card>
        <div class="ox-shell">
          <div class="ox-header">
            <div class="ox-heading">
              <h3 class="ox-title"></h3>
              <p class="ox-subtitle"><span class="ox-dot"></span><span class="ox-subtext"></span></p>
            </div>
            <button class="ox-icon-btn ox-power" type="button">${POWER_ICON}</button>
          </div>
          <div class="ox-body">
            <button class="ox-stage" type="button" aria-label="Purifier details">
              ${purifierSvg(this._uid, this._config.finish === "charcoal", initialModel, style)}
            </button>
            <div class="ox-facts">
              <div class="ox-fact">
                <span class="ox-fact-label">Air quality</span>
                <span class="ox-fact-value ox-aq-value"><span class="ox-aq-dot"></span><span class="ox-aq-text"></span></span>
              </div>
              <div class="ox-fact ox-fact-filter">
                <span class="ox-fact-label">Filter</span>
                <span class="ox-fact-value ox-filter-value">
                  <span class="ox-meter"><span class="ox-meter-fill"></span></span>
                  <span class="ox-filter-text"></span>
                </span>
              </div>
              <div class="ox-fact ox-fact-plasma">
                <span class="ox-fact-label">PlasmaWave</span>
                <button class="ox-switch ox-plasma" type="button" role="switch" aria-label="PlasmaWave"></button>
              </div>
            </div>
          </div>
          <div class="ox-modes" role="radiogroup" aria-label="Mode">
            ${MODES.map(
              (mode) => `<button class="ox-mode" type="button" role="radio" data-mode="${mode.id}">${mode.label}</button>`
            ).join("")}
          </div>
        </div>
      </ha-card>
      <dialog class="ox-sheet">
        <div class="ox-sheet-body">
          <div class="ox-sheet-head">
            <h3 class="ox-sheet-title"></h3>
            <button class="ox-icon-btn ox-sheet-close" type="button" aria-label="Close">${CLOSE_ICON}</button>
          </div>
          <div class="ox-facts">
            ${[
              ["link", "Connection"],
              ["air", "Air quality"],
              ["light", "Room light"],
              ["filter", "Filter"],
              ["latency", "Response time"],
              ["firmware", "Firmware"],
            ]
              .map(
                ([key, label]) =>
                  `<div class="ox-fact"><span class="ox-fact-label">${label}</span><span class="ox-fact-value" data-detail="${key}"></span></div>`
              )
              .join("")}
          </div>
          <div class="ox-facts ox-brightness-box" hidden>
            <div class="ox-fact" style="display:block">
              <span class="ox-fact-label">Display brightness</span>
              <div class="ox-bright-row" role="radiogroup" aria-label="Display brightness">
                ${BRIGHTNESS_LEVELS.map(
                  (lvl) => `<button class="ox-bright-btn" type="button" role="radio" data-brightness="${lvl.id}">${lvl.label}</button>`
                ).join("")}
              </div>
            </div>
          </div>
          <div class="ox-facts ox-childlock-box" hidden>
            <div class="ox-fact">
              <span class="ox-fact-label">Child lock</span>
              <button class="ox-switch ox-childlock" type="button" role="switch" aria-label="Child lock"></button>
            </div>
          </div>
          <div class="ox-facts ox-restore-box">
            <div class="ox-fact">
              <span class="ox-fact-label">Turn back on after a power cut</span>
              <button class="ox-switch ox-restore" type="button" role="switch" aria-label="Turn back on after a power cut"></button>
            </div>
          </div>
          <button class="ox-link" type="button">History and settings</button>
        </div>
      </dialog>`;

    const $ = (selector) => root.querySelector(selector);
    const el = {
      title: $(".ox-title"),
      subtext: $(".ox-subtext"),
      power: $(".ox-power"),
      stage: $(".ox-stage"),
      aqText: $(".ox-aq-text"),
      filterFact: $(".ox-fact-filter"),
      filterFill: $(".ox-meter-fill"),
      filterText: $(".ox-filter-text"),
      plasmaFact: $(".ox-fact-plasma"),
      plasma: $(".ox-plasma"),
      modes: [...root.querySelectorAll(".ox-mode")],
      sheet: $(".ox-sheet"),
      sheetTitle: $(".ox-sheet-title"),
      details: Object.fromEntries(
        [...root.querySelectorAll("[data-detail]")].map((node) => [node.dataset.detail, node])
      ),
      brightnessBox: $(".ox-brightness-box"),
      brightnessBtns: [...root.querySelectorAll("[data-brightness]")],
      childLockBox: $(".ox-childlock-box"),
      childLock: $(".ox-childlock"),
      restoreBox: $(".ox-restore-box"),
      restore: $(".ox-restore"),
    };
    this._el = el;

    el.power.addEventListener("click", () => this._togglePower());
    el.plasma.addEventListener("click", () => this._toggleSwitch("plasma"));
    el.childLock.addEventListener("click", () => this._toggleSwitch("childLock"));
    el.restore.addEventListener("click", () => this._toggleSwitch("restore"));
    for (const button of el.brightnessBtns) {
      button.addEventListener("click", () => this._selectBrightness(button.dataset.brightness));
    }
    for (const button of el.modes) {
      const mode = MODES.find((item) => item.id === button.dataset.mode);
      button.addEventListener("click", () => this._selectMode(mode));
    }
    el.stage.addEventListener("click", () => {
      if (!el.sheet.open) el.sheet.showModal();
    });
    $(".ox-sheet-close").addEventListener("click", () => el.sheet.close());
    el.sheet.addEventListener("click", (ev) => {
      if (ev.target === el.sheet) el.sheet.close(); // tap on the backdrop
    });
    $(".ox-link").addEventListener("click", () => {
      el.sheet.close();
      fire(this, "hass-more-info", { entityId: this._config.entity });
    });
  }

  _update() {
    const el = this._el;
    if (!el) return;
    const m = this._model();
    const usable = m.link === "ok";
    const speedMeta = SPEEDS[m.speed] || SPEEDS.off;
    const pending = this._pending;

    const svgKey = `${m.model || "C545"}:${this._config.style || "auto"}`;
    if (svgKey !== this._svgKey) {
      this._svgKey = svgKey;
      el.stage.innerHTML = purifierSvg(
        this._uid,
        this._config.finish === "charcoal",
        m.model,
        this._config.style || "auto"
      );
    }

    this.dataset.theme = this._dark === false ? "light" : "dark";
    this.dataset.link = m.link;
    this.dataset.power = m.on && m.link !== "offline" && m.link !== "missing" ? "on" : "off";
    this.dataset.mode = m.modeId || "";
    this.dataset.plasma = m.plasma ? "on" : "off";
    this.dataset.aqi = m.aqi || "";
    this.dataset.brightness = m.brightness || "";
    this.style.setProperty("--ox-flow", `${speedMeta.flow || 3}s`);
    this.style.setProperty("--ox-flow-strength", String(speedMeta.strength));

    el.title.textContent = m.name;
    el.subtext.textContent = this._statusText(m);

    el.power.disabled = !usable;
    el.power.setAttribute("aria-pressed", String(Boolean(m.on)));
    el.power.setAttribute("aria-label", m.on ? "Turn off" : "Turn on");
    el.power.title = m.on ? "Turn off" : "Turn on";
    el.power.classList.toggle("is-pending", pending?.kind === "power");

    el.aqText.textContent = m.aqi
      ? `${AQI_LABEL[m.aqi]}${m.pm25 != null ? ` · ${m.pm25} µg/m³` : ""}`
      : m.pm25 != null
      ? `${m.pm25} µg/m³`
      : "—";

    const showFilter = this._config.show_filter !== false && m.filterLife != null;
    el.filterFact.hidden = !showFilter;
    if (showFilter) {
      const level = m.filterAlert || m.filterLife <= 0 ? "replace" : m.filterLife <= 10 ? "low" : "ok";
      el.filterFact.dataset.level = level;
      el.filterFill.style.width = `${m.filterLife}%`;
      el.filterText.textContent = level === "replace" ? "Replace" : `${m.filterLife}%`;
    }

    const showPlasma = this._config.show_plasmawave !== false && Boolean(m.sib.plasmawave);
    el.plasmaFact.hidden = !showPlasma;
    el.plasma.disabled = !usable || !m.on;
    el.plasma.setAttribute("aria-checked", String(Boolean(m.on && m.plasma)));
    el.plasma.classList.toggle("is-pending", pending?.kind === "plasma");

    for (const button of el.modes) {
      const id = button.dataset.mode;
      button.disabled = !usable;
      button.setAttribute("aria-checked", String(m.modeId === id));
      button.dataset.running = String(m.modeId === "auto" && m.speed === id);
      button.classList.toggle("is-pending", pending?.kind === "mode" && pending.value === id);
    }

    // Details sheet (kept current while open)
    el.sheetTitle.textContent = m.name;
    const d = el.details;
    d.link.textContent =
      { ok: "Connected", syncing: "Connected", reconnecting: "Reconnecting…", offline: "Offline", missing: "Not found" }[m.link];
    d.air.textContent = m.aqi
      ? `${AQI_LABEL[m.aqi]}${
          m.pm25 != null
            ? ` · ${m.pm25} µg/m³${m.api != null ? ` (${m.api}%)` : ""}`
            : m.airRaw != null
            ? `, sensor reads ${m.airRaw}`
            : ""
        }`
      : "—";
    d.light.textContent = m.ambientLight != null ? String(m.ambientLight) : "—";
    d.filter.textContent =
      m.filterLife != null
        ? `${m.filterLife}% left${m.filterHours != null ? `, ${m.filterHours.toLocaleString()} h used` : ""}`
        : "—";
    d.latency.textContent = m.latencyMs != null ? `${m.latencyMs} ms` : "—";
    d.firmware.textContent = m.firmware || "—";
    el.brightnessBox.hidden = !m.sib.brightness;
    for (const button of el.brightnessBtns) {
      button.disabled = !usable;
      button.setAttribute("aria-checked", String(m.brightness === button.dataset.brightness));
      button.classList.toggle("is-pending", pending?.kind === "brightness" && pending.value === button.dataset.brightness);
    }
    el.childLockBox.hidden = m.childLock == null;
    el.childLock.disabled = !usable;
    el.childLock.setAttribute("aria-checked", String(Boolean(m.childLock)));
    el.childLock.classList.toggle("is-pending", pending?.kind === "childLock");
    el.restoreBox.hidden = m.restore == null;
    el.restore.setAttribute("aria-checked", String(Boolean(m.restore)));
    el.restore.classList.toggle("is-pending", pending?.kind === "restore");
  }
}

const EDITOR_SCHEMA = [
  { name: "entity", required: true, selector: { entity: { filter: { domain: "fan", integration: "openix" } } } },
  { name: "name", selector: { text: {} } },
  {
    name: "finish",
    selector: {
      select: {
        mode: "dropdown",
        options: [
          { value: "white", label: "White" },
          { value: "charcoal", label: "Charcoal" },
        ],
      },
    },
  },
  {
    name: "style",
    selector: {
      select: {
        mode: "dropdown",
        options: [
          { value: "auto", label: "Auto (by model)" },
          { value: "flat", label: "Flat tower (C545, AM90, 5520, C909)" },
          { value: "cylinder", label: "Cylinder (C710, C610, T500, T800, T1000)" },
        ],
      },
    },
  },
  { name: "show_filter", selector: { boolean: {} } },
  { name: "show_plasmawave", selector: { boolean: {} } },
];

const EDITOR_LABELS = {
  entity: "Purifier",
  name: "Name (optional)",
  finish: "Colour of your purifier",
  style: "Purifier shape",
  show_filter: "Show filter life",
  show_plasmawave: "Show PlasmaWave switch",
};

class OpenixCardEditor extends HTMLElement {
  setConfig(config) {
    this._config = { finish: "white", style: "auto", show_filter: true, show_plasmawave: true, ...config };
    this._render();
  }

  set hass(hass) {
    this._hass = hass;
    if (this._form) this._form.hass = hass;
    else this._render();
  }

  _render() {
    if (!this._hass || !this._config) return;
    if (!this._form) {
      this._form = document.createElement("ha-form");
      this._form.schema = EDITOR_SCHEMA;
      this._form.computeLabel = (field) => EDITOR_LABELS[field.name] || field.name;
      this._form.addEventListener("value-changed", (ev) => {
        ev.stopPropagation();
        const config = { ...ev.detail.value };
        if (!config.name) delete config.name;
        this._config = config;
        fire(this, "config-changed", { config });
      });
      this.appendChild(this._form);
    }
    this._form.hass = this._hass;
    this._form.data = this._config;
  }
}

if (!customElements.get("openix-card")) customElements.define("openix-card", OpenixCard);
if (!customElements.get("openix-card-editor")) customElements.define("openix-card-editor", OpenixCardEditor);

window.customCards = window.customCards || [];
if (!window.customCards.some((card) => card.type === "openix-card")) {
  window.customCards.push({
    type: "openix-card",
    name: "Openix Air Purifier",
    description: "Winix air purifier (C545, C710, and compatible models): live air quality, PM2.5, modes, filter life and PlasmaWave.",
    preview: true,
  });
}

console.info(
  `%c OPENIX-CARD %c v${CARD_VERSION} `,
  "background:#0ea5e9;color:#08121b;font-weight:700",
  "background:#1e293b;color:#e2e8f0"
);
