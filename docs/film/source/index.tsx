import React from "react";
import { AbsoluteFill, Composition, Img, registerRoot, staticFile, Still, useCurrentFrame } from "remotion";
import "@fontsource-variable/dm-sans";
import "@fontsource/ibm-plex-mono/latin-500.css";
import { Railway } from "./Railway";
import { ink, cream, mint, orange, rust, mono, enter, glide } from "./motion";

const canvas = { width: 1920, height: 1080 };
const base: React.CSSProperties = {
  fontFamily: "'DM Sans Variable', sans-serif",
  fontWeight: 850,
  letterSpacing: "-.065em",
  overflow: "hidden",
  background: ink,
  color: cream,
};
const label: React.CSSProperties = {
  fontFamily: mono,
  letterSpacing: ".035em",
  fontWeight: 500,
  textTransform: "uppercase",
};
const logo = staticFile("mark.svg");
function Brand({ size = 56, dark = false }: { size?: number; dark?: boolean }) {
  return (
    <div
      style={{
        display: "flex",
        alignItems: "center",
        gap: size * 0.15,
        fontSize: size,
        color: dark ? ink : cream,
        letterSpacing: "-.065em",
        lineHeight: 1,
      }}
    >
      <Img src={logo} style={{ width: size * 1.18, height: size * 1.18 }} />
      Brigalow
    </div>
  );
}

function Titles({
  lines,
  t,
  size,
  accent,
  delay = 0.24,
}: {
  lines: string[];
  t: number;
  size: number;
  accent: string;
  delay?: number;
}) {
  return (
    <div style={{ fontSize: size, lineHeight: 1.01, letterSpacing: "-.067em", whiteSpace: "nowrap" }}>
      {lines.map((line, i) => (
        <div
          key={line}
          style={{ overflow: "hidden", paddingBottom: ".15em", marginBottom: "-.15em", paddingRight: ".15em" }}
        >
          <div
            style={{
              transform: `translateY(${118 * (1 - enter(t, i * delay, 1.25))}%)`,
              color: i === lines.length - 1 ? accent : "inherit",
            }}
          >
            {line}
          </div>
        </div>
      ))}
    </div>
  );
}

type Scene = {
  from: number;
  to: number;
  lines: string[];
  light: "green" | "amber" | "red";
  // The train stands at the signal.
  wait?: boolean;
  night?: boolean;
  close?: boolean;
  signed?: boolean;
  size?: number;
  delay?: number;
};
const scenes: Scene[] = [
  { from: 0, to: 8, lines: ["One script.", "Every computer."], light: "green", size: 112 },
  { from: 8, to: 16, lines: ["Who", "approved it?"], light: "amber", night: true, close: true, delay: 0.7 },
  { from: 38, to: 43, lines: ["It waits for", "a person."], light: "red", night: true, wait: true, size: 118 },
  { from: 66, to: 72, lines: ["Signed.", "Ready to roll."], light: "green", signed: true, size: 128 },
  { from: 72, to: 80, lines: ["January 2028:", "who approved it?"], light: "amber", close: true, size: 110, delay: 2.2 },
  { from: 92, to: 101, lines: [], light: "green", signed: true },
];
function Landscape({ beat, poster = false }: { beat: number; poster?: boolean }) {
  const scene = poster ? scenes.at(-1)! : scenes.filter((x) => beat >= x.from).at(-1)!;
  const { night = false, close = false, signed = false, wait = false, lines, light } = scene;
  const card = poster || scene.from === 92;
  const t = poster ? 4 : beat - scene.from;
  return (
    <AbsoluteFill style={{ color: night ? cream : ink }}>
      <Railway t={t} cover={poster} night={night} light={light} close={close} signed={signed} wait={wait} />
      {!card && (
        <div style={{ position: "absolute", left: 103, top: 70 }}>
          <Brand dark={!night} />
        </div>
      )}
      {card ? (
        <>
          <div
            style={{
              position: "absolute",
              left: 94,
              top: 106,
              opacity: enter(t),
              transform: `translateY(${(1 - enter(t)) * 46}px)`,
            }}
          >
            <Brand size={164} dark />
            <div style={{ margin: "21px 0 25px 15px", fontSize: 57, letterSpacing: "-.045em", fontWeight: 700 }}>
              Checked. Approved. Signed.
            </div>
            <div
              style={{
                display: "inline-block",
                background: ink,
                color: cream,
                fontFamily: mono,
                fontWeight: 500,
                fontSize: 38,
                letterSpacing: "-.03em",
                padding: "11px 19px",
                marginLeft: 15,
                opacity: enter(t, 0.75),
              }}
            >
              {poster ? "▶  Watch the film  /  0:50" : "entire.com/et/jusso-dev/brigalow"}
            </div>
          </div>
          {!poster && (
            <div
              style={{
                position: "absolute",
                bottom: 0,
                width: "100%",
                padding: "15px 0",
                background: ink,
                color: cream,
                textAlign: "center",
                fontSize: 22,
                letterSpacing: 0,
                fontWeight: 500,
              }}
            >
              Fictional example · Music by Sebastián Lorca Díez (BASE RAP) · The Eye Trap – Rap-Trap Instrumental Beat ·
              CC BY 3.0 · Edited
            </div>
          )}
        </>
      ) : (
        <div style={{ position: "absolute", left: 106, top: close && night ? 352 : 202 }}>
          <Titles
            lines={lines}
            size={scene.size ?? 139}
            t={t + (beat < 8 ? 1.35 : 0)}
            accent={night ? "#ffb448" : rust}
            delay={scene.delay ?? 0.38}
          />
        </div>
      )}
    </AbsoluteFill>
  );
}

function Ident({ t }: { t: number }) {
  return (
    <AbsoluteFill style={{ background: ink, alignItems: "center", justifyContent: "center" }}>
      <div style={{ transform: `scale(${0.75 + enter(t) * 0.25 + 0.009 * t})`, opacity: enter(t, 0, 0.5) }}>
        <Brand size={234} />
      </div>
      <div style={{ fontSize: 64, color: orange, letterSpacing: "-.035em", marginTop: 32, opacity: enter(t, 0.65) }}>
        Checks, approvals and signing for scripts
      </div>
    </AbsoluteFill>
  );
}

type Rect = [number, number, number, number];
type Cut = {
  at: number;
  step: string;
  tone: "blue" | "sand";
  title: string[];
  // The page was this many CSS pixels wide when it was recorded.
  width: 1180 | 620 | 430;
  shots: { from: number; src: string }[];
  box: Rect;
  // Where the camera moves to, and when.
  pan?: { from: number; box: Rect };
  // Each focus is highlighted from its own beat on.
  focus?: { from: number; box: Rect }[];
  note?: string;
  point?: { to: [number, number]; press?: number };
  size?: number;
};
// Boxes are CSS pixels from the top left of the recorded page.
const cuts: Cut[] = [
  {
    at: 20,
    step: "01  /  It arrives",
    tone: "blue",
    title: ["Sam sends", "a script."],
    width: 1180,
    shots: [
      { from: 0, src: "upload-empty.png" },
      { from: 1.7, src: "upload-chosen.png" },
    ],
    box: [250, 216, 462, 330],
    point: { to: [377, 506], press: 4.6 },
    note: "Someone else has to approve it.",
  },
  {
    at: 26,
    step: "02  /  It’s checked",
    tone: "blue",
    title: ["It flags", "risky lines."],
    size: 116,
    width: 430,
    shots: [{ from: 0, src: "findings.png" }],
    box: [2, 917, 426, 120],
    focus: [{ from: 1.3, box: [125, 932, 133, 19] }],
    note: "Before anything is signed.",
  },
  {
    at: 32,
    step: "02  /  It’s checked",
    tone: "blue",
    title: ["Line 4", "deletes files."],
    size: 106,
    width: 620,
    shots: [{ from: 0, src: "decision.png" }],
    box: [24, 1441, 430, 135],
    focus: [{ from: 0.9, box: [66, 1529, 226, 20] }],
  },
  {
    at: 43,
    step: "03  /  A person decides",
    tone: "sand",
    title: ["Never", "your own."],
    size: 128,
    width: 430,
    shots: [{ from: 0, src: "own-request.png" }],
    box: [22, 254, 388, 158],
    focus: [{ from: 1.3, box: [47, 289, 309, 19] }],
    note: "Sam wrote it, so Sam can’t approve it.",
  },
  {
    at: 50,
    step: "03  /  A person decides",
    tone: "sand",
    title: ["Alex reads it", "and decides."],
    size: 104,
    width: 620,
    shots: [{ from: 0, src: "decision.png" }],
    box: [24, 1441, 430, 135],
    pan: { from: 3.2, box: [290, 1608, 330, 68] },
    point: { to: [436, 1651], press: 6.7 },
  },
  {
    at: 58,
    step: "04  /  It’s signed",
    tone: "blue",
    title: ["Approved", "and signed."],
    size: 112,
    width: 620,
    shots: [{ from: 0, src: "signed.png" }],
    box: [20, 252, 404, 104],
    focus: [{ from: 1.3, box: [46, 321, 222, 20] }],
    note: "Edit it, and the signature breaks.",
  },
  {
    at: 80,
    step: "A year later",
    tone: "sand",
    title: ["Alex did."],
    size: 148,
    width: 620,
    shots: [{ from: 0, src: "record.png" }],
    box: [2, 540, 304, 192],
    focus: [{ from: 1, box: [14, 683, 148, 18] }],
  },
  {
    at: 86,
    step: "A year later",
    tone: "sand",
    title: ["It’s on", "the record."],
    size: 118,
    width: 620,
    shots: [{ from: 0, src: "audit-log.png" }],
    box: [2, 648, 404, 100],
    focus: [{ from: 1, box: [126, 711, 276, 20] }],
    note: "Who did what, and when.",
  },
];

function Track({ t, paper }: { t: number; paper: boolean }) {
  const line = paper ? "#af6531" : "#74b8af";
  return (
    <AbsoluteFill
      style={{
        background: paper
          ? "linear-gradient(116deg,#fff1d3,#f6c58e)"
          : "radial-gradient(ellipse at 76% 44%,#245965,#10343d 52%,#0c232d)",
      }}
    >
      <svg {...canvas} fill="none" stroke={line}>
        <defs>
          <pattern id="grid" width="88" height="88" patternUnits="userSpaceOnUse">
            <path d="M0 88V0H88" opacity=".12" />
            <path d="M0 7V0H7" opacity=".28" strokeWidth="2" />
          </pattern>
        </defs>
        <rect width="1920" height="1080" fill="url(#grid)" />
        <g transform={`translate(${t * 2 - 110} 0)`} opacity=".15">
          {Array.from({ length: 12 }, (_, i) => (
            <path
              key={i}
              transform={`translate(${i * 21} ${i * 14})`}
              d="M702 -230C520 118 1163 30 901 450S840 923 1385 827 1511 894 1890 1285"
            />
          ))}
          <path
            d="M-300 928H91Q214 928 293 849L693 449Q811 331 1005 331H1392Q1501 331 1607 225L2090 -258"
            strokeWidth="15"
            strokeDasharray="3 11"
          />
          <path
            d="M-300 928H91Q214 928 293 849L693 449Q811 331 1005 331H1392Q1501 331 1607 225L2090 -258"
            strokeWidth="5"
          />
          {[293, 693, 1005, 1392, 1607].map((x, i) => (
            <circle key={x} cx={x} cy={[849, 449, 331, 331, 225][i]} r="17" strokeWidth="6" />
          ))}
        </g>
      </svg>
    </AbsoluteFill>
  );
}

function Screen({ beat, cut }: { beat: number; cut: Cut }) {
  const t = beat - cut.at;
  const paper = cut.tone === "sand";
  const go = cut.pan ? glide(t, cut.pan.from, 1.4) : 0;
  const [x, y, w, h] = cut.box.map((v, i) => v + ((cut.pan?.box[i] ?? v) - v) * go),
    z = 992 / w;
  const press = cut.point?.press ?? 99;
  const move = glide(t, press - 2.1, 1.6);
  const accent = paper ? rust : mint;
  return (
    <AbsoluteFill style={{ color: paper ? ink : cream }}>
      <Track t={beat} paper={paper} />
      <div style={{ position: "absolute", left: 104, top: 72 }}>
        <Brand dark={paper} />
      </div>
      <div style={{ position: "absolute", left: 112, top: 550, transform: "translateY(-50%)", width: 715 }}>
        <div style={{ ...label, fontSize: 29, color: accent, marginBottom: 34 }}>
          {cut.step}
        </div>
        <Titles lines={cut.title} size={cut.size ?? 119} t={t} accent={accent} />
        {cut.note && (
          <div
            style={{
              fontSize: 42,
              lineHeight: 1.17,
              fontWeight: 550,
              letterSpacing: "-.032em",
              maxWidth: 605,
              marginTop: 36,
              opacity: enter(t, 0.65),
            }}
          >
            {cut.note}
          </div>
        )}
      </div>
      <div
        style={{
          position: "absolute",
          left: 824,
          top: 540 - (h * z) / 2,
          width: 992,
          height: h * z,
          transform: `translateY(${42 * (1 - enter(t))}px) scale(${0.96 + 0.024 * enter(t) + 0.0036 * t})`,
          opacity: enter(t, 0, 0.65),
          borderRadius: 23,
          overflow: "hidden",
          boxShadow: "0 28px 64px #0719234a,0 8px 20px #0719231a",
        }}
      >
        {cut.shots.map((shot) => (
          <Img
            key={shot.src}
            src={staticFile(shot.src)}
            style={{
              position: "absolute",
              left: -x * z,
              top: -y * z,
              width: cut.width * z,
              opacity: shot.from === 0 ? 1 : enter(t, shot.from, 0.35),
            }}
          />
        ))}
        {(cut.focus ?? []).map(({ from, box }) => (
          <div
            key={from}
            style={{
              position: "absolute",
              left: (box[0] - x) * z,
              top: (box[1] - y) * z,
              width: box[2] * z * enter(t, from, 1.25),
              height: box[3] * z,
              borderRadius: 6,
              background: "#ffb43c80",
              mixBlendMode: "multiply",
            }}
          />
        ))}
        {cut.point && (
          <svg
            width="65"
            height="78"
            viewBox="0 0 65 78"
            style={{
              position: "absolute",
              left: (cut.point.to[0] - x) * z + 230 * (1 - move),
              top: (cut.point.to[1] - y) * z + 150 * (1 - move),
              transform: `scale(${Math.abs(t - press) < 0.22 ? 0.86 : 1})`,
              transformOrigin: "0 0",
              opacity: enter(move, 0.1, 0.4),
              filter: "drop-shadow(0 4px 3px #0004)",
            }}
          >
            <path
              d="M4 5L11 62 25 49 38 72 51 65 38 42 58 39Z"
              stroke="white"
              strokeLinejoin="round"
              strokeWidth="4"
              fill={ink}
            />
          </svg>
        )}
      </div>
      <div
        style={{
          position: "absolute",
          bottom: 85,
          left: 114,
          width: 1692,
          height: 3,
          background: paper ? "#ab532643" : "#99c8bb55",
        }}
      >
        <div style={{ height: "100%", width: `${beat}%`, background: accent }} />
      </div>
    </AbsoluteFill>
  );
}

function Film() {
  const beat = (useCurrentFrame() * 121) / 3600;
  const cut = cuts.filter((c) => beat >= c.at).at(-1);
  return (
    <AbsoluteFill style={base}>
      {scenes.some((x) => beat >= x.from && beat < x.to) ? (
        <Landscape beat={beat} />
      ) : cut ? (
        <Screen beat={beat} cut={cut} />
      ) : (
        <Ident t={beat - 16} />
      )}
    </AbsoluteFill>
  );
}
function Cover() {
  return (
    <AbsoluteFill style={base}>
      <Landscape poster beat={4} />
    </AbsoluteFill>
  );
}
registerRoot(() => (
  <>
    <Composition id="Brigalow" component={Film} fps={60} durationInFrames={2976} {...canvas} />
    <Still id="Cover" component={Cover} {...canvas} />
  </>
));
