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

function Landscape({ beat, poster = false }: { beat: number; poster?: boolean }) {
  const stop = beat >= 75,
    close = (beat >= 8 && beat < 16) || (stop && beat < 80);
  const night = close || (beat >= 38 && beat < 46),
    end = beat >= 80,
    card = beat >= 90 || poster;
  const t = poster ? 4 : beat - (card ? 90 : end ? 80 : stop ? 75 : close ? 8 : night ? 38 : 0);
  const lines =
    stop && close
      ? ["Downloaded", "copies stay."]
      : close
        ? ["Would it", "pass today?"]
        : night
          ? ["Then a rule", "changes."]
          : end
            ? ["Keep checking", "after you sign."]
            : ["This script", "passed."];
  return (
    <AbsoluteFill style={{ color: night ? cream : ink }}>
      <Railway
        t={end ? beat - 80 : t}
        cover={poster}
        night={night}
        light={stop ? "red" : night && (!close || t > 2) ? "amber" : "green"}
        close={close}
      />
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
              Open-source code signing
            </div>
            <div
              style={{
                display: "inline-block",
                background: ink,
                color: cream,
                fontFamily: mono,
                fontWeight: 500,
                fontSize: 32,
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
        <div style={{ position: "absolute", left: 106, top: close ? 352 : 202 }}>
          <Titles
            lines={lines}
            size={end ? 116 : close ? 139 : 137}
            t={t + (beat < 8 ? 1.35 : 0)}
            accent={night ? "#ffb448" : rust}
            delay={close && !stop ? 1.35 : 0.38}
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
        Self-hosted code signing
      </div>
    </AbsoluteFill>
  );
}

type Rect = [number, number, number, number];
type Cut = {
  at: number;
  title: string[];
  box: Rect;
  focus?: Rect;
  note?: string;
  point?: [number, number];
  size?: number;
};
// Boxes are pixel coordinates on the original 1680px-wide documentation captures.
const cuts: Cut[] = [
  { at: 20, title: ["Sam picks", "a script."], box: [429, 456, 525, 223], point: [603, 606], size: 121 },
  { at: 25, title: ["No issues", "flagged."], box: [406, 687, 595, 164], focus: [719, 750, 236, 43], size: 104 },
  {
    at: 31,
    title: ["Brigalow", "signs it."],
    box: [394, 177, 516, 207],
    focus: [449, 322, 335, 47],
    note: "This site allows automatic signing.",
  },
  {
    at: 46,
    title: ["Brigalow", "checks again."],
    size: 100,
    box: [395, 177, 615, 205],
    focus: [449, 321, 479, 49],
    note: "The daily check uses the new rules.",
  },
  {
    at: 54,
    title: ["Line 3 needs", "a closer look."],
    size: 101,
    box: [720, 453, 870, 133],
    focus: [744, 484, 83, 41],
    note: "Another command could supply the file path.",
  },
  {
    at: 61,
    title: ["A reviewer", "decides."],
    size: 115,
    box: [429, 1110, 940, 214],
    note: "Downloads can continue during review.",
  },
  {
    at: 69,
    title: ["Stop future", "downloads."],
    size: 111,
    box: [426, 1219, 561, 106],
    point: [845, 1263],
    note: "Give a reason. The stop is permanent.",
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
  const paper = beat >= 61,
    first = beat < 38;
  const [x, y, w, h] = cut.box,
    z = 992 / w;
  const focus = cut.focus;
  const move = glide(t, 1, 1.6);
  const accent = paper ? rust : first ? mint : orange;
  return (
    <AbsoluteFill style={{ color: paper ? ink : cream }}>
      <Track t={beat} paper={paper} />
      <div style={{ position: "absolute", left: 104, top: 72 }}>
        <Brand dark={paper} />
      </div>
      <div style={{ position: "absolute", left: 112, top: 550, transform: "translateY(-50%)", width: 715 }}>
        <div style={{ ...label, fontSize: 29, color: paper ? rust : first ? mint : "#ffb767", marginBottom: 34 }}>
          {first ? "01  /  Signing" : paper ? "03  /  Review" : "02  /  Daily check"}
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
        <Img
          src={staticFile(cut.at === 20 ? "scripts.png" : first ? "signed.png" : "needs-a-reviewer.png")}
          style={{ position: "absolute", left: -x * z, top: -y * z, width: 1680 * z }}
        />
        {focus && (
          <div
            style={{
              position: "absolute",
              left: (focus[0] - x) * z,
              top: (focus[1] - y) * z,
              width: focus[2] * z * enter(t, 1.1, 1.25),
              height: focus[3] * z,
              borderRadius: 6,
              background: "#ffb43c80",
              mixBlendMode: "multiply",
            }}
          />
        )}
        {cut.point && (
          <svg
            width="65"
            height="78"
            viewBox="0 0 65 78"
            style={{
              position: "absolute",
              left: (cut.point[0] - x) * z + 230 * (1 - move),
              top: (cut.point[1] - y) * z + 150 * (1 - move),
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
      {beat < 16 || (beat >= 38 && beat < 46) || beat >= 75 ? (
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
