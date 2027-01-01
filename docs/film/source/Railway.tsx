import React from "react";
import { cream, ink, mono, clamp } from "./motion";

const repeat = (count: number, draw: (i: number) => React.ReactNode) =>
  Array.from({ length: count }, (_, i) => draw(i));
type Light = "green" | "amber" | "red";

// A folded PowerShell file rides on the second wagon. It carries a seal only once it's signed.
function Freight({ signed }: { signed: boolean }) {
  return (
    <g transform="translate(95 282)">
      <path d="M10 11H321L435 125V518H10Z" fill={ink} opacity=".48" />
      <path d="M0 0H310L424 114V510H0Z" fill={cream} stroke={ink} strokeWidth="8" strokeLinejoin="round" />
      <path d="M310 0V114H424" fill="#eaba7d" stroke={ink} strokeWidth="8" strokeLinejoin="round" />
      <g transform="translate(44 45) skewX(-9)">
        <rect width="155" height="118" rx="10" fill={ink} />
        <path d="M33 27L75 57 33 88M76 88H119" fill="none" stroke={cream} strokeWidth="12" />
      </g>
      <path d="M36 208H370M36 246H242M36 284H327M36 322H185" stroke="#aec2b7" strokeWidth="16" />
      <path d="M36 208H132M36 284H85M36 322H110" stroke="#df6326" strokeWidth="16" />
      <path d="M0 380H424" stroke={ink} strokeWidth="5" strokeDasharray="14 8" />
      <text x="212" y="454" textAnchor="middle" fill={ink} fontFamily={mono} fontSize="34" letterSpacing="-1.5">
        Clear-PrintQueue.ps1
      </text>
      {signed && (
        <g transform="translate(324 290) rotate(-12)">
          <circle r="91" fill={cream} />
          <circle r="80" stroke="#007861" strokeWidth="8" fill="#baeacf" />
          <circle r="66" stroke="#007861" strokeWidth="3" fill="none" strokeDasharray="3 5" />
          <path d="M-40 -3L-9 30 43 -28" fill="none" stroke="#007861" strokeWidth="21" />
        </g>
      )}
    </g>
  );
}

function Wheels({ x, distance }: { x: number; distance: number }) {
  return (
    <g transform={`translate(${x} 862)`}>
      <path d="M-20 -17L0 20H128L149 -17Z" fill="#080f1a" />
      {[12, 111].map((cx) => (
        <g key={cx} transform={`translate(${cx} 4) rotate(${distance * 1.7})`}>
          <circle r="36" fill={ink} stroke="#080f1a" strokeWidth="8" />
          <circle r="19" fill="none" stroke="#557079" strokeWidth="5" />
          <path d="M0 -18V18M-18 0H18" stroke="#557079" strokeWidth="5" />
          <circle r="8" fill="#d0b389" />
        </g>
      ))}
      <path d="M-15 -9H138" stroke="#25454b" strokeWidth="12" />
    </g>
  );
}

function Train({ x, night, signed }: { x: number; night: boolean; signed: boolean }) {
  return (
    <g transform={`translate(${x} 0)`}>
      <path d="M35 821H2550" stroke="#141c23" strokeWidth="23" />
      {[865, 1510, 2155].map((start, i) => (
        <g key={start} transform={`translate(${start} 0)`}>
          {i === 0 ? (
            <Freight signed={signed} />
          ) : (
            <g>
              <rect
                x="18"
                y="587"
                width="581"
                height="204"
                fill={i === 1 ? "#c24b29" : "#275963"}
                stroke={ink}
                strokeWidth="7"
              />
              {repeat(19, (j) => (
                <path key={j} d={`M${39 + 30 * j} 602v172`} stroke={ink} strokeWidth="11" opacity=".27" />
              ))}
            </g>
          )}
          <path d="M0 791H618V840H0Z" fill={ink} />
          <path d="M0 796H618M12 824H600" stroke="#517378" strokeWidth="6" />
          <path d="M16 809H613" stroke="#e5ba79" strokeWidth="5" strokeDasharray="30 90" />
          <Wheels x={56} distance={x} />
          <Wheels x={430} distance={x} />
        </g>
      ))}
      <g stroke={ink} strokeLinejoin="round">
        <path d="M72 801L96 705H174L217 578H393L425 639H768L807 689V813Z" fill="#ec6224" strokeWidth="9" />
        <path d="M181 685L215 562H396L432 649H806V694H390Z" fill="#214851" strokeWidth="8" />
        <path d="M183 578L206 549H393L418 578Z" fill={ink} strokeWidth="5" />
        <path d="M235 597H290V664H213ZM308 597H371L391 664H308Z" fill={night ? "#ffce70" : "#93cec8"} strokeWidth="7" />
        <path d="M256 599L217 654M349 599L312 653" stroke={cream} strokeWidth="10" opacity=".55" />
        <path d="M465 641V598H503V641M681 641V609H711V641" fill="#315c65" strokeWidth="7" />
        <path d="M83 758H305L409 700H811V782H441L355 816H74Z" fill="#183b46" strokeWidth="4" />
        <path d="M80 759H298L408 700H805" fill="none" stroke="#ffd084" strokeWidth="13" />
        <path d="M49 850L75 789H835V844H49Z" fill={ink} strokeWidth="6" />
        <path d="M68 811H828" stroke="#567077" strokeWidth="8" />
        <path d="M66 841L43 896H114L145 841" fill="#cf5323" strokeWidth="7" />
        {repeat(10, (i) => (
          <path key={i} d={`M${490 + i * 27} 718v55`} stroke="#45696b" strokeWidth="12" />
        ))}
        <path d="M417 799V674H806V800M545 674V797M679 674V794" strokeWidth="6" fill="none" />
        <path d="M86 800V681H153V795M161 799V721H51V804" strokeWidth="6" fill="none" />
        <path d="M160 838H98M155 856H104M146 874H99" strokeWidth="6" />
        <circle cx="89" cy="731" r="18" fill="#ffe196" strokeWidth="6" />
      </g>
      <text x="220" y="738" fill={ink} fontFamily={mono} fontSize="32">
        B 01
      </text>
      {night && <path d="M84 720L-461 642V896L84 744Z" fill="url(#beam)" />}
      <Wheels x={204} distance={x} />
      <Wheels x={604} distance={x} />
    </g>
  );
}

export function Signal({ light }: { light: Light }) {
  return (
    <g>
      <path d="M-21 270H22V748H-21Z" fill="#627576" stroke={ink} strokeWidth="8" />
      <path d="M-7 278H18V746H-7Z" fill={ink} />
      <path d="M-65 256V728M-28 285V723M-65 306V707" fill="none" stroke={ink} strokeWidth="7" />
      {repeat(10, (i) => (
        <path key={i} d={`M-66 ${321 + i * 40}h43`} stroke={ink} strokeWidth="6" />
      ))}
      <rect x="-79" y="-24" width="158" height="318" rx="66" fill="#0a181e" stroke={ink} strokeWidth="8" />
      <rect x="-67" y="-12" width="134" height="294" rx="55" fill="none" stroke="#456067" strokeWidth="4" />
      {(["red", "amber", "green"] as const).map((name, i) => {
        const on = name === light,
          color = ["#ff4838", "#ffc036", "#3aef9e"][i];
        return (
          <g key={name} transform={`translate(0 ${44 + 91 * i})`}>
            <path d="M-44 0Q-52 -55 0 -51Q52 -55 44 0Z" fill="#354b50" />
            <circle r="42" fill="#040e16" />
            {on && <circle r="119" fill={`url(#${name})`} />}
            <circle r="34" fill={on ? color : "#233439"} />
            <path
              d="M-22 -9Q-15 -26 7 -23"
              stroke={cream}
              strokeOpacity={on ? 0.73 : 0.14}
              strokeWidth="6"
              strokeLinecap="round"
              fill="none"
            />
          </g>
        );
      })}
      <rect x="-49" y="408" width="98" height="63" fill={cream} stroke={ink} strokeWidth="7" />
      <text x="0" y="452" textAnchor="middle" fontFamily={mono} fontSize="36" fill={ink}>
        B 1
      </text>
      <path d="M-43 680H43L67 769H-67Z" fill={ink} />
    </g>
  );
}

// Fixed silhouettes, with separate layers for the camera, train and wind.
function Tree({ x, y, s }: { x: number; y: number; s: number }) {
  return (
    <g transform={`translate(${x} ${y}) scale(${s})`}>
      <path d="M-13 0L-4 -76 -27 -128 -77 -155 -35 -143 -55 -189 -16 -135 2 -101 19 -149 12 -199 31 -159 63 -199 31 -133 71 -160 13 -99 8 -65 18 0Z" />
      {repeat(26, (i) => (
        <ellipse
          key={i}
          cx={Math.sin(i * 7) * 83}
          cy={-176 + Math.cos(i * 3) * 35 + Math.sin(i * 5) * 21}
          rx={19 + (i % 6) * 5}
          ry={9 + (i % 4) * 5}
          transform={`rotate(${i % 2 ? 11 : -11} 0 -170)`}
        />
      ))}
    </g>
  );
}

function Windmill({ t }: { t: number }) {
  return (
    <g transform="translate(906 510)" stroke="currentColor" fill="currentColor">
      <path
        d="M-42 274L0 0 42 274M-29 183L37 243H-37L30 183H-29L21 127H-21L12 74H-12L20 127 -30 183"
        strokeWidth="5"
        fill="none"
      />
      <path d="M0 -4H101L129 -19V19L101 4H0Z" />
      <g transform={`rotate(${t * 9})`}>
        <circle r="65" fill="none" strokeWidth="3" />
        {repeat(15, (i) => (
          <path key={i} transform={`rotate(${i * 24})`} d="M-2 -13L-8 -72 10 -74 4 -33Z" />
        ))}
        <circle r="10" />
      </g>
    </g>
  );
}

export function Railway({
  t,
  night = false,
  light,
  close = false,
  cover = false,
  signed = false,
  wait = false,
}: {
  t: number;
  night?: boolean;
  light: Light;
  close?: boolean;
  cover?: boolean;
  signed?: boolean;
  wait?: boolean;
}) {
  const shift = cover
    ? 120
    : light === "red"
      ? 112
      : night
        ? 112 + 2.8 * Math.pow(8 - clamp(t / 8) * 8, 2)
        : 250 - 31 * t;
  const pan = light === "red" ? 0 : t * 3;
  const sky = night ? ["#081c2b", "#17455b", "#db7055"] : ["#fff1cf", "#ffd68f", "#ee8754"];
  return (
    <svg width="1920" height="1080" viewBox="0 0 1920 1080" style={{ position: "absolute", inset: 0 }}>
      <defs>
        <linearGradient id="sky" x2="0" y2="1">
          {sky.map((c, i) => (
            <stop key={i} offset={i * 0.5} stopColor={c} />
          ))}
        </linearGradient>
        <linearGradient id="beam">
          <stop stopColor="#ffdc86" stopOpacity="0" />
          <stop offset="1" stopColor="#ffe4a2" stopOpacity=".5" />
        </linearGradient>
        {["red", "amber", "green"].map((id, i) => (
          <radialGradient key={id} id={id}>
            <stop stopColor={["#ff3314", "#ffb130", "#43ffab"][i]} stopOpacity=".83" />
            <stop offset="1" stopColor={["#ff3314", "#ffb130", "#43ffab"][i]} stopOpacity="0" />
          </radialGradient>
        ))}
      </defs>
      <rect width="1920" height="1080" fill="url(#sky)" />
      {night &&
        repeat(78, (i) => (
          <circle
            key={i}
            cx={(i * 797) % 1920}
            cy={(i * i * 31) % 510}
            r={1 + (i % 3) * 0.5}
            fill={cream}
            opacity={0.57 + 0.33 * Math.sin(i * 2 + t)}
          />
        ))}
      <circle cx={close ? 1390 : 1360} cy={470 + pan} r={close ? 385 : 365} fill={night ? "#ffdfa4" : "#ff7434"} />
      <g fill={night ? "#396076" : "#fff2cb"} opacity={night ? 0.75 : 0.8} transform={`translate(${pan * 2} 0)`}>
        <path d="M818 249h288l31 -9h157l47 12H818ZM1410 325h165l88 -16h111l61 16h230v6h-655ZM736 364l88 -5 22 -7 95 10h185v4H736Z" />
        <path d="M-150 494h412l148 -7 156 9h240v5h-956ZM1132 166l68 -6 78 10h160v4h-306Z" />
      </g>
      <g transform={`translate(${pan} 0)`}>
        <path
          d="M-130 684L27 612 99 617 287 534 417 591 557 563 668 605 1000 554 1213 610 1459 492 1539 510 1668 443 1839 538 2025 510V1012H-130Z"
          fill={night ? "#315365" : "#d87542"}
        />
        <path
          d="M-130 691Q359 574 690 674L867 600 932 623 975 613 1180 652 1663 532 1730 562 2025 488V966H-130Z"
          fill={night ? "#1d3745" : "#a84e35"}
        />
      </g>
      <g color={night ? "#112d38" : "#753a2d"} transform={`translate(${pan * 1.6} 0)`}>
        {!close && <Windmill t={t} />}
        <g fill="currentColor">
          <path d="M-140 670L340 640 689 720 942 665 1162 681 1756 601 2020 624V990H-140Z" />
          {repeat(23, (i) => (
            <Tree key={i} x={i * 97 - 92} y={717 - Math.sin(i * 0.4) * 32} s={0.19 + ((i * 13) % 11) * 0.024} />
          ))}
        </g>
      </g>
      <g fill={ink}>
        <Tree x={1866} y={739} s={1.86} />
        <Tree x={38} y={733} s={0.92} />
      </g>
      <g
        transform={`translate(${996 + pan * 2} ${152 - pan * 0.5})`}
        stroke={night ? cream : ink}
        strokeWidth="4"
        fill="none"
      >
        {repeat(5, (i) => (
          <path
            key={i}
            transform={`translate(${i * 38} ${Math.sin(i * 13) * 48}) scale(${0.65 + (i % 3) * 0.14})`}
            d={`M-23 ${-11 + Math.sin(t * 3 + i) * 9}Q-9 -9 0 3Q10 -9 23 ${-11 + Math.sin(t * 3 + i) * 9}`}
          />
        ))}
      </g>
      <rect y="758" width="1920" height="322" fill={night ? "#132936" : "#713826"} />
      <rect y="900" width="1920" height="25" fill={ink} />
      <path d="M0 904H1920" stroke="#9c9485" strokeWidth="6" />
      <path d="M0 933H1920" stroke="#101c21" strokeWidth="25" strokeDasharray="61 23" />
      {!close && (
        <g transform={wait ? "translate(798 252) scale(.72)" : undefined}>
          <Train x={wait ? 420 * Math.pow(1 - clamp(t / 1.8), 2) : shift} night={night} signed={signed} />
        </g>
      )}
      <path d="M0 950L144 959 391 947 416 956 974 951 1042 958 1464 949 1510 961 1920 951V1080H0Z" fill={ink} />
      {repeat(62, (i) => (
        <path
          key={i}
          d={`M${(i * 937) % 1920} ${968 + ((i * 77) % 109)}h${9 + ((i * 23) % 76)}`}
          stroke="#57706a"
          strokeWidth={(i % 3) + 2}
          opacity=".5"
        />
      ))}
      <g transform={close ? `translate(1390 ${214 - t * 2}) scale(${2.53 + t * 0.025})` : wait ? "translate(752 331) scale(.85)" : "translate(1745 219)"}>
        <Signal light={light} />
      </g>
      <g fill="#0b1d24">
        {repeat(39, (i) => (
          <path
            key={i}
            transform={`translate(${(i * 787) % 1950} 1088) scale(${0.35 + (i % 6) * 0.12})`}
            d="M0 0Q-10 -74 -66 -107L-26 -76 -38 -135 -4 -50Q-1 -95 40 -129L13 -55 65 -97 20 -26 81 -54 30 0Z"
          />
        ))}
      </g>
    </svg>
  );
}
