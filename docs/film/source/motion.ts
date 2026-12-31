import { Easing } from "remotion";

export const ink = "#10262d",
  cream = "#fff4d9",
  orange = "#ff862e",
  rust = "#aa341c",
  mint = "#76ebba";
export const mono = "'IBM Plex Mono', monospace";
export const clamp = (x: number) => Math.max(0, Math.min(1, x));
export const enter = (beat: number, start = 0, length = 1) =>
  Easing.bezier(0.16, 0.84, 0.26, 1)(clamp((beat - start) / length));
export const glide = (beat: number, start = 0, length = 1) =>
  Easing.bezier(0.72, 0, 0.24, 1)(clamp((beat - start) / length));
