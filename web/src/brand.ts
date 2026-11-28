// The rootnod mark and the line icons, shared by the PWA and root's enrolment page. Fixed path data only, built with
// createElementNS: nothing here takes request text.

const SVG = "http://www.w3.org/2000/svg";

function svg(cls: string | null, paths: readonly string[]): SVGSVGElement {
  const s = document.createElementNS(SVG, "svg");
  s.setAttribute("viewBox", "0 0 24 24");
  s.setAttribute("aria-hidden", "true");
  if (cls) s.setAttribute("class", cls);
  for (const d of paths) {
    const p = document.createElementNS(SVG, "path");
    p.setAttribute("d", d);
    s.append(p);
  }
  return s;
}

/** A prompt and a check: a root command, nodded through. */
const MARK = ["M3.5 7 8.5 12l-5 5", "M12 14.5l3 3 6-7.5"];

export const ICONS = {
  // Dove's (src/admin_ui/html.rs @ 93cf156): requests, key, sign out.
  requests: ["M22 12h-6l-2 3h-4l-2-3H2", "M5.5 5.1 2 12v6a2 2 0 0 0 2 2h16a2 2 0 0 0 2-2v-6l-3.5-6.9A2 2 0 0 0 16.8 4H7.2a2 2 0 0 0-1.7 1.1z"],
  secrets: ["M3 15.5a4.5 4.5 0 1 0 9 0a4.5 4.5 0 1 0-9 0", "m10.7 12.3 9.3-9.3M17 6l2.5 2.5M14.5 8.5l2 2"],
  signout: ["M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4", "m16 17 5-5-5-5M21 12H9"],
  history: ["M3 12a9 9 0 1 0 2.6-6.4L3 8", "M3 3v5h5", "M12 7.5V12l3 2"],
  plus: ["M12 5v14M5 12h14"],
  check: ["m5 12.5 4.5 4.5L19 7.5"],
  cross: ["M6.5 6.5l11 11M17.5 6.5l-11 11"],
  clock: ["M3 12a9 9 0 1 0 18 0a9 9 0 1 0-18 0", "M12 7.5V12l3 2"],
  alert: ["M12 8v5", "M12 16.5v.01", "M3 12a9 9 0 1 0 18 0a9 9 0 1 0-18 0"],
  bell: ["M6 8a6 6 0 0 1 12 0c0 7 3 9 3 9H3s3-2 3-9", "M10.3 21a1.9 1.9 0 0 0 3.4 0"],
  // Lucide (ISC): settings, chevron-left, chevron-down.
  settings: [
    "M12.22 2h-.44a2 2 0 0 0-2 2v.18a2 2 0 0 1-1 1.73l-.43.25a2 2 0 0 1-2 0l-.15-.08a2 2 0 0 0-2.73.73l-.22.38a2 2 0 0 0 .73 2.73l.15.1a2 2 0 0 1 1 1.72v.51a2 2 0 0 1-1 1.74l-.15.09a2 2 0 0 0-.73 2.73l.22.38a2 2 0 0 0 2.73.73l.15-.08a2 2 0 0 1 2 0l.43.25a2 2 0 0 1 1 1.73V20a2 2 0 0 0 2 2h.44a2 2 0 0 0 2-2v-.18a2 2 0 0 1 1-1.73l.43-.25a2 2 0 0 1 2 0l.15.08a2 2 0 0 0 2.73-.73l.22-.39a2 2 0 0 0-.73-2.73l-.15-.08a2 2 0 0 1-1-1.74v-.5a2 2 0 0 1 1-1.74l.15-.09a2 2 0 0 0 .73-2.73l-.22-.38a2 2 0 0 0-2.73-.73l-.15.08a2 2 0 0 1-2 0l-.43-.25a2 2 0 0 1-1-1.73V4a2 2 0 0 0-2-2z",
    "M9 12a3 3 0 1 0 6 0a3 3 0 1 0-6 0",
  ],
  back: ["m15 18-6-6 6-6"],
  down: ["m6 9 6 6 6-6"],
} as const;

export type IconName = keyof typeof ICONS;

export function icon(name: IconName): SVGSVGElement {
  return svg("icon", ICONS[name]);
}

/** Dove's workspace block (mark, name, line under it), as a link home or as a plain block. */
export function workspace(sub: string, href?: string): HTMLElement {
  const w = document.createElement(href ? "a" : "div");
  w.className = "workspace";
  if (href) {
    w.setAttribute("href", href);
    w.setAttribute("aria-label", "rootnod, requests");
  }
  const mark = document.createElement("span");
  mark.className = "workspace__mark";
  mark.append(svg(null, MARK));
  const text = document.createElement("span");
  text.className = "workspace__text";
  const name = document.createElement("span");
  name.className = "workspace__name";
  name.textContent = "rootnod";
  const line = document.createElement("span");
  line.className = "workspace__sub";
  line.textContent = sub;
  text.append(name, line);
  w.append(mark, text);
  return w;
}
