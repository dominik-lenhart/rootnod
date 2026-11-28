// A long `sh -c '…'` chain split into its steps, with warnings on the risky ones (ADR-0013, stage 1). Pure and local:
// nothing leaves the phone. A reading aid, not a parser you can rely on: the full command stays on the page, and a
// script that hides what it does (eval, variables, downloads) gets a warning rather than an analysis.

export type Tone = "danger" | "warn";
export interface Flag {
  tone: Tone;
  text: string;
}
export interface Step {
  /** The step as written, one line (a heredoc body follows on the next lines). */
  text: string;
  /** How it joins the next step: `&&`, `||`, `|`, `;`, `&`, a line break, or "" before a comment on the same line. */
  join: string;
  flags: Flag[];
  /** A `#` comment: written by the requester. */
  comment: boolean;
}

const SHELLS = new Set(["sh", "bash", "dash", "zsh", "ksh", "ash", "busybox"]);

/** The bytes behind a display_arg string (crates/core display_arg): outer quotes off, \xNN back to bytes, as UTF-8. */
export function undisplay(a: string): string {
  const s = a.length >= 2 && a.startsWith("'") && a.endsWith("'") ? a.slice(1, -1) : a;
  const bytes: number[] = [];
  for (let i = 0; i < s.length; i++) {
    const m = s[i] === "\\" ? /^x([0-9a-f]{2})/.exec(s.slice(i + 1, i + 4)) : null;
    if (m) {
      bytes.push(parseInt(m[1]!, 16));
      i += 3;
    } else bytes.push(...new TextEncoder().encode(s[i]!));
  }
  return new TextDecoder("utf-8", { fatal: false }).decode(new Uint8Array(bytes));
}

function base(cmd: string): string {
  return cmd.slice(cmd.lastIndexOf("/") + 1);
}

/** The script of `[sudo …] [env …] sh -c '<script>'`, or null when the command is not a shell script. */
export function shellScript(argv: string[]): string | null {
  const args = argv.map(undisplay);
  for (let i = 0; i < args.length - 1; i++) {
    if (!SHELLS.has(base(args[i]!))) continue;
    for (let j = i + 1; j < args.length; j++) {
      const a = args[j]!;
      if (a === "--" || !/^[-+]/.test(a)) return null;
      if (a.startsWith("--")) continue; // --norc, --login, …
      // A cluster such as -c, -ec, -euo pipefail, -O extglob: o and O take a value each, c means the script follows.
      const values = (a.match(/[oO]/g) ?? []).length;
      const script = a.startsWith("-") && a.includes("c");
      j += values;
      if (script) return j + 1 < args.length ? args[j + 1]! : null;
    }
    return null;
  }
  return null;
}

/**
 * Splits a script into steps at newlines, `;`, `&&`, `||`, `|` and `&`, outside quotes. A heredoc's body stays with
 * its step. Quoting it does not understand ($(…), backticks) is kept in the step it starts in.
 */
export function split(script: string): Step[] | null {
  if (/\$'/.test(script)) return null; // $'…' quoting: not modelled
  const steps: Step[] = [];
  let cur = "";
  let quote: "'" | '"' | null = null;
  let depth = 0; // $( … ) and ( … )
  let heredoc: string | null = null;
  const push = (join: string) => {
    const text = cur.trim();
    if (text) steps.push({ text, join, flags: [], comment: text.startsWith("#") });
    cur = "";
  };
  const lines = script.split("\n");
  for (let li = 0; li < lines.length; li++) {
    const line = lines[li]!;
    if (heredoc !== null) {
      if (line.trim() === heredoc) {
        cur += line;
        heredoc = null;
        push("\n");
      } else cur += line + "\n";
      continue;
    }
    let continued = false;
    for (let i = 0; i < line.length; i++) {
      const c = line[i]!;
      const two = line.slice(i, i + 2);
      if (quote) {
        if (c === "\\" && quote === '"' && i === line.length - 1) {
          continued = true; // backslash-newline inside "…" joins the lines
          continue;
        }
        cur += c;
        if (c === "\\" && quote === '"' && i + 1 < line.length) cur += line[++i];
        else if (c === quote) quote = null;
        continue;
      }
      if (c === "\\" && i === line.length - 1) {
        continued = true; // line continuation
        continue;
      }
      if (c === "\\" && i + 1 < line.length) {
        cur += c + line[++i];
        continue;
      }
      if (c === "'" || c === '"') {
        quote = c;
        cur += c;
        continue;
      }
      if (c === "#" && (cur === "" || /\s$/.test(cur)) && depth === 0) {
        push("");
        cur = line.slice(i);
        i = line.length;
        continue;
      }
      if (c === "(") depth++;
      if (c === ")" && depth > 0) depth--;
      if (depth === 0) {
        if (two === "&&" || two === "||") {
          push(two);
          i++;
          continue;
        }
        if (line.slice(i, i + 3) === "<<<") {
          cur += "<<<"; // a here-string, not a heredoc
          i += 2;
          continue;
        }
        if (two === "<<") {
          const m = /^<<-?\s*['"]?([A-Za-z_][A-Za-z0-9_]*)['"]?/.exec(line.slice(i));
          if (m) heredoc = m[1]!;
        }
        if (c === ";" || (c === "|" && two !== "|&") || (c === "&" && line[i - 1] !== ">" && line[i - 1] !== "|" && line[i + 1] !== ">")) {
          push(c);
          continue;
        }
      }
      cur += c;
    }
    if (continued) cur += " ";
    else if (quote || depth > 0 || heredoc !== null) cur += "\n";
    else push("\n");
  }
  if (quote || depth > 0 || heredoc !== null) return null; // unbalanced: no confident split
  push("\n");
  return steps;
}

const SYSTEM_PATH = /(^|[\s='"])\/(etc|usr|boot|root|bin|sbin|lib|lib64|var\/spool\/cron)(\/|\s|$|['"])/;

const PREFIX = new Set(["if", "then", "else", "elif", "do", "while", "until", "!", "time", "nohup", "nice", "ionice", "stdbuf", "timeout", "xargs", "exec", "command", "builtin", "sudo", "env", "doas", "chroot", "nsenter", "setsid", "unbuffer", "{", "}", "(", ")", "-", "--"]);
/** Options of the wrappers above that take a value. */
const WITH_VALUE = new Set(["-u", "-g", "-C", "-h", "-p", "-r", "-t", "-n", "-c", "-s", "-k", "-I", "-P", "--user", "--group"]);

/** The command each part of a step runs: the first word, and the first word inside every (…), $(…), `…` and {…},
 * past assignments, keywords and wrappers such as sudo, env, nohup, timeout and xargs. */
export function commandWords(step: string): Set<string> {
  const out = new Set<string>();
  for (const seg of step.split(/\$\(|[(`{]|&&|\|\||[;|&]/)) {
    const words = seg.trim().split(/\s+/).map((w) => w.replace(/^['"]+|['");}]+$/g, ""));
    for (let i = 0; i < words.length; i++) {
      const w = words[i]!;
      if (!w || /^[A-Za-z_][A-Za-z0-9_]*=/.test(w) || PREFIX.has(w) || /^\d+(\.\d+)?[smhd]?$/.test(w)) continue;
      if (w.startsWith("-")) {
        if (WITH_VALUE.has(w)) i++;
        continue;
      }
      out.add(base(w));
      break;
    }
  }
  return out;
}

/** Warnings for one step, from the words it uses. */
export function flagsOf(step: string, next?: string): Flag[] {
  const f: Flag[] = [];
  const add = (tone: Tone, text: string) => {
    if (!f.some((x) => x.text === text)) f.push({ tone, text });
  };
  const cmds = commandWords(step);
  const runs = (re: RegExp) => [...cmds].some((c) => re.test(c));
  const has = (re: RegExp) => re.test(step);

  if (/^#/.test(step)) add("warn", "Comment by the requester: it can say anything");
  if (runs(/^(curl|wget)$/) && next !== undefined && /^(sudo\s+)?(ba|da|z)?sh\b|^python|^perl/.test(next))
    add("danger", "Runs code downloaded from the internet");
  if (has(/\b(curl|wget)\b[^|]*\|\s*(sudo\s+)?((ba|da|z)?sh|python\S*|perl)\b/)) add("danger", "Runs code downloaded from the internet");
  if (has(/\b(eval|source)\b|(^|\s)\.\s+\S|base64\s+(-d|--decode)|\bxxd\s+-r/)) add("danger", "Runs code that is not shown here");
  if (runs(/^rm$/) && has(/\s-[a-zA-Z]*[rRf]/)) add(SYSTEM_PATH.test(step) || has(/\s\/(\s|$)|\s\/\*/) ? "danger" : "warn", "Deletes files");
  if (has(/\bchmod\b.*(\+s|\b[2467][0-7]{3}\b|u\+s|g\+s)/)) add("danger", "Makes a program run as its owner (setuid)");
  else if (runs(/^(chmod|chown|chgrp)$/)) add(SYSTEM_PATH.test(step) ? "danger" : "warn", "Changes file permissions");
  if (has(/sudoers|visudo|\/etc\/(passwd|shadow|group|gshadow)\b|\b(useradd|usermod|userdel|groupadd|gpasswd|passwd|adduser|chpasswd)\b/))
    add("danger", "Changes accounts or who may use sudo");
  if (has(/authorized_keys|sshd_config|\/etc\/ssh\//)) add("danger", "Changes SSH access");
  if (has(/\/etc\/pam\.d|polkit/)) add("danger", "Changes how logins are checked");
  if (has(/>>?\s*['"]?\/(etc|usr|boot|root|bin|sbin|lib)\//) || (runs(/^(tee|install|cp|mv|ln|rsync|dd)$/) && SYSTEM_PATH.test(step)) || (runs(/^sed$/) && has(/\s-i/) && SYSTEM_PATH.test(step)))
    add("danger", "Writes system files");
  if (has(/\bcrontab\b|\/etc\/cron|systemd\/system|\.timer\b/) && !has(/^\s*(cat|ls|systemctl\s+(status|cat|list))/)) add("warn", "Schedules or installs a service");
  if (runs(/^systemctl$/) && has(/\b(enable|disable|mask|unmask|start|stop|restart|reload|kill|daemon-reload|edit|set-property)\b/)) add("warn", "Changes a running service");
  if (runs(/^(docker|podman)$/)) {
    if (has(/--privileged|--pid[= ]host|--net(work)?[= ]host|-v\s+\/:|--volume[= ]\/:|docker\.sock|--cap-add/)) add("danger", "Container with access to the host");
  }
  if (runs(/^(iptables|ip6tables|nft|ufw|firewall-cmd)$/)) add("warn", "Changes the firewall");
  if (runs(/^(dd|mkfs.*|fdisk|sfdisk|parted|wipefs|shred|mkswap)$/)) add("danger", "Writes a disk directly");
  if (runs(/^(apt|apt-get|dpkg|snap|pip\d*|npm|bun|cargo)$/) && has(/\b(install|remove|purge|i|add|-i)\b/)) add("warn", "Installs or removes software");
  if (runs(/^(python\d*(\.\d+)?|perl|ruby|node|php)$/) && has(/\s-[ce]\b/)) add("danger", "Runs a program given inline");
  if (runs(/^(nc|ncat|socat|telnet)$/) || has(/\/dev\/tcp\//)) add("danger", "Opens a network connection");
  if (has(/\bkill(all)?\b|\bpkill\b|\breboot\b|\bshutdown\b|\bpoweroff\b/)) add("warn", "Stops processes or the machine");
  return f;
}

/** The steps of a shell-script request with their warnings, or null when it is a single command. */
export function commandSteps(argv: string[]): Step[] | null {
  const script = shellScript(argv);
  if (script === null) return null;
  const steps = split(script);
  if (steps === null) {
    const flags = flagsOf(script);
    flags.unshift({ tone: "danger", text: "Could not be split reliably: read the exact command" });
    return [{ text: script, join: "", flags, comment: false }];
  }
  steps.forEach((s, i) => {
    s.flags = flagsOf(s.text, s.join === "|" ? steps[i + 1]?.text : undefined);
    // The shell a download is piped into runs that code too.
    const prev = steps[i - 1];
    const fetched = prev?.join === "|" && prev.flags.find((f) => f.text === "Runs code downloaded from the internet");
    if (fetched && !s.flags.some((f) => f.text === fetched.text)) s.flags.unshift(fetched);
  });
  return steps;
}

/** Warnings for a request that is one command (no shell script). */
export function commandFlags(argv: string[]): Flag[] {
  const args = argv.map(undisplay);
  return flagsOf(args.map((a) => (/\s/.test(a) ? `'${a}'` : a)).join(" "));
}
