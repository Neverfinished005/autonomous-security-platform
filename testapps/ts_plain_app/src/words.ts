import { words } from "./text.js";
import { quoted } from "@lib/format";

export interface Counted {
  count: number;
}

export function countWords(text: string): number {
  return words(text).length;
}

export function longest(text: string): string {
  const all: string[] = words(text);
  return quoted(all.reduce((a, b) => (b.length > a.length ? b : a), ""));
}
