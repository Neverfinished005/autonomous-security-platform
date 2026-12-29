export function words(text: string): string[] {
  return text.split(/\s+/).filter((w: string) => w.length > 0);
}
