// Display helpers. Nothing here turns email content into a live link.

/** "http://evil.example/x" -> "hxxp://evil[.]example/x", so a copied or tapped value can't open the site. */
export function defangUrl(href: string): string {
  try {
    const u = new URL(href);
    const scheme = u.protocol.replace(/^http/i, "hxxp").replace(":", "");
    const auth = u.username ? `${u.username}${u.password ? ":" + u.password : ""}@` : "";
    return `${scheme}://${auth}${defangHost(u.hostname)}${u.port ? ":" + u.port : ""}${u.pathname}${u.search}${u.hash}`;
  } catch {
    return href.replace(/^http/i, "hxxp").replace(/\./g, "[.]");
  }
}

export function defangHost(host: string): string {
  return host.replace(/\./g, "[.]");
}

/** Defang anything that looks like a URL or domain inside free text (signal evidence). */
export function defangText(text: string): string {
  return text
    .replace(/\bhttps?:\/\/[^\s"<>]+/gi, (m) => defangUrl(m))
    .replace(/\b((?:[a-z0-9-]+\.)+[a-z]{2,})\b(?!\])/gi, (m) => (m.includes("[.]") ? m : defangHost(m)));
}

const dateFmt = new Intl.DateTimeFormat(undefined, { dateStyle: "medium", timeStyle: "short" });

export function formatDate(iso: string | null | undefined): string {
  return iso ? dateFmt.format(new Date(iso)) : "";
}

export function formatBytes(n: number): string {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / 1024 / 1024).toFixed(1)} MB`;
}
