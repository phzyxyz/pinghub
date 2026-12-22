// The hosting API returns an HTTP(S) origin and decoded asset paths.
// Match the server's url_path escaping, including literal % and ? in names.
function segment(value: string): string {
  return encodeURIComponent(value).replace(/[!'()*]/g, c => `%${c.charCodeAt(0).toString(16).toUpperCase()}`);
}

export function cdnUrl(base: string, kind: "i" | "f", name: string, path: string, preset = ""): string | null {
  if (!/^[A-Za-z0-9][A-Za-z0-9_-]{0,62}$/.test(name)) return null;
  const parts = path.split("/");
  if (parts.some(part => !part || part === "." || part === "..")) return null;
  try {
    const url = new URL(base);
    if ((url.protocol !== "http:" && url.protocol !== "https:") ||
        url.username || url.password || url.pathname !== "/" || url.search || url.hash) return null;
    url.pathname = `/cdn/${kind}/${name}/${parts.map(segment).join("/")}`;
    if (kind === "i" && preset) url.searchParams.set("preset", preset);
    return url.href;
  } catch {
    return null;
  }
}
