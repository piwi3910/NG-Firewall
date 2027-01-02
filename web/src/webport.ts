/** Where the web interface and API answer when the configuration does not say. */
export const usualPort = 4443;

/** The address of the web interface of a firewall. */
export function webOrigin(host: string, port = usualPort) {
  const name = host.includes(":") && !host.startsWith("[") ? `[${host}]` : host;
  return `https://${name}${port === 443 ? "" : `:${port}`}`;
}

/**
 * Where to go when the web interface moved from one port to another. Nothing, when it
 * did not move or the browser reaches it through a port of something in between.
 */
export function moved(at: { hostname: string; port: string; pathname: string; search: string }, was: number, now: number): string | undefined {
  if (was === now || Number(at.port || 443) !== was) return undefined;
  return webOrigin(at.hostname, now) + at.pathname + at.search;
}
