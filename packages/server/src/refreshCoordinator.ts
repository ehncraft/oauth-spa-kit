import { parseCookies } from "./cookies.js";
import type { SessionConfig } from "./session.js";

const inFlight = new Map<string, Promise<unknown>>();

export function coordinateRefresh<T>(
  request: Request,
  config: SessionConfig,
  refresh: () => Promise<T>,
): Promise<T> {
  const cookieName = config.cookieName ?? "__session";
  const key = parseCookies(request)[cookieName];
  if (!key) return refresh();

  const existing = inFlight.get(key);
  if (existing) return existing as Promise<T>;

  const promise = refresh().finally(() => {
    if (inFlight.get(key) === promise) inFlight.delete(key);
  });
  inFlight.set(key, promise);
  return promise;
}
