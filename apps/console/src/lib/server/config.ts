import "server-only";

import {
  validateConsoleOrigins,
  validateControlPlaneOrigin,
  validateControlPlaneToken,
  validateUpstreamTimeoutMs,
} from "../validation";

export interface ConsoleServerConfig {
  readonly controlPlaneOrigin: string;
  readonly controlPlaneToken: string;
  readonly timeoutMs: number;
  readonly allowedOrigins: ReadonlySet<string>;
}

export type ConsoleConfigResult =
  | { readonly ok: true; readonly config: ConsoleServerConfig }
  | { readonly ok: false; readonly message: string };

/**
 * Loads and validates server-only environment configuration lazily per request
 * so `next build` succeeds without live runtime secrets while API routes fail
 * closed whenever any required variable is missing or invalid.
 */
export function loadConsoleServerConfig(): ConsoleConfigResult {
  const originRes = validateControlPlaneOrigin(
    process.env.DRIFTGUARD_CONTROL_PLANE_URL,
  );
  if (!originRes.ok) {
    return { ok: false, message: originRes.message };
  }

  const tokenRes = validateControlPlaneToken(
    process.env.DRIFTGUARD_CONTROL_PLANE_TOKEN,
  );
  if (!tokenRes.ok) {
    return { ok: false, message: tokenRes.message };
  }

  const timeoutRes = validateUpstreamTimeoutMs(
    process.env.DRIFTGUARD_CONTROL_PLANE_TIMEOUT_MS,
  );
  if (!timeoutRes.ok) {
    return { ok: false, message: timeoutRes.message };
  }

  const originsRes = validateConsoleOrigins(
    process.env.DRIFTGUARD_CONSOLE_ORIGIN,
  );
  if (!originsRes.ok) {
    return { ok: false, message: originsRes.message };
  }

  return {
    ok: true,
    config: {
      controlPlaneOrigin: originRes.origin,
      controlPlaneToken: tokenRes.token,
      timeoutMs: timeoutRes.timeoutMs,
      allowedOrigins: originsRes.origins,
    },
  };
}
