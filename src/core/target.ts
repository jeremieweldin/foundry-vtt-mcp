// target.ts
// Resolves a credential's `hostname` into the concrete TCP + TLS parameters
// used for every request to a Foundry server.
//
// Foundry is frequently served on a non-standard port (its own default is
// 30000, and self-hosted installs commonly sit behind TLS on something other
// than 443). It is also common for the certificate to be issued for a public
// DNS name while the fastest route to the server is a loopback or LAN address —
// connecting to the public name from inside the same network relies on the
// router hairpinning the connection, which is often slow or unreliable. To
// support that, the TLS server name is tracked separately from the TCP host so
// the certificate still validates against the name it was issued for.

import type { FoundryCredential } from "./credentials.js";

/** Default port, used when the credential names neither a port nor a suffix. */
export const DEFAULT_PORT = 443;

export interface FoundryTarget {
  /** Host to open the TCP connection to. */
  host: string;
  /** Port to open the TCP connection on. */
  port: number;
  /** TLS SNI / certificate name to validate against. */
  servername: string;
  /** `host:port` form used to build URLs (port omitted when it is 443). */
  authority: string;
}

/**
 * Resolve the connection target for a credential.
 *
 * `hostname` is accepted leniently: a scheme (`https://`) and any trailing path
 * are stripped, and a `:port` suffix is honoured. An explicit `port` field wins
 * over a suffix. `servername` defaults to the host, which is correct whenever
 * the certificate matches the address being dialled.
 */
export function resolveTarget(credential: FoundryCredential): FoundryTarget {
  const raw = (credential.hostname ?? "").trim();
  const withoutScheme = raw.replace(/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//, "");
  const authorityOnly = withoutScheme.replace(/[/?#].*$/, "");

  let host = authorityOnly;
  let suffixPort: number | undefined;

  const portSuffix = /^(.+):(\d+)$/.exec(authorityOnly);
  if (portSuffix) {
    host = portSuffix[1];
    suffixPort = Number(portSuffix[2]);
  }

  if (!host) {
    throw new Error(`Credential "${credential._id}" has an empty hostname`);
  }

  const port = credential.port ?? suffixPort ?? DEFAULT_PORT;
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error(`Credential "${credential._id}" has an invalid port: ${port}`);
  }

  const servername = credential.servername?.trim() || host;
  const authority = port === DEFAULT_PORT ? host : `${host}:${port}`;

  return { host, port, servername, authority };
}
