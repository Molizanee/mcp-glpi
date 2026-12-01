import { createHash } from 'node:crypto';
import { GlpiClient, GlpiConfig } from './glpi-client.js';
import { GlpiError, normalizeApiVersion, normalizeGlpiUrl } from './http.js';
import type { SessionStatus } from './sessions.js';

export const GLOBAL_CREDENTIAL_VARS = [
  'GLPI_AUTH_METHOD', 'GLPI_USERNAME', 'GLPI_PASSWORD',
  'GLPI_CLIENT_ID', 'GLPI_CLIENT_SECRET', 'GLPI_ACCESS_TOKEN',
] as const;
export const USER_AUTH_CLIENT_ID = 'mcp-gateway';
export const USER_REFUSED_MESSAGE = 'GLPI refused the user credentials. Sign in to GLPI again.';
export const CONFIGURE_DISABLED_MESSAGE =
  'glpi_configure_connection is disabled: this server uses the GLPI account of each user.';

/**
 * Read GLPI_USER_TOKEN_HEADER and validate the per-user mode configuration.
 * Returns the lowercased header name, or undefined when the mode is off.
 */
export function readUserTokenHeader(env: NodeJS.ProcessEnv): string | undefined {
  const raw = env.GLPI_USER_TOKEN_HEADER?.trim();
  if (!raw) return undefined;
  const name = raw.toLowerCase();
  if (!/^[!#$%&'*+\-.^_`|~0-9a-z]+$/.test(name) || name === 'authorization') {
    throw new Error('GLPI_USER_TOKEN_HEADER must be an HTTP header name other than "authorization".');
  }
  if (env.MCP_TRANSPORT !== 'http') {
    throw new Error('GLPI_USER_TOKEN_HEADER requires MCP_TRANSPORT=http.');
  }
  if (!env.GLPI_URL?.trim()) {
    throw new Error('GLPI_USER_TOKEN_HEADER requires GLPI_URL.');
  }
  if (!env.MCP_AUTH_TOKEN?.trim()) {
    throw new Error('GLPI_USER_TOKEN_HEADER requires MCP_AUTH_TOKEN.');
  }
  for (const v of GLOBAL_CREDENTIAL_VARS) {
    if (env[v]?.trim()) {
      throw new Error(
        `GLPI_USER_TOKEN_HEADER cannot be combined with ${v}: per-user mode never uses a shared GLPI identity.`
      );
    }
  }
  return name;
}

/** Extract the b64token (RFC 6750) from an exact `Bearer <token>` value. */
export function parseUserBearer(value: string | null): string | null {
  const m = value === null ? null : /^Bearer ([A-Za-z0-9\-._~+/]+=*)$/.exec(value);
  return m ? m[1] : null;
}

/** Tool result returned when GLPI rejects the user's token mid-call. */
export function userRefusedToolResult() {
  return {
    content: [{ type: 'text' as const, text: USER_REFUSED_MESSAGE }],
    isError: true,
    _meta: {
      'arara/outcome': 'refused',
      'arara/cause_service': 'glpi',
      'arara/cause_class': 'identity',
      'arara/cause_detail': 'glpi_user_unauthorized',
    },
  };
}

export type TokenCheck = 'valid' | 'refused';

interface UserEntry {
  client: GlpiClient;
  lastUsedAt: number;
  validUntil: number;
}

/**
 * One GlpiClient per GLPI user token, keyed by the token's SHA-256.
 *
 * The Map's insertion order tracks use (LRU): each access re-inserts the
 * entry, so the first entry is always the least recently used. Idle entries
 * and overflow are pruned lazily when a new entry is created.
 */
export class UserClientRegistry {
  private readonly entries = new Map<string, UserEntry>();
  private readonly baseConfig: GlpiConfig;
  private readonly maxEntries: number;
  private readonly idleTtlMs: number;
  private readonly validationTtlMs: number;
  private readonly now: () => number;
  private readonly url: string;
  private readonly apiVersion: string;

  constructor(opts: {
    baseConfig: GlpiConfig;
    maxEntries?: number;
    idleTtlMs?: number;
    validationTtlMs?: number;
    now?: () => number;
  }) {
    this.baseConfig = opts.baseConfig;
    this.maxEntries = opts.maxEntries ?? 1000;
    this.idleTtlMs = opts.idleTtlMs ?? 10 * 60_000;
    this.validationTtlMs = opts.validationTtlMs ?? 5 * 60_000;
    this.now = opts.now ?? Date.now;
    this.url = normalizeGlpiUrl(opts.baseConfig.url);
    this.apiVersion = normalizeApiVersion(opts.baseConfig.apiVersion);
  }

  get size(): number {
    return this.entries.size;
  }

  clientFor(token: string): GlpiClient {
    return this.entry(token).client;
  }

  /** Validate the token against GLPI (cached); network/5xx errors propagate. */
  async check(token: string): Promise<TokenCheck> {
    const e = this.entry(token);
    if (e.validUntil > this.now()) return 'valid';
    try {
      await e.client.getFullSession();
    } catch (error) {
      if (error instanceof GlpiError && (error.status === 401 || error.status === 403)) {
        this.forget(token);
        return 'refused';
      }
      throw error;
    }
    e.validUntil = this.now() + this.validationTtlMs;
    return 'valid';
  }

  forget(token: string): void {
    this.entries.delete(hashToken(token));
  }

  status(): SessionStatus {
    return { configured: true, authMethod: 'bearer', url: this.url, apiVersion: this.apiVersion };
  }

  private entry(token: string): UserEntry {
    const key = hashToken(token);
    const now = this.now();
    let e = this.entries.get(key);
    if (e) {
      this.entries.delete(key);
      if (now - e.lastUsedAt > this.idleTtlMs) e = undefined;
    }
    if (!e) {
      this.prune(now);
      e = {
        client: new GlpiClient({ ...this.baseConfig, authMethod: 'bearer', accessToken: token }),
        lastUsedAt: now,
        validUntil: 0,
      };
    }
    e.lastUsedAt = now;
    this.entries.set(key, e);
    return e;
  }

  private prune(now: number): void {
    for (const [k, e] of this.entries) {
      if (now - e.lastUsedAt > this.idleTtlMs || this.entries.size >= this.maxEntries) {
        this.entries.delete(k);
      } else {
        break;
      }
    }
  }
}

function hashToken(token: string): string {
  return createHash('sha256').update(token).digest('hex');
}
