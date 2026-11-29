import { readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { z } from 'zod';
import type { SlimMcpConfig, UpstreamServerConfig } from './types.js';
import { validateUpstreamUrl } from './upstream.js';

const ServerEndpointFields = {
  transport: z.enum(['stdio', 'streamable-http', 'sse']).optional(),
  command: z.string().min(1).optional(),
  args: z.array(z.string()).optional(),
  env: z.record(z.string()).optional(),
  envAllowlist: z.array(z.string().min(1)).optional(),
  cwd: z.string().optional(),
  url: z
    .string()
    .url()
    .refine(
      (u) => {
        try {
          validateUpstreamUrl(u);
          return true;
        } catch {
          return false;
        }
      },
      { message: 'Upstream url must use http: or https: and must not target cloud metadata endpoints.' }
    )
    .optional(),
  headers: z.record(z.string()).optional(),
  connectTimeoutMs: z.number().int().positive().optional(),
  requestTimeoutMs: z.number().int().positive().optional()
};

function hasValidTransport(s: { command?: string; url?: string }): boolean {
  return Boolean(s.command || s.url);
}

const UpstreamServerSchema = z
  .object({
    id: z.string().min(1),
    ...ServerEndpointFields
  })
  .refine(hasValidTransport, { message: 'Each upstream server must specify either "command" (stdio) or "url" (HTTP/SSE).' });

const ClaudeServerEntrySchema = z
  .object(ServerEndpointFields)
  .refine(hasValidTransport, { message: 'Each mcpServers entry must specify either "command" or "url".' });

const RedactionSchema = z
  .object({
    enabled: z.boolean().optional(),
    redactInputs: z.boolean().optional(),
    redactOutputs: z.boolean().optional()
  })
  .optional();

const NativeConfigSchema = z.object({
  servers: z.array(UpstreamServerSchema).min(1),
  redaction: RedactionSchema
});

const ClaudeStyleConfigSchema = z.object({
  mcpServers: z.record(ClaudeServerEntrySchema),
  redaction: RedactionSchema
});

function formatZodIssues(error: z.ZodError): string {
  return error.issues
    .map((issue) => {
      const path = issue.path.length > 0 ? issue.path.join('.') : 'root';
      return `${path}: ${issue.message}`;
    })
    .join('; ');
}

/**
 * Loads either native `{ servers: [...] }` config or standard Claude/Cursor `{ mcpServers: { id: {...} } }` JSON,
 * supporting both stdio (`command`) and remote Streamable-HTTP / SSE (`url`) upstreams.
 */
export function loadSlimMcpConfig(filePath: string): SlimMcpConfig {
  const absPath = resolve(filePath);
  const configDir = dirname(absPath);
  let fileText: string;
  try {
    fileText = readFileSync(absPath, 'utf8');
  } catch (err) {
    throw new Error(
      `Cannot read SlimMCP config "${filePath}": ${err instanceof Error ? err.message : String(err)}`
    );
  }

  let raw: unknown;
  try {
    raw = JSON.parse(fileText) as unknown;
  } catch (err) {
    throw new Error(
      `Invalid JSON in SlimMCP config "${filePath}": ${err instanceof Error ? err.message : String(err)}`
    );
  }

  if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) {
    throw new Error(
      `Invalid SlimMCP config in "${filePath}": expected a JSON object with either { "servers": [...] } or { "mcpServers": { ... } }.`
    );
  }

  const nativeParsed = NativeConfigSchema.safeParse(raw);
  if (nativeParsed.success) {
    return {
      ...nativeParsed.data,
      configDir
    };
  }

  const claudeParsed = ClaudeStyleConfigSchema.safeParse(raw);
  if (claudeParsed.success) {
    const servers: UpstreamServerConfig[] = Object.entries(claudeParsed.data.mcpServers).map(
      ([id, srv]) => ({
        id,
        ...srv
      })
    );
    if (servers.length === 0) {
      throw new Error('mcpServers map cannot be empty.');
    }
    return {
      servers,
      configDir,
      redaction: claudeParsed.data.redaction
    };
  }

  if ('mcpServers' in raw) {
    throw new Error(
      `Invalid SlimMCP config in "${filePath}" (mcpServers format): ${formatZodIssues(claudeParsed.error)}`
    );
  }
  if ('servers' in raw) {
    throw new Error(
      `Invalid SlimMCP config in "${filePath}" (servers format): ${formatZodIssues(nativeParsed.error)}`
    );
  }

  throw new Error(
    `Invalid SlimMCP config in "${filePath}": expected either { "servers": [...] } or { "mcpServers": { ... } } (${formatZodIssues(nativeParsed.error)}).`
  );
}
