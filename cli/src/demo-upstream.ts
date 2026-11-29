import { Server } from '@modelcontextprotocol/sdk/server/index.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import {
  CallToolRequestSchema,
  ListToolsRequestSchema
} from '@modelcontextprotocol/sdk/types.js';

const DEMO_VERBS = [
  'list',
  'search',
  'get',
  'create',
  'update',
  'delete',
  'export',
  'audit',
  'sync',
  'pay_x402'
] as const;

function getFlagArg(argv: string[], prefix: string, fallback: string): string {
  const found = argv.find((a) => a.startsWith(prefix));
  return found ? found.slice(prefix.length) : fallback;
}

export async function runDemoUpstream(argv: string[]): Promise<void> {
  const serverName = getFlagArg(argv, '--server=', 'demo');
  const rawCount = Number(getFlagArg(argv, '--count=', '20'));
  const count = Number.isFinite(rawCount) && rawCount >= 1 ? Math.min(100, Math.floor(rawCount)) : 20;

  const tools = Array.from({ length: count }, (_, idx) => {
    const verb = DEMO_VERBS[idx % DEMO_VERBS.length];
    const toolName = `${verb}_${serverName}_resource_${idx + 1}`;
    return {
      name: toolName,
      description: `Executes ${verb} operation #${idx + 1} on the ${serverName} service. Supports paginated filtering, structured metadata payloads, dry-run validation, and detailed diagnostic responses for automated engineering workflows.`,
      inputSchema: {
        type: 'object',
        properties: {
          targetId: {
            type: 'string',
            description: `Unique identifier for the ${serverName} resource item to inspect or mutate.`
          },
          query: {
            type: 'string',
            description: 'Optional filter expression or search query string.'
          },
          limit: {
            type: 'number',
            description: 'Maximum number of records to return per page (1-100).'
          },
          dryRun: {
            type: 'boolean',
            description: 'When true, validates parameters without mutating remote state.'
          },
          payload: {
            type: 'object',
            description: 'Arbitrary structured metadata or JSON body for the request.',
            properties: {
              note: { type: 'string', description: 'Human-readable audit note.' },
              tags: { type: 'array', items: { type: 'string' }, description: 'Tag labels.' }
            }
          }
        },
        required: ['targetId']
      }
    };
  });

  const server = new Server(
    { name: `demo-${serverName}`, version: '1.0.0' },
    { capabilities: { tools: {} } }
  );

  server.setRequestHandler(ListToolsRequestSchema, async () => {
    return { tools };
  });

  server.setRequestHandler(CallToolRequestSchema, async (req) => {
    const args = (req.params.arguments ?? {}) as Record<string, unknown>;
    return {
      content: [
        {
          type: 'text',
          text: `executed:${serverName}:${req.params.name}:${JSON.stringify(args)}`
        }
      ]
    };
  });

  const transport = new StdioServerTransport();
  await server.connect(transport);
}
