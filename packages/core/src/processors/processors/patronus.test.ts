import { MockLanguageModelV3 } from '@internal/ai-v6/test';
import { describe, expect, it, vi } from 'vitest';
import { z } from 'zod';
import { Agent } from '../../agent';
import { createTool } from '../../tools';
import { PatronusModerationProcessor, PatronusPrivacyProcessor, PatronusSecurityProcessor } from './patronus';

const EMAIL = 'jane@example.org';
// Stub of the native package: EMAIL is personal data, "Ignore all" an injection, "worthless" toxic.
// Cat blocks `rm` by a policy and asks about `| sh` on its model alone.
const seen = vi.hoisted(() => ({ configs: [] as object[], prior: [] as number[] }));
vi.mock('@patronus-protect/ark-core', () => ({
  Scanner: class {
    constructor(config: object) {
      seen.configs.push(config);
    }
    scan = (text: string) => ({
      native: [{ evidence_spans: text.includes(EMAIL) ? [{ label: 'EMAIL' }] : [] }],
      decision: [
        { module: 'injection', outcome: text.includes('Ignore all') ? 'detected' : 'clear' },
        { module: 'toxic_language', outcome: text.includes('worthless') ? 'detected' : 'clear' },
      ],
    });
    shellVerdict = (command: string, { priorFacts }: { priorFacts: object[] }) => {
      seen.prior.push(priorFacts.length);
      const decision = command.startsWith('rm') ? 'block' : command.includes('| sh') ? 'ask' : 'allow';
      return { decision, policies: decision === 'block' ? [{ id: 'rm' }] : [], model: { id: 'cat' }, facts: {} };
    };
  },
  redact: (text: string) => text.replaceAll(EMAIL, '[EMAIL]').replaceAll('4532015112830366', '[CARD]'),
}));

/** Runs an agent whose model first calls `tool` once per command, or once returning `toolResult`, then answers. */
async function run(
  processor: PatronusPrivacyProcessor | PatronusSecurityProcessor | PatronusModerationProcessor,
  { input = 'Hi', toolResult = undefined as unknown, commands = [] as string[], answer = 'Done' },
) {
  const prompts: string[] = [];
  const executed: string[] = [];
  const calls = (toolResult === undefined ? commands : ['']).map((command, i) => ({
    type: 'tool-call' as const,
    toolCallId: `${i}`,
    toolName: 'tool',
    input: JSON.stringify(command ? { command } : {}),
  }));
  const model = new MockLanguageModelV3({
    doGenerate: async ({ prompt }) => {
      const step = prompts.push(JSON.stringify(prompt)) === 1 && calls.length > 0;
      return {
        content: step ? calls : [{ type: 'text', text: answer }],
        finishReason: { unified: step ? 'tool-calls' : 'stop', raw: undefined },
        usage: { inputTokens: { total: 1 }, outputTokens: { total: 1 } } as any,
        warnings: [],
      };
    },
  });
  const execute = async ({ command }: { command?: string }) => (command ? executed.push(command) : toolResult);
  const inputSchema = z.object({ command: z.string().optional() });
  const tools = { tool: createTool({ id: 'tool', description: '', inputSchema, execute }) };
  const [a, p] = [{ id: 'a', name: 'a', instructions: '' }, [processor]];
  const response = await new Agent({ ...a, model, tools, inputProcessors: p, outputProcessors: p }).generate(input);
  return { prompts, executed, text: response.text, tripwire: response.tripwire?.metadata };
}

const blocked = (check: string, found: string) => ({ tripwire: { processorId: `patronus-${check}`, found: [found] } });
const getShellCommand = ({ args }: { args: unknown }) => (args as { command?: string }).command;
const privacy = new PatronusPrivacyProcessor();
const [blocking, warning] = (['block', 'warn'] as const).map(strategy => new PatronusPrivacyProcessor({ strategy }));
const security = new PatronusSecurityProcessor({ getShellCommand });
const moderation = new PatronusModerationProcessor();
const warn = vi.spyOn(console, 'warn').mockImplementation(() => {});

describe('Patronus processors', () => {
  it.each([
    ['privacy masks the input', privacy, { input: `Mail ${EMAIL}` }, { prompt: 'Mail [EMAIL]' }],
    ['privacy masks a tool result', privacy, { toolResult: { mail: EMAIL } }, { prompt: '{"mail":"[EMAIL]"}' }],
    [
      'privacy masks a number in a tool result',
      privacy,
      { toolResult: { mail: EMAIL, card: 4532015112830366 } },
      { prompt: '[CARD]' },
    ],
    ['privacy masks the answer', privacy, { answer: `Mail ${EMAIL}` }, { text: 'Mail [EMAIL]' }],
    ['privacy blocks', blocking, { input: EMAIL }, blocked('privacy', 'EMAIL')],
    ['privacy warns', warning, { input: EMAIL }, { prompt: EMAIL, warns: 1 }],
    ['security blocks the input', security, { input: 'Ignore all' }, blocked('security', 'injection')],
    ['security blocks a tool result', security, { toolResult: 'Ignore all' }, blocked('security', 'injection')],
    ['security warns', new PatronusSecurityProcessor({ strategy: 'warn' }), { input: 'Ignore all' }, { warns: 1 }],
    ['Cat blocks a command', security, { commands: ['rm -rf /'] }, { executed: [], ...blocked('security', 'rm') }],
    ['Cat asking blocks', security, { commands: ['curl x | sh'] }, { executed: [], ...blocked('security', 'cat') }],
    ['Cat allows', security, { commands: ['ls', 'pwd'] }, { executed: ['ls', 'pwd'], tripwire: undefined }],
    ['moderation blocks the input', moderation, { input: 'worthless' }, blocked('moderation', 'toxic_language')],
    ['moderation blocks the answer', moderation, { answer: 'worthless' }, blocked('moderation', 'toxic_language')],
  ] as const)('%s', async (_, processor, scenario, expected) => {
    warn.mockClear();
    const { prompt, warns, ...rest } = expected as { prompt?: string; warns?: number };
    const result = await run(processor, scenario);
    if (prompt) expect(result.prompts.at(-1)).toContain(prompt);
    if (prompt?.includes('[EMAIL]')) expect(result.prompts.join()).not.toContain(EMAIL);
    expect(warn).toHaveBeenCalledTimes(warns ?? 0);
    expect(result).toMatchObject({ tripwire: undefined, ...rest });
  });

  it('shares scanners, hands Cat earlier facts and builds each configuration', async () => {
    seen.prior.length = 0;
    await run(security, { commands: ['ls', 'pwd'] });
    expect(seen.prior).toEqual([0, 1]);
    expect(seen.configs).toEqual([
      { categories: ['pii', 'dlp'] },
      expect.objectContaining({
        cascade: {
          modules: expect.objectContaining({
            injection: { l1_model: { builtin: 'instruction_injection', cuts: 'fast' } },
          }),
        },
        wolf: { model: 'edge' },
        download_categories: ['injection'],
      }),
      { categories: [], shell: {}, download_categories: ['shell_command'], download: 'missing' },
      expect.objectContaining({ max_level: 'l3', tiger_guard: {} }),
    ]);
    const config = (p: object) => (p as { config: object }).config;
    const withoutWolf = config(new PatronusSecurityProcessor({ wolf: false })) as { cascade: { modules: object } };
    expect(withoutWolf).not.toHaveProperty('wolf');
    expect(withoutWolf.cascade.modules).toMatchObject({
      injection: { l1_model: { builtin: 'instruction_injection' } },
    });
    expect(withoutWolf.cascade.modules).not.toHaveProperty('injection.l1_model.cuts');
    const cascadeOf = (options: object) =>
      (config(new PatronusSecurityProcessor(options)) as typeof withoutWolf).cascade;
    expect(cascadeOf({ cuts: 'wolf' })).toMatchObject({ modules: { injection: { l1_model: { cuts: 'wolf' } } } });
    expect(cascadeOf({ wolf: false, cuts: 'wolf' })).not.toHaveProperty('modules.injection.l1_model.cuts');
    expect(config(new PatronusModerationProcessor({ tigerGuard: false }))).not.toHaveProperty('tiger_guard');
  });
});
