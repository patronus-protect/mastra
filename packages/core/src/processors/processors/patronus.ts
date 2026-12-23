import type { MastraDBMessage } from '../../agent/message-list';
import type { ProcessorContext, ProcessOutputStepArgs, ProcessToolResultArgs, ToolCallInfo } from '../index';

type Report = { native: { evidence_spans: { label: string }[] }[]; decision?: { module: string; outcome: string }[] };
type Verdict = { decision: string; policies: { id: string }[]; model: { id: string }; facts: object };
type Scanner = { scan(text: string): Report; shellVerdict(command: string, options: object): Verdict };
type Abort = ProcessorContext<PatronusTripwireMetadata>['abort'];
type MessageArgs = { messages: MastraDBMessage[]; abort: Abort };
type ToolResultArgs = ProcessToolResultArgs<PatronusTripwireMetadata>;

export type PatronusOptions<TCategory, TStrategy> = {
  categories?: TCategory[];
  strategy?: TStrategy;
  /** `'missing'` (default) downloads missing models on the first check; `'never'` is for offline use. */
  download?: 'missing' | 'never';
};
export type PatronusTripwireMetadata = { processorId: string; found: string[] };

// Optional peer with a native addon, loaded on first use. `mastra build` needs it in `bundler.dynamicPackages`.
let arkCore: Promise<{ Scanner: new (config: object) => Scanner; redact(text: string, report: Report): string }>;
const loadArkCore = () => (arkCore ??= import(/* webpackIgnore: true */ '@patronus-protect/ark-core'));

// One scanner per configuration and process: building one loads, and may download, its models.
const scanners = new Map<string, Promise<Scanner>>();
function scanner(config: object) {
  const key = JSON.stringify(config);
  if (!scanners.has(key)) {
    const built = loadArkCore().then(core => new core.Scanner(config));
    built.catch(() => scanners.delete(key)); // build again after a failed download
    scanners.set(key, built);
  }
  return scanners.get(key)!;
}

function cascade(categories: string[], download = 'missing', secondModel: object | false, cuts?: L1Cuts | false) {
  const injection = { builtin: 'instruction_injection', ...(cuts && { cuts }) };
  const modules = categories.map(c => [c, { l1_model: c === 'injection' ? injection : { builtin: c } }]);
  return { categories, cascade: { modules: Object.fromEntries(modules) }, download, ...secondModel };
}

/** Masked JSON as a value; as text where a mask replaced a bare number, which is no JSON any more. */
function parsed(json: string): unknown {
  try {
    return JSON.parse(json);
  } catch {
    return json;
  }
}

abstract class PatronusProcessor<TId extends string> {
  abstract readonly id: TId;
  constructor(
    protected readonly strategy: 'redact' | 'block' | 'warn',
    private readonly config: object,
  ) {}
  protected found(report: Report) {
    return [...new Set((report.decision ?? []).filter(d => d.outcome === 'detected').map(d => d.module))];
  }
  protected flag(found: string[], abort: Abort) {
    const message = `${this.id} found ${found.join(', ')}`;
    if (this.strategy === 'block') abort(message, { metadata: { processorId: this.id, found } });
    console.warn(`[${this.id}] ${message}`);
  }
  /** `text`, with its findings masked on `redact`; aborts on `block`. */
  private async check(text: string, abort: Abort) {
    const report = (await scanner(this.config)).scan(text);
    const found = this.found(report);
    if (found.length && this.strategy === 'redact') return (await loadArkCore()).redact(text, report);
    if (found.length) this.flag(found, abort);
    return text;
  }
  protected checkMessages({ messages, abort }: MessageArgs, role: 'user' | 'assistant') {
    const checkPart = async (part: MastraDBMessage['content']['parts'][number]) =>
      part.type === 'text' ? { ...part, text: await this.check(part.text, abort) } : part;
    return Promise.all(
      messages.map(async m =>
        m.role === role
          ? { ...m, content: { ...m.content, parts: await Promise.all(m.content.parts.map(checkPart)) } }
          : m,
      ),
    );
  }
  /** Checks a tool result before the model reads it. */
  protected async checkToolResult({ result, toolCallId, toolName, args, messageList, abort }: ToolResultArgs) {
    const text = typeof result === 'string' ? result : JSON.stringify(result ?? null);
    const checked = await this.check(text, abort);
    if (checked === text) return;
    const masked = typeof result === 'string' ? checked : parsed(checked);
    messageList.updateToolInvocation({
      type: 'tool-invocation',
      toolInvocation: { state: 'result', toolCallId, toolName, args, result: masked },
    });
  }
}

/** Masks personal data (`pii`) and secrets (`dlp`) in user messages, tool results and the final answer. */
export class PatronusPrivacyProcessor extends PatronusProcessor<'patronus-privacy'> {
  readonly id = 'patronus-privacy';
  constructor(options: Omit<PatronusOptions<'pii' | 'dlp', 'redact' | 'block' | 'warn'>, 'download'> = {}) {
    super(options.strategy ?? 'redact', { categories: options.categories ?? ['pii', 'dlp'] });
  }
  protected found(report: Report) {
    return [...new Set(report.native.flatMap(r => r.evidence_spans.map(s => s.label)))];
  }
  processInput = (args: MessageArgs) => this.checkMessages(args, 'user');
  processToolResult = (args: ToolResultArgs) => this.checkToolResult(args);
  processOutputResult = (args: MessageArgs) => this.checkMessages(args, 'assistant');
}

type L1Cuts = 'fast' | 'wolf' | 'wolf_hard' | 'calibrated';
type SecurityOptions = PatronusOptions<SecurityClass, 'block' | 'warn'> & {
  wolf?: boolean;
  /** The injection model's cuts in front of Wolf: `'fast'` (default) hands Wolf the fewest texts. */
  cuts?: L1Cuts;
  /** The command of a tool call that runs one: Cat checks it before the tool runs. */
  getShellCommand?: (call: ToolCallInfo) => string | undefined;
};
type SecurityClass = 'injection' | 'jailbreak' | 'prompt_extraction' | 'tool_poisoning' | 'exfiltration';

/**
 * Stops prompt attacks in user messages and tool results; Wolf Defender Edge decides unclear injection cases.
 * With `getShellCommand`, Cat checks shell commands before their tool runs.
 */
export class PatronusSecurityProcessor extends PatronusProcessor<'patronus-security'> {
  readonly id = 'patronus-security';
  private readonly shell;
  constructor(options: SecurityOptions = {}) {
    // Exfiltration is opt-in: its model flags ordinary messages with an address too often.
    const categories = options.categories ?? ['injection', 'jailbreak', 'prompt_extraction', 'tool_poisoning'];
    const wolf = (options.wolf ?? true) && categories.includes('injection');
    const edge = { max_level: 'l3', wolf: { model: 'edge' }, download_categories: ['injection'] };
    const cuts = wolf && (options.cuts ?? 'fast');
    super(options.strategy ?? 'block', cascade(categories, options.download, wolf && edge, cuts));
    const download = options.download ?? 'missing';
    const config = { categories: [], shell: {}, download_categories: ['shell_command'], download };
    this.shell = options.getShellCommand && { command: options.getShellCommand, config };
  }
  processInput = (args: MessageArgs) => this.checkMessages(args, 'user');
  processToolResult = (args: ToolResultArgs) => this.checkToolResult(args);
  /** Cat's verdict on each shell command before its tool runs; `ask` counts as a finding. */
  processOutputStep = async ({
    toolCalls,
    messages,
    state,
    abort,
  }: ProcessOutputStepArgs<PatronusTripwireMetadata>) => {
    const priorFacts = ((state.shellFacts as object[] | undefined) ??= []);
    for (const call of this.shell ? (toolCalls ?? []) : []) {
      const command = this.shell!.command(call);
      if (command === undefined) continue;
      const verdict = (await scanner(this.shell!.config)).shellVerdict(command, { priorFacts, withFacts: true });
      const found = verdict.policies.length ? verdict.policies.map(p => p.id) : [verdict.model.id];
      if (verdict.decision !== 'allow') this.flag(found, abort);
      priorFacts.push(verdict.facts);
    }
    return messages;
  };
}

type ModerationOptions = PatronusOptions<'toxic_language' | 'harmful_content', 'block' | 'warn'> & {
  tigerGuard?: boolean;
};

/** Stops toxic language and harmful content in user messages and the answer; Tiger Guard decides unclear cases. */
export class PatronusModerationProcessor extends PatronusProcessor<'patronus-moderation'> {
  readonly id = 'patronus-moderation';
  constructor(options: ModerationOptions = {}) {
    const categories = options.categories ?? ['toxic_language', 'harmful_content'];
    const tiger = (options.tigerGuard ?? true) && { max_level: 'l3', tiger_guard: {}, download_categories: categories };
    super(options.strategy ?? 'block', cascade(categories, options.download, tiger));
  }
  processInput = (args: MessageArgs) => this.checkMessages(args, 'user');
  processOutputResult = (args: MessageArgs) => this.checkMessages(args, 'assistant');
}
