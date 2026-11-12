import type { EngineInterface, Register, RenderElement } from 'claude-code'

// Function-hook layer (Claude Code mods), loaded beside the command hooks in
// hooks.json. Command hooks can't rewrite a failed command's output, `@`
// attachments or `!` output; `session.append` sees every row before it is
// stored and sent, so each row's text goes through `tightlip.py --filter`.
// Claude Code versions without mods ignore this file and keep the command
// hooks alone.

// Joins a row's texts so one python process filters them all.
const SEP = '\n\u0000TIGHTLIP-SEP\u0000\n'

// `!` output arrives as `<bash-stdout>KEY=value</bash-stdout>`: the tag glued
// to the key hides it from line-anchored rules, so filter between the tags.
const TAG = /(<\/?(?:bash-input|bash-stdout|bash-stderr)>)/

const WITHHELD = '[tightlip: content not scanned, withheld]'

type Block = { type: string; [field: string]: unknown }
type Slot = { text: string; set: (s: string) => void }

// Typed as blocks, but a prompt row arrives with its content as a plain
// string; `next` only takes blocks, so a rewrite always hands blocks back.
const toBlocks = (raw: unknown): Block[] =>
  typeof raw === 'string' ? [{ type: 'text', text: raw }] : Array.isArray(raw) ? (raw as Block[]).map(b => ({ ...b })) : []

function pushText(out: Slot[], text: string, set: (s: string) => void) {
  const parts = text.split(TAG)
  if (parts.length === 1) return void out.push({ text, set })
  parts.forEach((part, k) => {
    if (k % 2 === 1 || part === '') return
    out.push({
      text: part,
      set: s => {
        parts[k] = s
        set(parts.join(''))
      },
    })
  })
}

// Every rewritable string in a row's blocks, with a setter that writes it back.
function blockSlots(content: Block[]): Slot[] {
  const out: Slot[] = []
  content.forEach((block, i) => {
    if (block.type === 'text' && typeof block.text === 'string') {
      pushText(out, block.text, s => (content[i] = { ...content[i]!, text: s }))
    } else if (block.type === 'tool_result') {
      const inner = block.content
      if (typeof inner === 'string') {
        pushText(out, inner, s => (content[i] = { ...content[i]!, content: s }))
      } else if (Array.isArray(inner)) {
        const copy = inner.map(b => ({ ...(b as Block) }))
        content[i] = { ...block, content: copy }
        copy.forEach((b, j) => {
          if (b.type === 'text' && typeof b.text === 'string') {
            pushText(out, b.text, s => (copy[j] = { ...copy[j]!, text: s }))
          }
        })
      }
    }
  })
  return out
}

// Every string inside a JSON value (a tool_response), with setters; containers
// are copied on the way down so the frozen input is never written.
function jsonSlots(value: unknown, set: (v: unknown) => void, out: Slot[]) {
  if (typeof value === 'string') {
    out.push({ text: value, set })
  } else if (Array.isArray(value)) {
    const copy = [...value]
    set(copy)
    copy.forEach((v, i) => jsonSlots(v, nv => (copy[i] = nv), out))
  } else if (value !== null && typeof value === 'object') {
    const copy: Record<string, unknown> = { ...(value as Record<string, unknown>) }
    set(copy)
    for (const k of Object.keys(copy)) jsonSlots(copy[k], nv => (copy[k] = nv), out)
  }
}

// Filters the slots in place with one python run; resolves how many changed.
async function redact($: EngineInterface, found: Slot[], env: Record<string, string>): Promise<number> {
  if (found.length === 0) return 0
  const filter = async (text: string) => {
    const r = await $.process.run(['python3', `${$.plugin.root}/scripts/tightlip.py`, '--filter'], {
      stdin: text,
      env,
      timeoutMs: 15_000,
    })
    if (r.exitCode !== 0) throw new Error(`tightlip.py exited ${r.exitCode}`)
    return r.stdout
  }
  let cleaned = (await filter(found.map(f => f.text).join(SEP))).split(SEP)
  if (cleaned.length !== found.length) cleaned = await Promise.all(found.map(f => filter(f.text)))
  let changed = 0
  found.forEach((f, i) => {
    if (cleaned[i] !== f.text) {
      f.set(cleaned[i]!)
      changed++
    }
  })
  return changed
}

// ---- Confirmation pane ------------------------------------------------------
// The command hook asks before calls that may expose secrets ({ ask } from
// classic.PreToolUse, its reason starting "tightlip:"). Where a screen can draw
// one, that ask becomes a pane like Blast Radius's: what the call would expose,
// the names (never values) of the secrets, and two buttons. The command hook
// still decides when to ask (permission mode, `strict`), so nothing is asked
// twice and Claude Code versions without mods keep the built-in dialog.

const PANE_ID = 'tightlip-confirm'
const POLL_SECONDS = '0.25'
const HOLD_LIMIT_MS = 10 * 60 * 1000
const LIST_MAX = 10

type Lang = 'vi' | 'en'
type Check = { level: string; kind: string; subject: string; names: string[]; total: number }
type Held = { command: string; check: Check; lang: Lang; decision: string | null; where: 'pane' | 'band' }

// The call being held, or null; one at a time, as Blast Radius does.
let held: Held | null = null
// The language of the person's last prompt, once one is seen.
let promptLang: Lang | null = null

const VIETNAMESE = /[ăâđêôơưạảấầẩẫậắằẳẵặẹẻẽếềểễệỉịọỏốồổỗộớờởỡợụủứừửữựỳỵỷỹ]/i

const TEXT = {
  vi: {
    leak: 'sẽ lộ secret',
    risky: 'có thể lộ secret',
    command: 'Lệnh',
    would: 'Sẽ',
    note: 'Output vẫn được che trước khi tới AI, nhưng giá trị có định dạng lạ có thể lọt.',
    proceed: 'Vẫn chạy',
    cancel: 'Huỷ',
    waiting: 'Claude đang chờ bạn trả lời',
    more: (n: number) => `+ ${n} biến nữa`,
    ran: 'tightlip: đã cho chạy',
    redacted: (n: number, where: string) => `tightlip: đã che ${n} đoạn chứa secret (${where})`,
    would_: (c: Check) => {
      const n = c.total
      switch (c.kind) {
        case 'env-dump': return n ? `in toàn bộ biến môi trường, gồm ${n} biến chứa secret` : 'in toàn bộ biến môi trường'
        case 'secret-var': return `in giá trị của $${c.subject}`
        case 'secret-cli': return `in credential từ \`${c.subject}\``
        case 'k8s-secret': return 'in giá trị secret của Kubernetes (base64, không che được)'
        case 'cred-file': return n ? `đọc file credential ${c.subject}, có ${n} giá trị secret` : `đọc file credential ${c.subject}`
        case 'cred-dir': return `tìm trong thư mục credential ${c.subject}`
        case 'risky-file': return n ? `đưa ${n} giá trị secret trong ${c.subject} cho AI` : `đọc ${c.subject}, file thường chứa secret`
        default: return `chạy \`${c.subject}\`, lệnh có thể in secret`
      }
    },
  },
  en: {
    leak: 'will expose secrets',
    risky: 'may expose secrets',
    command: 'Command',
    would: 'Would',
    note: 'The output is still redacted before the AI sees it, but values in unusual formats can slip through.',
    proceed: 'Proceed',
    cancel: 'Cancel',
    waiting: 'Claude is waiting on your answer',
    more: (n: number) => `+ ${n} more`,
    ran: 'tightlip: running it',
    redacted: (n: number, where: string) => `tightlip: redacted ${n} block(s) holding secrets (${where})`,
    would_: (c: Check) => {
      const n = c.total
      switch (c.kind) {
        case 'env-dump': return n ? `print the whole environment, including ${n} variables holding secrets` : 'print the whole environment'
        case 'secret-var': return `print the value of $${c.subject}`
        case 'secret-cli': return `print a credential from \`${c.subject}\``
        case 'k8s-secret': return "print Kubernetes secret values (base64, which can't be redacted)"
        case 'cred-file': return n ? `read the credential file ${c.subject}, with ${n} secret values` : `read the credential file ${c.subject}`
        case 'cred-dir': return `search the credential folder ${c.subject}`
        case 'risky-file': return n ? `hand ${n} secret values in ${c.subject} to the AI` : `read ${c.subject}, a file that often holds secrets`
        default: return `run \`${c.subject}\`, which may print secrets`
      }
    },
  },
}

function langOf(value: unknown): Lang | null {
  if (typeof value !== 'string' || value.trim() === '') return null
  return /^(vi|viet|tiếng việt)/i.test(value.trim()) ? 'vi' : 'en'
}

// The person's language: Claude Code's `language` setting, else the language of
// their last prompt, else $LANG.
async function language($: EngineInterface): Promise<Lang> {
  try {
    const fromSetting = langOf((await $.settings.read()).language)
    if (fromSetting) return fromSetting
  } catch {}
  if (promptLang) return promptLang
  try {
    return (await $.env.get('LANG'))?.toLowerCase().startsWith('vi') ? 'vi' : 'en'
  } catch {
    return 'en'
  }
}

// What the command hook's rules say this call exposes, names only.
async function checkCall($: EngineInterface, call: Record<string, unknown>, env: Record<string, string>): Promise<Check | null> {
  const { tool, tool_use_id: _id, consent: _consent, ...input } = call
  const r = await $.process.run(['python3', `${$.plugin.root}/scripts/tightlip.py`, '--check'], {
    stdin: JSON.stringify({ tool_name: tool, tool_input: input, cwd: await $.session.cwd() }),
    env,
    timeoutMs: 15_000,
  })
  if (r.exitCode !== 0) return null
  return JSON.parse(r.stdout) as Check | null
}

function describe(call: Record<string, unknown>): string {
  if (typeof call.command === 'string') return call.command
  const target = call.file_path ?? call.path ?? ''
  return `${String(call.tool)} ${String(target)}`.trim()
}

function draw(t: Record<string, (props: Record<string, unknown>) => unknown>, state: Held) {
  const { Box, Text, Button } = t as Record<string, (props: Record<string, unknown>) => unknown>
  const s = TEXT[state.lang]
  const c = state.check
  const list = c.names.slice(0, LIST_MAX).map((name, i) => Text!({ key: `n${i}`, children: `  ${name}`, wrap: 'truncate-end' }))
  if (c.total > LIST_MAX) list.push(Text!({ key: 'more', dimColor: true, children: `  ${s.more(c.total - LIST_MAX)}` }))
  // The buttons answer the call this pane was drawn for, never whichever one is held now.
  const decide = (choice: string) => () => {
    if (state.decision === null) state.decision = choice
  }
  return Box!({
    flexDirection: 'column',
    borderStyle: 'round',
    borderColor: 'yellow',
    paddingX: 1,
    children: [
      Text!({ key: 'title', bold: true, color: 'yellow', children: `⚠ tightlip · ${c.level === 'leak' ? s.leak : s.risky}` }),
      Text!({ key: 'cmd', wrap: 'truncate-end', children: [Text!({ key: 'k', dimColor: true, children: `${s.command.padEnd(9)}` }), Text!({ key: 'v', bold: true, children: state.command })] }),
      Text!({ key: 'sum', children: [Text!({ key: 'k', dimColor: true, children: `${s.would.padEnd(9)}` }), Text!({ key: 'v', color: 'red', bold: true, children: s.would_(c) })] }),
      list.length ? Box!({ key: 'list', flexDirection: 'column', marginTop: 1, children: list }) : null,
      Text!({ key: 'note', dimColor: true, italic: true, wrap: 'wrap', children: s.note }),
      Box!({
        key: 'buttons',
        marginTop: 1,
        gap: 2,
        children: [
          Button!({ key: 'proceed', label: s.proceed, hotkey: '1', plain: true, onPress: decide('proceed') }),
          Button!({ key: 'cancel', label: s.cancel, hotkey: '2', plain: true, autoFocus: true, onPress: decide('cancel') }),
          Text!({ key: 'hint', dimColor: true, children: s.waiting }),
        ],
      }),
    ],
  })
}

// Holds the call until a button is pressed; resolves the decision.
async function hold($: EngineInterface, mine: Held, signal: AbortSignal): Promise<string> {
  let isPlaced = false
  try {
    const rows = Math.min(24, 9 + Math.min(mine.check.names.length, LIST_MAX + 1))
    isPlaced = (await $.ui.open({ id: PANE_ID, title: 'tightlip', focus: true, rows })).isPlaced
    if (!isPlaced) mine.where = 'band'
    $.ui.invalidate('ui.render')
    const startedAt = await $.clock.now()
    while (mine.decision === null) {
      if (signal.aborted) return 'interrupted'
      if ((await $.clock.now()) - startedAt > HOLD_LIMIT_MS) return 'timeout'
      await $.process.run(['sleep', POLL_SECONDS], { timeoutMs: 5000 })
    }
    return mine.decision
  } catch {
    return 'error' // anything unexpected refuses the call
  } finally {
    try {
      if (isPlaced) await $.ui.close({ id: PANE_ID })
    } catch {}
  }
}

export const register: Register = (on, options) => {
  // userConfig values reach the script the way the standalone install sets them.
  const env: Record<string, string> = {}
  for (const [name, value] of Object.entries(options)) {
    if (typeof value === 'string' || typeof value === 'boolean' || typeof value === 'number') {
      env[`TIGHTLIP_${name.toUpperCase()}`] = String(value)
    }
  }
  const isQuiet = options.quiet === true

  on('session.append', async ($, e, next) => {
    // The model's own response can only repeat what it was shown.
    if (e.door === 'response') return next(e)
    const content = toBlocks(e.message.content)
    const changed = await redact($, blockSlots(content), env)
    if (changed === 0) return next(e)
    if (!isQuiet) $.ui.toast(TEXT[await language($)].redacted(changed, e.door))
    return next({ ...e, message: { ...e.message, content } })
  }).catch(($, e, next) => {
    // Fail closed: a row that could not be scanned is not stored as it was.
    if (next.called) return next(e)
    return next({
      ...e,
      message: {
        ...e.message,
        content: toBlocks(e.message.content).map(b =>
          b.type === 'text' ? { ...b, text: WITHHELD } : b.type === 'tool_result' ? { ...b, content: WITHHELD } : b,
        ),
      },
    })
  })

  // The command hook's PostToolBatch gate blocks the turn when a tool result
  // still holds a secret (a failed command's output). session.append already
  // redacts what the model reads, so hand the gate the redacted results: it
  // passes, and still blocks whenever this module isn't loaded.
  on('classic.PostToolBatch', async ($, e, next) => {
    const calls = e.tool_calls.map(c => ({ ...c }))
    const found: Slot[] = []
    calls.forEach(c => jsonSlots(c.tool_response, v => (c.tool_response = v), found))
    const changed = await redact($, found, env)
    return next(changed === 0 ? e : { ...e, tool_calls: calls })
  })

  on('prompt.submit', ($, e, next) => {
    if (e.text.trim() !== '') promptLang = VIETNAMESE.test(e.text) ? 'vi' : 'en'
    return next(e)
  })

  on('classic.PreToolUse', async ($, e, next) => {
    const result = await next(e)
    if (typeof result.ask !== 'string' || !result.ask.startsWith('tightlip:')) return result
    // No screen to draw on (claude -p, the SDK): leave the ask to Claude Code.
    if ((await $.session.surfaces()).length === 0) return result
    const call = e as unknown as Record<string, unknown>
    const check = await checkCall($, call, env)
    if (check === null) return result

    // One hold at a time; a second call waits until the first is answered.
    while (held !== null) {
      if (next.signal.aborted) return { deny: 'tightlip held this call and did not run it: the turn was interrupted.' }
      await $.process.run(['sleep', POLL_SECONDS], { timeoutMs: 5000 })
    }
    const mine: Held = { command: describe(call), check, lang: await language($), decision: null, where: 'pane' }
    held = mine
    let decision: string
    try {
      decision = await hold($, mine, next.signal)
    } finally {
      if (held === mine) held = null
      $.ui.invalidate('ui.render')
    }

    if (decision === 'proceed') {
      $.ui.toast(TEXT[mine.lang].ran)
      // The person said yes to this exact call, as "Yes" in Claude Code's own
      // dialog does, so they aren't asked a second time. Their own deny rules
      // (e.g. Read(./.env)) still win over a hook's allow.
      const { ask: _ask, ...rest } = result
      return { ...rest, allow: true as const }
    }
    const why = {
      cancel: 'the user pressed Cancel',
      timeout: 'no answer within 10 minutes',
      interrupted: 'the turn was interrupted',
      error: 'tightlip hit an error while holding it',
    }[decision] ?? 'no answer was recorded'
    return {
      deny:
        `tightlip held this call and did not run it: ${why}. It may have exposed secrets ` +
        `(${check.kind}${check.subject ? `: ${check.subject}` : ''}). Do not retry it unless the user asks; ` +
        'ask the user for what you need from it instead.',
    }
  })

  on('ui.render', { component: 'Pane' }, ($, e, next) => {
    if (e.requestId !== PANE_ID || held === null) return next(e)
    return draw($.ui.resolve(e) as never, held) as RenderElement
  })

  on('ui.render', { component: 'AbovePrompt' }, ($, e, next) => {
    if (held === null || held.where !== 'band') return next(e)
    return draw($.ui.resolve(e) as never, held) as RenderElement
  })
}
