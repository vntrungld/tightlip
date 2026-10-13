import type { EngineInterface, Register } from 'claude-code'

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
    if (!isQuiet) $.ui.toast(`tightlip: đã che ${changed} đoạn chứa secret (${e.door})`)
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
}
