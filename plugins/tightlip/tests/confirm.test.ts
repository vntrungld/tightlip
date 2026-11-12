import { test, expect, mock } from 'claude-code/testing'
import type { Engine } from 'claude-code/testing'
import type { On, RenderSurface } from 'claude-code'

// The confirmation pane: the command hook (stood in for by the test's own
// classic.PreToolUse hook) asks, the mod holds the call and draws a pane, and
// the button pressed decides. Python isn't run: process.run answers `--check`.

const PANE_ID = 'tightlip-confirm'
const ASK = 'tightlip: `cat .env` có thể in secret ra output.'
const CHECK = { level: 'risky', kind: 'risky-file', subject: '.env', names: ['DB_PASSWORD', 'STRIPE_SECRET'], total: 2 }

type World = { surfaces?: RenderSurface[]; press?: string; language?: string; lang?: string; ran: string[] }

// $.tool.call's overloads are too deep for tsc on a loose input; call it plainly.
const callTool = ($: Engine, input: Record<string, unknown>) =>
  ($.tool.call as unknown as (i: unknown) => Promise<{ isError?: boolean; text?: string }>)(input)

function world(on: On, w: World) {
  mock.clock(on)
  on('session.surfaces', () => ({ value: w.surfaces ?? ['terminal'] }))
  on('session.cwd', () => ({ value: '/home/u/app' }))
  on('settings.read', () => ({ value: w.language ? { language: w.language } : {} }))
  on('env.get', () => ({ value: w.lang }))
  on('ui.open', () => ({ value: { isPlaced: true } }))
  on('ui.close', () => ({ value: {} }) as never)
  on('ui.toast', () => ({ value: undefined }) as never)
  on('classic.PreToolUse', () => ({ ask: ASK }))
  on('tool.call', ($, e) => {
    w.ran.push(String((e as { command?: string }).command))
    return { result: { stdout: 'ran', stderr: '', interrupted: false, isImage: false } } as never
  })
}

// process.run: `--check` answers CHECK; the first `sleep` of the hold draws the
// pane, records it, and presses the button the world names.
function processes(on: On, $: Engine, w: World, seen: { text?: string }) {
  let pressed = false
  on('process.run', async (_$, e) => {
    const ok = (stdout: string) => ({ value: { exitCode: 0, stdout, stderr: '', isStdoutTruncated: false, isStderrTruncated: false } })
    if (e.argv.includes('--check')) return ok(JSON.stringify(CHECK))
    if (e.argv[0] === 'sleep' && !pressed && w.press) {
      pressed = true
      const pane = await $.ui.mount({ plugin: 'tightlip', surface: 'terminal', component: 'Pane', props: {} as never, requestId: PANE_ID })
      seen.text = JSON.stringify(await pane.drawn())
      await pane.press({ key: w.press })
    }
    return ok('')
  })
}

test('Cancel refuses the call and tells the model why', async ($, on) => {
  const w: World = { press: 'cancel', ran: [] }
  const seen: { text?: string } = {}
  world(on, w)
  processes(on, $, w, seen)
  const r = await callTool($, { tool: 'Bash', command: 'cat .env' })
  expect(w.ran).toEqual([])
  expect(r.isError).toBe(true)
  expect(r.text).toContain('the user pressed Cancel')
  // names only, and the pane in English with no language signal
  expect(seen.text).toContain('DB_PASSWORD')
  expect(seen.text).toContain('Cancel')
  expect(seen.text).toContain('hand 2 secret values in .env to the AI')
})

test('Proceed runs the call without asking again', async ($, on) => {
  const w: World = { press: 'proceed', ran: [] }
  world(on, w)
  processes(on, $, w, {})
  await callTool($, { tool: 'Bash', command: 'cat .env' })
  expect(w.ran).toEqual(['cat .env'])
})

test('the pane speaks the language of the last prompt', async ($, on) => {
  const w: World = { press: 'cancel', ran: [] }
  const seen: { text?: string } = {}
  world(on, w)
  processes(on, $, w, seen)
  on('prompt.submit', (_$, e) => ({ text: e.text }))
  await $.prompt.submit({ text: 'đọc file cấu hình giúp tôi' } as never)
  await callTool($, { tool: 'Bash', command: 'cat .env' })
  expect(seen.text).toContain('Huỷ')
  expect(seen.text).toContain('Vẫn chạy')
  expect(seen.text).toContain('đưa 2 giá trị secret trong .env cho AI')
})

test("Claude Code's language setting wins over the prompt", async ($, on) => {
  const w: World = { press: 'cancel', ran: [], language: 'english' }
  const seen: { text?: string } = {}
  world(on, w)
  processes(on, $, w, seen)
  on('prompt.submit', (_$, e) => ({ text: e.text }))
  await $.prompt.submit({ text: 'đọc file cấu hình giúp tôi' } as never)
  await callTool($, { tool: 'Bash', command: 'cat .env' })
  expect(seen.text).toContain('Cancel')
})

test('with no screen the ask is left to Claude Code', async ($, on) => {
  const w: World = { surfaces: [], ran: [] }
  world(on, w)
  const calls: string[] = []
  on('process.run', (_$, e) => {
    calls.push(e.argv.join(' '))
    return { value: { exitCode: 0, stdout: 'null', stderr: '', isStdoutTruncated: false, isStderrTruncated: false } }
  })
  await callTool($, { tool: 'Bash', command: 'cat .env' })
  expect(calls.filter(c => c.includes('--check'))).toEqual([])
})
