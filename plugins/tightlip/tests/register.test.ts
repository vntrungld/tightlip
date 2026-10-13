import { test, expect, mock } from 'claude-code/testing'
import type { On } from 'claude-code'

// The test environment runs no processes: this stands in for
// `tightlip.py --filter`, masking values that start with SECRET_PREFIX.
// Values are built at runtime so no literal token is in the file.
const SECRET_PREFIX = 'zz' + 'secret'
const MASK = '<<MASKED>>'
const secret = () => `${SECRET_PREFIX}${Math.random().toString(36).slice(2, 12)}`

function fakeFilter(on: On, calls: string[] = []) {
  on('process.run', ($, e) => {
    const text = e.init?.stdin ?? ''
    calls.push(text)
    return {
      value: {
        exitCode: 0,
        stdout: text.replace(new RegExp(`${SECRET_PREFIX}[a-z0-9]+`, 'g'), MASK),
        stderr: '',
        isStdoutTruncated: false,
        isStderrTruncated: false,
      },
    }
  })
  return calls
}

const append = (door: string, content: unknown) => ({
  door: door as never,
  origin: { kind: 'user' } as never,
  uuid: `u-${door}`,
  message: { type: 'user' as const, role: 'user' as const, content: content as never },
})

test('redacts a failed tool result', async ($, on) => {
  fakeFilter(on)
  const session = mock.session(on)
  await $.session.append(
    append('tool-result', [{ type: 'tool_result', tool_use_id: 't1', is_error: true, content: `exit 1\nDB_PASSWORD=${secret()}` }]),
  )
  const stored = JSON.stringify(session.appended().at(-1)!.message.content)
  expect(stored).toContain(MASK)
  expect(stored).not.toContain(SECRET_PREFIX)
})

test('filters every text block of a row in one process run', async ($, on) => {
  const calls = fakeFilter(on)
  const session = mock.session(on)
  await $.session.append(
    append('attachment', [
      { type: 'text', text: `API_KEY=${secret()}` },
      { type: 'text', text: 'nothing here' },
    ]),
  )
  expect(calls.length).toBe(1)
  const content = session.appended().at(-1)!.message.content
  expect(content[0]).toEqual({ type: 'text', text: `API_KEY=${MASK}` })
  expect(content[1]).toEqual({ type: 'text', text: 'nothing here' })
})

test('redacts a prompt whose content is a plain string', async ($, on) => {
  fakeFilter(on)
  const session = mock.session(on)
  await $.session.append(append('prompt', `DB_PASSWORD=${secret()} please`))
  expect(session.appended().at(-1)!.message.content).toEqual([{ type: 'text', text: `DB_PASSWORD=${MASK} please` }])
})

test('filters ! output between the bash tags', async ($, on) => {
  const calls = fakeFilter(on)
  const session = mock.session(on)
  const value = secret()
  await $.session.append(append('command', [{ type: 'text', text: `<bash-stdout>DB_PASSWORD=${value}</bash-stdout><bash-stderr></bash-stderr>` }]))
  expect(calls).toEqual([`DB_PASSWORD=${value}`])
  expect(session.appended().at(-1)!.message.content).toEqual([
    { type: 'text', text: `<bash-stdout>DB_PASSWORD=${MASK}</bash-stdout><bash-stderr></bash-stderr>` },
  ])
})

test('leaves model responses alone', async ($, on) => {
  const calls = fakeFilter(on)
  mock.session(on)
  await $.session.append({
    door: 'response',
    origin: { kind: 'model', model: 'x' } as never,
    uuid: 'u-response',
    message: { type: 'assistant', role: 'assistant', content: [{ type: 'text', text: secret() }] },
  })
  expect(calls.length).toBe(0)
})

test('withholds a row when the filter fails', async ($, on) => {
  on('process.run', () => ({ value: { exitCode: 2, stdout: '', stderr: 'boom', isStdoutTruncated: false, isStderrTruncated: false } }))
  const session = mock.session(on)
  await $.session.append(append('attachment', [{ type: 'text', text: `API_KEY=${secret()}` }]))
  const stored = JSON.stringify(session.appended().at(-1)!.message.content)
  expect(stored).not.toContain(SECRET_PREFIX)
  expect(stored).toContain('withheld')
})

test('hands the PostToolBatch gate redacted tool responses', async ($, on) => {
  fakeFilter(on)
  let seen: unknown
  on('classic.PostToolBatch', ($, e) => {
    seen = e.tool_calls
    return {}
  })
  await $.classic.PostToolBatch({
    tool_calls: [
      { tool_name: 'Bash', tool_input: {}, tool_use_id: 't1', tool_response: { stdout: `DB_PASSWORD=${secret()}`, exitCode: 1 } },
    ],
  } as never)
  const json = JSON.stringify(seen)
  expect(json).toContain(MASK)
  expect(json).not.toContain(SECRET_PREFIX)
  expect(json).toContain('"exitCode":1')
})
