# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What this is

tightlip is a Claude Code plugin (hooks only) that keeps secrets out of the model's context. The repo is both a plugin marketplace (`.claude-plugin/marketplace.json`) and the plugin itself (`plugins/tightlip/`); the marketplace is named `vntrungld`, the plugin `tightlip`, so its id is `tightlip@vntrungld`. Pure Python ≥ 3.8, standard library only — no dependencies, no build step. Requires Claude Code ≥ 2.1.121.

## Commands

```bash
python3 -m unittest discover -v tests                                  # full suite
python3 -m unittest tests.test_tightlip.PreToolUse.test_denied_commands  # single test
echo 'DB_PASSWORD=abc123xyz' | python3 plugins/tightlip/scripts/tightlip.py --filter  # redact stdin
python3 standalone/install.py --dry-run                                # preview standalone install merge
claude plugin test plugins/tightlip                                    # mod layer tests (hooks/register.ts)
claude plugin validate plugins/tightlip                                # check hooks.json + mod module
```

If tightlip is installed in the current Claude Code session, it will redact secret-looking values in your own tool output (test fixtures, `--filter` results). Placeholders like `[REDACTED:rule:id]` in output are the hook working, not a bug — and Write/Edit inputs containing a placeholder are denied.

## Architecture

The command hooks live in one script, `plugins/tightlip/scripts/tightlip.py`, invoked for five hook events and dispatched on `hook_event_name` via `HANDLERS`:

- `SessionStart` → sets a folder-based `sessionTitle` so Claude Code doesn't send the first prompt to a title-generating model (which runs before `UserPromptSubmit` can block).
- `UserPromptSubmit` → blocks prompts containing secrets; also blocks once after a `PostToolBatch` gate trip (via a marker file under `$XDG_STATE_HOME/tightlip/blocked-<session>`).
- `PreToolUse` → `check_command()` parses shell commands (`split_segments` + `strip_wrappers`) and returns a `Verdict`; `decide()` turns it into the hook output. Level `leak` (env dumps, `echo $SECRET`, credential-printing CLIs via `secret_cli`, `kubectl get secret -o …`, credential paths in `CRED_PATH_RES`) → `permissionDecision: "ask"`, or deny with the `strict` option or in `bypassPermissions`/`dontAsk` mode where nobody is asked. Level `risky` (`.env` files, `RISKY_PATH_RES` like shell history/tfstate, `risky_cli` like `docker inspect`/`terraform output`) → ask, nothing in no-prompt modes. Levels `placeholder` (Write/Edit/MCP/Bash input containing a placeholder) and `blocked` (`.env` with `block_dotenv`) → always deny. A leak in any segment outranks a risky one. The ask reason is shown to the user (Vietnamese); in `claude -p` an ask is refused and the model receives that text. A command's stdout being piped/redirected ("consumed") changes the verdict.
- `PostToolUse` → `Redactor.walk()` rewrites every string in `tool_response` and returns it as `updatedToolOutput`. The JSON shape must be preserved exactly — Claude Code ignores replacements that don't match the tool's output schema.
- `PostToolBatch` → final gate: re-scans what the model is about to receive (failed-command output can't be rewritten) and returns `decision: block` if anything is left.

The `Redactor` applies three rule layers in order: `FORMAT_RULES` (known token prefixes), `CONTEXT_RULES` (URL creds, auth headers, CLI flags…), then `KV_RULES` (key/value forms: dotenv, ini, k8s name/value, artisan dots, YAML/JSON colon, PHP arrow). KV matches are judged by key sensitivity (`is_sensitive_key`) plus a value check: `strict_value_is_secret` for UPPER_CASE dotenv-style keys, `loose_value_is_secret` for code/config keys, `high_entropy_literal` for non-sensitive UPPER keys. Much of the code exists to avoid false positives on source code, validation rules, translations, hashes and references (`${…}`, `env(...)`). Placeholders are `[REDACTED:<rule>:<hmac8>]` keyed by a per-machine key in `$XDG_CONFIG_HOME/tightlip/key`; they preserve newline count so Read line numbers stay correct.

A second layer, `plugins/tightlip/hooks/register.ts`, is a function-hook module (Claude Code mods) listed under `modules` in the same `hooks.json`; Claude Code versions without mods ignore it and run the command hooks alone (keep both: a `hooks.json` with only `modules` fails to load on old versions). It hooks `session.append` to pipe every row's text (except the model's own responses) through `tightlip.py --filter` via `$.process.run` before the row is stored and sent — this covers failed tool results, `@` attachments, `!` output and prompts, which command hooks can't rewrite. Gotchas found testing it: prompt rows arrive with `content` as a string though typed as blocks, `next` only accepts blocks; `!` output is wrapped as `<bash-stdout>KEY=value</bash-stdout>`, so text between those tags is filtered separately for line-anchored rules; functions that take `$` must be top-level declarations. On failure it fails closed (withholds the row). It also hooks `classic.PostToolBatch` and hands the command-hook gate redacted `tool_response`s, so the gate only blocks when the module isn't running. It also hooks `classic.PreToolUse`: when the command hook answers `{ ask: "tightlip:…" }` and a screen exists (`$.session.surfaces()`), it runs `tightlip.py --check` (verdict kind/subject plus the *names* of secrets a file or the environment would expose, via `verdict_for`/`exposed_names`), holds the call Blast-Radius style (poll `sleep 0.25` until a Button sets the decision, 10-minute limit, one hold at a time), draws a `Pane` or the `AbovePrompt` band, then answers `{ allow: true }` on Proceed (as "Yes" in the built-in dialog, so nothing asks again; the user's deny rules such as `Read(./.env)` still win) or `{ deny }` on Cancel. The command hook keeps deciding when to ask (permission mode, `strict`), so nothing is asked twice. Pane language: Claude Code's `language` setting, else the last prompt (`prompt.submit`, Vietnamese diacritics), else `$LANG`. userConfig options reach the script as `TIGHTLIP_*` env vars. The mod API is early access and may change between releases; tests in `plugins/tightlip/tests/*.test.ts` mock `process.run` since the test kit runs no processes; `confirm.test.ts` mounts the pane and presses its buttons.

Options come from `option()`/`flag()`, which read `TIGHTLIP_<NAME>` (standalone) or `CLAUDE_PLUGIN_OPTION_<NAME>` (plugin `userConfig` in `plugin.json`).

Two install paths share the same script: the plugin (`plugins/tightlip/hooks/hooks.json`, uses `${CLAUDE_PLUGIN_ROOT}`) and standalone (`standalone/install.py` copies the script to `~/.claude/hooks/` and merges `standalone/settings.example.json`). Changes to hook events/matchers must be made in both `hooks.json` and `settings.example.json`.

## Conventions

- **Tests must never contain a literal token.** Fake credentials are generated at runtime with `rnd()`, and known prefixes are split with `p("gh", "p_")` so neither secret scanners nor GitHub push protection flag the file. New false-positive regressions go in `NOT_SECRETS`; new formats go in `SAMPLES`.
- Tests point `XDG_CONFIG_HOME`/`XDG_STATE_HOME` at temp dirs; keep it that way so the real HMAC key and markers aren't touched.
- Messages shown to the user (`systemMessage`, block `reason`s, the `ask` reason, installer output, `README.vi.md`) are in Vietnamese, `README.md` is the English version of the README (keep both in sync); messages read by the model (deny `permissionDecisionReason`s, `additionalContext`) are in English. The mod's pane and toasts follow the user's language (`TEXT` in `register.ts`, vi/en).
- Releasing: bump `version` in `plugins/tightlip/.claude-plugin/plugin.json` (users don't get updates otherwise) and keep `VERSION` in `tightlip.py` in sync.
- Hook handlers must never crash the session: `main()` swallows exceptions, exits 0, and warns that output wasn't scanned.
