// What travels inside the encrypted channel, and the pairing link format.
// Versioned: bump PROTOCOL_VERSION for incompatible changes.

export const PROTOCOL_VERSION = 1

export type AttentionKind = 'failed' | 'notify' | 'bell' | 'done' | 'approval'

export interface RemotePane {
  id: number
  kind: 'terminal' | 'web'
  title: string
  cwd?: string
  url?: string
  attention?: { kind: AttentionKind; text: string }
  /** Percent 0-100, or -1 when indeterminate. */
  progress?: number
  /** The agent running here, if an integration has registered one (e.g. "claude"). */
  agent?: string
  /**
   * An agent runs here without its Convoke integration, so there's no chat: `install`
   * (the integration isn't installed on the Mac) or `restart` (it is, but this session
   * started before it was).
   */
  agentSetup?: 'install' | 'restart'
  /** The agent `agentSetup` is about ("claude" when absent, "omp", "codex"). */
  setupAgent?: string
  /** A web tab an agent is acting on right now, and which agent ("Claude", "Codex", …). */
  driving?: string
  /** The agent here is mid-turn (as the Mac's tab shows it). Absent: not working, or unknown. */
  working?: boolean
  /** Ports something in this terminal listens on (a dev server): open them with `http`. */
  ports?: number[]
  /** Set when this session was moved to another host (CONVOKE-105): the source pane is read-only. */
  movedTo?: MovedTo
}

export interface MovedTo {
  host: string
  hostName?: string
  stream?: string
  tab?: number
  pane?: number
  at: number
}

export interface RemoteTab {
  id: number
  panes: RemotePane[]
  focused: number
  /** How the tab's panes are split (absent: one pane). */
  layout?: RemoteLayout
  /** Not important right now (periodic work): shown after the others, in italics; it never notifies. */
  background?: boolean
  /** Dealt with: its finished/bell marks are cleared and it's shown dimmed, until its agent works again or something in it needs you. */
  settled?: boolean
  /** Out of the way (quiet, like settled) until then (ms since the epoch); then it's flagged again. */
  snoozedUntil?: number
}

/** A tab's splits: a pane, or two halves side by side (`row`) or stacked (`column`). */
export type RemoteLayout = { pane: number } | { dir: 'row' | 'column'; ratio: number; a: RemoteLayout; b: RemoteLayout }

export interface RemoteStream {
  id: string
  name: string
  tabs: RemoteTab[]
  /** Its colors (#rgb / #rrggbb): background and text; the text, when absent, is whichever reads on it. */
  bg?: string
  fg?: string
  /** A bar of this color (#rgb / #rrggbb) at its left edge. */
  bar?: string
}

/** A permission request from an agent integration, answerable from any device. */
/** One of an agent's questions to you (Claude Code's AskUserQuestion). */
export interface Question {
  /** The full question: answers are keyed by it. */
  question: string
  /** A very short label for it, e.g. "Colour". */
  header?: string
  options: { label: string; description?: string }[]
  /** More than one option can be chosen. */
  multiSelect?: boolean
}

export interface Approval {
  id: string
  pane: number
  agent: string
  tool: string
  /** One-line human summary, e.g. "Run: npm test". */
  summary: string
  /** Fuller detail (command, diff preview, …), may be long. */
  detail?: string
  /**
   * The agent is asking, not asking for permission: answer with `decide` and `answers`.
   * Without answers, `allow` hands the question to the agent's terminal; `allow: false` skips it.
   */
  questions?: Question[]
  /**
   * A program in the pane asks for a secret (a password, a token): answer with `decide`,
   * `allow: true` and `answers: { [name]: value }`, from a masked field. The value goes
   * to that program only (not its terminal); `allow: false` declines.
   */
  secret?: { name: string; why?: string }
  createdAt: number
}

/** Something an agent showed (`convoke show FILE`). */
export interface Visual {
  id: string
  title: string
  /** `html` and `svg`: the text; `png`, `jpeg`, `gif`, `webp`: base64. */
  type: 'html' | 'svg' | 'png' | 'jpeg' | 'gif' | 'webp'
  data: string
  /** When (ms since the epoch). */
  at: number
}

/**
 * One entry of an agent's conversation, for the chat view. Items are keyed by `id`:
 * a later item with the same id replaces the earlier one (e.g. a tool call gets its
 * result).
 */
export type ChatItem =
  | { id: string; k: 'user'; text: string; images?: number; queued?: boolean }
  /** Something that happened in the session rather than a message (a slash command, an interruption, a background task). */
  | { id: string; k: 'note'; text: string }
  /** Markdown. */
  | { id: string; k: 'assistant'; text: string }
  /** Folded by default. `text` is absent when the agent didn't record its thinking. */
  | { id: string; k: 'thinking'; text?: string; ms?: number }
  | {
      id: string
      k: 'tool'
      tool: string
      /** One line, e.g. "Ran npm test" or "Edited app.ts". */
      title: string
      /** The command, path, query, … in full. */
      detail?: string
      status: 'running' | 'ok' | 'error'
      /** Output, trimmed to a few KB (`truncated` says so). */
      output?: string
      truncated?: boolean
      /** Unified diff lines ("+", "-", " " prefixes) for file edits. */
      diff?: string[]
      /**
       * The agent's own permission checks refused it (not the person): why, in a few words
       * (e.g. "Auto mode: Create Unsafe Agents"). Devices make this hard to miss.
       */
      blocked?: string
    }
  /** End of a turn: "Worked for 2m 3s". */
  | { id: string; k: 'turn'; ms: number }

/** What a paired device may do: everything, or only watch (no typing, keys or approvals). */
export type DeviceRole = 'full' | 'view'

/** The answer to a client's `layout`: what it made, or why not. */
export interface LayoutResult {
  t: 'result'
  rid: string
  error?: string
  stream?: string
  tab?: number
  pane?: number
}

export type HostMessage =
  /** `role`: what this device may do ("view": watch only; absent = full control). */
  | LayoutResult
  | {
      t: 'state'
      host: string
      streams: RemoteStream[]
      active: { stream: string; tab: number | null }
      role?: DeviceRole
      /**
       * What this host can do beyond the base protocol: `live-web` (it sends `frame`s of web
       * tabs); `server` (it's convoke on a server, convoke-cli, not the Mac app: devices name it
       * by its host name and give server instructions, e.g. `convoke install claude`).
       * `vt`: it streams terminals as their full state (`vt-watch`, `vt`), for a client
       * that renders a real terminal (another Mac).
       */
      features?: string[]
      /**
       * Where this host takes direct connections (`ws://addr:port`: its local network
       * addresses, Tailscale's): a paired device may move its session there, with the same
       * handshake as through the relay. Sent only inside the encrypted session.
       */
      direct?: string[]
      /** The prompt `broadcast` sends to every agent, if one is set on this Mac. */
      broadcast?: string
    }
  /**
   * An agent pane's conversation: everything on subscribe (`reset`), then new and
   * changed items. `title`, `mode` (e.g. "default", "acceptEdits", "plan") and
   * `working` (mid-turn) describe the session as of this message.
   */
  | {
      t: 'chat'
      pane: number
      items: ChatItem[]
      reset?: boolean
      /**
       * More of this message follows: a long conversation sent from the start comes in
       * parts that each fit a relay frame. Devices show it once whole (the last part has
       * no `more`), not the first part alone.
       */
      more?: boolean
      title?: string
      mode?: string
      working?: boolean
      /** The agent's model (as it names it, e.g. "claude-opus-5-5", "openai-codex/gpt-6.1-sol"). */
      model?: string
      /** Thinking level, where the agent has one (oh-my-pi: "off", "low", "medium", …). */
      thinking?: string
      /** Tokens in the context now, and the model's window when known. */
      context?: { used: number; limit?: number }
      /** Models to offer for switching: `command` is what to type (e.g. "/model opus", "/switch provider/id"). */
      models?: { label: string; command: string }[]
      /**
       * Messages the person sent that wait in the agent's own queue (it takes them between
       * steps or at its next turn), oldest first. Sent whenever the queue changes; absent
       * where the agent's queue can't be seen. `unqueue` takes one out.
       */
      queued?: string[]
    }
  /** A terminal pane's visible text. */
  | { t: 'screen'; pane: number; text: string; cols: number; rows: number }
  /**
   * A terminal's whole visible state (`vt` feature), for a pane in the device's `vt-watch`:
   * `data` is base64 of VT that, written to a cleared terminal `cols`×`rows`, reproduces
   * the screen: text, colors and styles, cursor, modes (the alternate screen too),
   * scrolling region, palette, keyboard modes. Sent when it changes; the next for that
   * pane waits for the device's `vt-ack` of this `seq`.
   */
  | { t: 'vt'; pane: number; seq: number; data: string; cols: number; rows: number }
  /**
   * A web tab as it looks on the Mac, for a device that subscribed `live`: a JPEG
   * (base64) of the tab's viewport, `w`×`h` CSS pixels. Sent when the page changes; the
   * next waits for the device's `frame-ack` of this `seq`.
   */
  | {
      t: 'frame'
      pane: number
      seq: number
      data: string
      w: number
      h: number
      /**
       * Set while the frames are of an extension's window over the tab (its toolbar popup,
       * or a window it opened, e.g. a password manager asking to use a passkey) rather than
       * the page: input goes to that window until it closes (`close-surface`).
       */
      surface?: { ext: string; title: string }
    }
  /** The extensions a live web tab has, whose popup a device can open there (`extension`). */
  | { t: 'web-extensions'; pane: number; items: { id: string; name: string }[] }
  /**
   * A plain shell pane's commands, for a native view: on subscribe the recent ones
   * (`reset`), then each new or changed block (upserted by id).
   */
  | { t: 'blocks'; pane: number; items: ShellBlock[]; reset?: boolean }
  /**
   * What an agent showed (`convoke show`): a page, a picture or a diagram, for the chat.
   * On subscribe the pane's recent ones (`reset`), then each new one. Devices render
   * `html` and `svg` sandboxed, with no network.
   */
  | { t: 'visuals'; pane: number; items: Visual[]; reset?: boolean }
  /**
   * The answer to an `http` request, in pieces: the first has `status` and `headers` (or
   * `error`: nothing listens there, say), each has some of the body (`data`, base64, up to
   * HTTP_CHUNK_BYTES), the last `last: true`.
   */
  | { t: 'http-res'; id: string; status?: number; headers?: Record<string, string>; data?: string; last: boolean; error?: string }
  | { t: 'approvals'; items: Approval[] }
  /**
   * This Mac now uses another relay (its `remote-relay` changed): connect there from now
   * on, with the same pairing. Sent to live sessions as the Mac leaves, and for a while
   * from the old relay to devices that come back to it. Devices check the URL
   * (`safeRelay`) and ask before following: a relay sees who talks when, though no content.
   */
  | { t: 'relay-move'; relay: string }
  /** A `broadcast` was typed into `sent` agents; `skipped` were waiting on a permission prompt it would have answered. */
  | { t: 'broadcasted'; sent: number; skipped: number }
  /** Token usage, estimated API-equivalent cost, and subscription limits from this host (answered to `usage`). */
  | { t: 'usage'; report: UsageReport }
  /** Incremental session-store sync batch (answered to `history-sync`). */
  | { t: 'history-batch'; host: string; cursor: number; sessions?: HistorySessionRecord[]; chunks?: HistoryChunkRecord[]; events?: HistoryEventRecord[]; more?: boolean }
  /** Answer to an `ask` query across this host's session store. */
  | { t: 'ask-result'; rid: string; host: string; query: string; answer: string; hits: AskHit[]; error?: string }
  /** Preflight answer to `move-check` before pulling a session to this computer (CONVOKE-105). */
  | {
      t: 'move-check-result'
      rid: string
      ok: boolean
      error?: string
      code?: 'not_idle' | 'not_git' | 'lfs' | 'too_large' | 'failed'
      repoName?: string
      remoteUrl?: string
      branch?: string
      headSha?: string
      unpushed?: number
      dirtyFiles?: number
      untracked?: number
      estimatedSize?: number
      stream?: string
      title?: string
      agent?: string
    }
  /** One gzipped base64 chunk of a MovePackage streamed from the source host during `move-pull`. */
  | { t: 'move-chunk'; rid: string; seq: number; total: number; data: string }
  /** Final answer after `move-pull` chunks (or error if packing failed). */
  | {
      t: 'move-result'
      rid: string
      ok: boolean
      error?: string
      code?: 'not_idle' | 'not_git' | 'lfs' | 'too_large' | 'failed'
      stream?: string
      title?: string
    }
  /** An `upload` arrived whole and was saved (or why not): `text` can now name it in `files`. */
  | { t: 'uploaded'; id: string; error?: string }
  /** The answer to a `tickets` request (same `rid`): what the op asked for, or `error`. */
  | ({ t: 'tickets'; rid: string; error?: string } & TicketsAnswer)
  /** The answer to a `kb` request (same `rid`). */
  | ({ t: 'kb'; rid: string; error?: string } & KBAnswer)
  /**
   * The answer to a `file` request (same `rid`): the file's text and modification time (ms),
   * and the path it was found at; or `error`.
   */
  | { t: 'file'; rid: string; text?: string; mtime?: number; path?: string; error?: string }
  | { t: 'error'; message: string }
  | { t: 'pong' }

/** One command in a shell pane: what ran, how it went, and its output (the end of it). */
export interface ShellBlock {
  id: string
  command: string
  /** When it started (ms since the epoch, the Mac's clock). */
  startedAt: number
  running: boolean
  /** Exit status, once it ended. */
  exit?: number
  /** How long it ran, once it ended. */
  ms?: number
  output: string
  /** Only the end of the output is kept. */
  truncated?: boolean
}

/** Aggregated token counts and estimated API-equivalent cost (not a subscription bill). */
export interface UsageTotals {
  input: number
  output: number
  cacheRead: number
  cacheWrite: number
  turns: number
  /** Estimated API-equivalent cost in USD; omitted when pricing is unknown. */
  costUsd?: number
}

export interface UsageModelRow extends UsageTotals {
  agent: string
  model: string
}

export interface UsageDayRow extends UsageTotals {
  /** Local date, YYYY-MM-DD. */
  day: string
}

export interface UsageLimitWindow {
  /** Window label, e.g. "5h" or "7d". */
  label: string
  /** Percentage of the window consumed, 0–100. */
  usedPercent: number
  /** When the window resets (ms since the epoch). */
  resetsAt?: number
}

export interface UsageLimit {
  agent: string
  plan?: string
  windows: UsageLimitWindow[]
  /** When this limit snapshot was last observed (ms since the epoch). */
  updatedAt?: number
}

export interface UsageReport {
  host: string
  generatedAt: number
  /** Window requested: 1 (today), 7, 30, or 0 (all history). */
  days: number
  totals: UsageTotals
  byAgent: Record<string, UsageTotals>
  byModel: UsageModelRow[]
  byDay: UsageDayRow[]
  limits: UsageLimit[]
}

export interface HistorySessionRecord {
  at: number
  agent: string
  session?: string
  transcript: string
  host?: string
  stream?: string
  title?: string
  cwd?: string
  pane?: number
}

export interface HistoryChunkRecord {
  id: string
  key: string
  kind?: string
  agent?: string
  turn?: number
  at: number
  host?: string
  stream?: string
  title?: string
  cwd?: string
  url?: string
  pane?: number
  text: string
}

export interface HistoryEventRecord {
  id?: string
  at: number
  kind: 'shell' | 'web' | 'layout' | 'approval' | 'artifact' | 'note'
  host?: string
  stream?: string
  tab?: number
  pane?: number
  title?: string
  cwd?: string
  command?: string
  output?: string
  exit?: number
  ms?: number
  url?: string
  action?: string
  detail?: string
  agent?: string
  secret?: boolean
  compacted?: boolean
}

export interface AskHit {
  ref: string
  kind: string
  host?: string
  stream?: string
  title?: string
  cwd?: string
  url?: string
  agent?: string
  pane?: number
  at: number
  by: string
  score: number
  snippet: string
}

/**
 * Raw bytes per `upload` chunk: base64 in the message, then sealed and base64 again,
 * comes to about 1.8x, well under the relay's 1 MiB client frame.
 */
export const UPLOAD_CHUNK_BYTES = 384 * 1024
/** The largest upload a Mac accepts. */
export const UPLOAD_MAX_BYTES = 32 * 1024 * 1024

/** Keys the remote keyboard row can send. */
export const REMOTE_KEYS = ['enter', 'escape', 'tab', 'backspace', 'up', 'down', 'left', 'right', 'ctrl-c', 'ctrl-d', 'shift-tab'] as const
export type RemoteKey = (typeof REMOTE_KEYS)[number]

/** What a device can do on a web tab it watches `live`. Points are the frame's CSS pixels. */
export type WebOp =
  | { op: 'tap'; x: number; y: number }
  /** A wheel scroll at a point, in CSS pixels (positive `dy` scrolls down). */
  | { op: 'scroll'; x: number; y: number; dx: number; dy: number }
  /** Text into whatever has focus. */
  | { op: 'type'; text: string }
  | { op: 'key'; key: RemoteKey }
  | { op: 'navigate'; url: string }
  | { op: 'back' }
  | { op: 'forward' }
  | { op: 'reload' }
  /** Open an extension's toolbar popup on the tab (its frames follow, as a `surface`). */
  | { op: 'extension'; id: string }
  /** Close the extension window being shown (back to the page). */
  | { op: 'close-surface' }

// --- Tickets and the knowledge base ------------------------------------------------------
//
// Convoke's own tickets and KB (convoke-cli's `work` package), synced with a tracker such as
// Taskmaster where a stream is bound to one. A stream's binding ("taskmaster:CONVOKE", or
// "convoke:T" for local) decides which space (tickets) or container (KB) it shows.

export type TicketStatus = 'open' | 'in_progress' | 'blocked' | 'done' | 'cancelled'

/** A ticket in a list: no body, notes or history. `unsynced`: changed here, not yet sent to its tracker. */
export interface TicketSummary {
  id: string
  space: string
  type?: string
  title: string
  status: TicketStatus
  assignee?: string
  due?: string
  review?: string
  labels?: string[]
  parent?: string
  streams?: string[]
  /** How many notes it has. */
  notes?: number
  rank?: string
  updated: number
  unsynced?: boolean
}

export interface TicketNote {
  at: number
  by?: string
  text: string
  pending?: boolean
}

/** A change in a ticket's history: a field from → to, or a note on what happened (a conflict, say). */
export interface TicketEvent {
  at: number
  by?: string
  field?: string
  from?: string
  to?: string
  note?: string
}

export interface Ticket extends Omit<TicketSummary, 'notes'> {
  body?: string
  links?: { id: string; relation: string }[]
  notes?: TicketNote[]
  history?: TicketEvent[]
  created: number
  syncError?: string
}

export interface KBDocSummary {
  container: string
  path: string
  title: string
  tags?: string[]
  updated: number
  unsynced?: boolean
}

export interface KBDoc extends KBDocSummary {
  body?: string
  created: number
  history?: TicketEvent[]
  syncError?: string
}

export interface KBHit extends KBDocSummary {
  score: number
  /** "words", "meaning" or "both". */
  by: string
  snippet?: string
}

/** Where a list came from: the binding, whether it's the stream's own (else the default), and its sync. */
interface BindingInfo {
  own?: boolean
  /** When it last synced with its tracker (ms), and why the last sync failed. */
  synced?: number
  syncError?: string
  /** The integrations there are ("convoke" first: local). */
  providers?: string[]
  /** For `projects`: what an integration offers to bind to. */
  projects?: { id: string; title?: string }[]
}

export type TicketsAnswer = BindingInfo & { space?: string; tickets?: TicketSummary[]; ticket?: Ticket }
export type KBAnswer = BindingInfo & { container?: string; docs?: KBDocSummary[]; doc?: KBDoc; hits?: KBHit[] }

/**
 * A request about tickets. `stream`: that stream's binding (none: the default). A view-only
 * device gets an `error` for anything that changes something.
 */
export type TicketsRequest =
  /** The space's active tickets (`all`: every status). Syncs first if it's been a while (`offline`: not). */
  | { op: 'list'; stream?: string; all?: boolean; offline?: boolean }
  /** Sync now, then as `list`. */
  | { op: 'sync'; stream?: string; all?: boolean }
  | { op: 'show'; id: string; stream?: string }
  | { op: 'create'; stream?: string; title: string; body?: string; status?: TicketStatus; parent?: string }
  /** Only the fields given change; '' clears a date, assignee or parent. */
  | { op: 'update'; id: string; fields: Partial<Pick<Ticket, 'title' | 'body' | 'status' | 'assignee' | 'due' | 'review' | 'labels' | 'parent' | 'streams'>> }
  | { op: 'note'; id: string; text: string }
  /** Put a ticket with the stream (on), or take it off. */
  | { op: 'link'; id: string; stream: string; on: boolean }
  /** Bind the stream (no stream: the default) to "provider:project"; '' clears it. */
  | { op: 'use'; stream?: string; binding: string }
  /** The projects an integration offers. */
  | { op: 'projects'; provider: string }

export type KBRequest =
  | { op: 'list'; stream?: string; container?: string; prefix?: string; offline?: boolean }
  | { op: 'sync'; stream?: string; container?: string }
  | { op: 'read'; stream?: string; container?: string; path: string }
  | { op: 'search'; stream?: string; container?: string; query: string }
  /** Create or replace (title, body), or `append` to the end. */
  | { op: 'write'; stream?: string; container?: string; path: string; title?: string; body?: string; append?: string }
  | { op: 'use'; stream?: string; binding: string }
  | { op: 'projects'; provider: string }

/** The most of a response body one `http-res` carries (before base64). */
export const HTTP_CHUNK_BYTES = 512 * 1024

export type ClientMessage =
  /**
   * `live`: a web tab is shown as it is on the Mac (`frame`s), not loaded on the device.
   * (Only to a Mac whose state lists the `live-web` feature.)
   */
  | { t: 'subscribe'; pane: number | null; live?: boolean }
  | { t: 'frame-ack'; pane: number; seq: number }
  /**
   * Terminals to stream as `vt` (`vt` feature): this whole set, replacing the last one
   * (`[]` stops). Independent of `subscribe`, and of any number of panes at once.
   */
  | { t: 'vt-watch'; panes: number[] }
  | { t: 'vt-ack'; pane: number; seq: number }
  /** Bytes for a watched terminal's input, as the device's own terminal encoded them (base64): every key, kitty keyboard, mouse. */
  | { t: 'vt-input'; pane: number; data: string }
  /** The size the device shows a watched terminal at. The host may follow it (when the pane isn't on its own screen) or not. */
  | { t: 'vt-size'; pane: number; cols: number; rows: number }
  /** Act on a web tab watched `live`, as the device's user (like `text` and `key`). */
  | ({ t: 'web'; pane: number } & WebOp)
  /**
   * `typed`: key by key, as at the keyboard (not a paste): agents only run slash commands typed.
   * `files`: ids of finished uploads, dropped on the terminal before the text, as if
   * dragged there from Finder (agents attach images dropped that way).
   */
  | { t: 'text'; pane: number; text: string; submit?: boolean; typed?: boolean; files?: string[] }
  /**
   * A file (a photo, a document) for an agent, in chunks that each fit a relay frame:
   * `data` is base64 of bytes `seq * UPLOAD_CHUNK_BYTES` onwards. `size` is the whole
   * file's. The Mac answers the last chunk with `uploaded`.
   */
  | { t: 'upload'; id: string; name: string; size: number; seq: number; data: string; last?: boolean }
  /**
   * A request to a port on the computer itself (127.0.0.1: a dev server an agent started),
   * so the device can open it without a network path to the computer. Answered with
   * `http-res`. `body`: base64. Full-access devices only.
   */
  | { t: 'http'; id: string; port: number; method: string; path: string; headers?: Record<string, string>; body?: string }
  | { t: 'key'; pane: number; key: RemoteKey }
  /** Send this Mac's `broadcast` prompt (from `state`) to every agent. */
  | { t: 'broadcast' }
  /** Request token usage and rate-limit summary from this host (`days`: 1, 7, 30, or 0 for all). */
  | { t: 'usage'; days?: number }
  /** Request new session-store records since `since` (ms); answered with `history-batch`. */
  | { t: 'history-sync'; since?: number; maxBytes?: number }
  /** Search/ask this host's perpetual session store; answered with `ask-result`. */
  | { t: 'ask'; rid: string; query: string; kind?: string; host?: string; where?: string; since?: number; limit?: number; lexical?: boolean }
  /** Preflight a pane on this host before pulling it to the requesting computer (CONVOKE-105). */
  | { t: 'move-check'; rid: string; pane: number }
  /** Pack and stream a pane's MovePackage (`move-chunk`s then `move-result`) to the requesting computer. */
  | { t: 'move-pull'; rid: string; pane: number }
  /** Mark a pane on this host as moved (read-only) after the requesting computer finished unpacking it. */
  | { t: 'move-mark'; pane: number; movedTo: MovedTo }
  /** Take a message (as in the chat's `queued`) out of the agent's queue before it reaches the agent. */
  | { t: 'unqueue'; pane: number; text: string }
  /**
   * Answer an approval. For one with `questions`, `answers` maps each `question` to the chosen
   * option's label, or to text of your own; several choices are joined with ", ".
   */
  /**
   * `files`: finished uploads (`upload`) to go with an answer, by question: the host adds
   * where they are to that answer, so the agent can open them.
   */
  | { t: 'decide'; id: string; allow: boolean; answers?: Record<string, string>; files?: Record<string, string[]> }
  | { t: 'ping' }
  /** Tickets (answered with a `tickets` message, same `rid`). */
  | ({ t: 'tickets'; rid: string } & TicketsRequest)
  /** The knowledge base (answered with a `kb` message, same `rid`). */
  | ({ t: 'kb'; rid: string } & KBRequest)
  /**
   * A Markdown file on this host, to show read-only (⌘-clicked in one of its terminals on
   * another Mac). `path` as the terminal showed it: relative to `pane`'s folder if not
   * absolute, maybe with a `:line` or trailing punctuation. Markdown files only, up to 1 MB;
   * devices with control only. Answered with a `file` message.
   */
  | { t: 'file'; rid: string; op: 'read'; path: string; pane?: number }
  /**
   * How to wake this device when it isn't connected: its id at a Convoke push service
   * (`service`, an https URL). The Mac posts the id there; the device shows a content-free
   * alert, or, with `key` (32 random bytes, b64u, this Mac's own), what it's about: the Mac
   * seals that with the key (`sealPush`) and only the device can open it. `id: null` stops it.
   */
  | { t: 'push'; id: string | null; service?: string; key?: string }
  /**
   * Change the Mac's layout (answered with a `result` carrying the same `rid`). Made in
   * the background: the Mac's own view doesn't switch. `run` is typed into a new
   * terminal's shell (e.g. "claude"); `url` makes a web tab. A new terminal opens in the
   * folder the stream's terminals were last in, unless `cwd` says otherwise.
   */
  | ({ t: 'layout'; rid: string } & (
      | { op: 'new-stream'; name: string }
      | { op: 'new-tab'; stream: string; url?: string; run?: string; cwd?: string; title?: string }
      | { op: 'close-tab'; tab: number }
      /** One split; its tab closes with it only if it was the tab's last. */
      | { op: 'close-pane'; pane: number }
      /** Make a tab a background tab, or a normal one again. */
      | { op: 'background'; tab: number; on: boolean }
      /** Settle a tab (on), or unsettle it. */
      | { op: 'settle'; tab: number; on: boolean }
      /** Snooze a tab until then (ms since the epoch); 0 wakes it now. */
      | { op: 'snooze'; tab: number; until: number }
      /** Mark a tab unread: it gets its mark back until it's looked at again. */
      | { op: 'mark-unread'; tab: number }
      /**
       * Put the agent in a pane in this permission mode (Claude Code: "default", "acceptEdits",
       * "plan", "auto", "bypassPermissions"). An error if that session doesn't offer it.
       */
      | { op: 'mode'; pane: number; mode: string }
      /** Start an agent ("claude", "codex", "omp") in a terminal pane's shell, in its folder. */
      | { op: 'start-agent'; pane: number; agent: string }
    ))

/** What a pairing QR / link carries. */
export interface PairingInfo {
  relay: string // e.g. https://convoke.skybright.dev
  host: string // host id on the relay
  hostPub: string // b64u X25519 public key
  code: string // b64u one-time pairing secret
  name: string // host display name
}

/** `https://<relay>/#pair=<b64u(json)>`: the phone's camera opens the web client directly. */
export function pairingLink(p: PairingInfo): string {
  const payload = btoa(JSON.stringify(p)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
  return `${p.relay.replace(/\/$/, '')}/#pair=${payload}`
}

export function parsePairingLink(link: string): PairingInfo | null {
  const m = /#pair=([A-Za-z0-9_-]+)/.exec(link)
  if (!m) return null
  try {
    const s = m[1].replace(/-/g, '+').replace(/_/g, '/')
    const p = JSON.parse(atob(s + '='.repeat((4 - (s.length % 4)) % 4))) as PairingInfo
    const ok =
      [p.relay, p.host, p.hostPub, p.code, p.name].every((v) => typeof v === 'string') &&
      safeRelay(p.relay) &&
      /^[A-Za-z0-9_-]{16,64}$/.test(p.host) &&
      b64uLength(p.hostPub) === 32 &&
      (b64uLength(p.code) === 16 || b64uLength(p.code) === 32)
    return ok ? { relay: p.relay, host: p.host, hostPub: p.hostPub, code: p.code, name: p.name.slice(0, 80) } : null
  } catch {
    return null
  }
}

/**
 * Whether a relay URL from a pairing link is acceptable: https with a plain host name
 * (no credentials, query or fragment). Plain http only to this machine, for tests.
 * A link is attacker-controllable (a QR anyone can print), so this is checked before
 * connecting anywhere.
 */
export function safeRelay(relay: string): boolean {
  let u: URL
  try {
    u = new URL(relay)
  } catch {
    return false
  }
  if (u.username || u.password || u.search || u.hash || !u.hostname) return false
  if (u.protocol === 'https:') return true
  return u.protocol === 'http:' && ['localhost', '127.0.0.1', '[::1]'].includes(u.hostname)
}

/** Decoded length of a base64url string, or -1 if it isn't one. */
function b64uLength(s: string): number {
  if (!/^[A-Za-z0-9_-]*$/.test(s) || s.length % 4 === 1) return -1
  return Math.floor((s.length * 3) / 4)
}
