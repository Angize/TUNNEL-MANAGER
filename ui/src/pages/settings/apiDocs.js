import SAMPLES from './apiSamples.json'

export { SAMPLES }

const S = 'string'
const N = 'number'
const B = 'bool'
const L = 'list'
const O = 'object'

export const TEXT = {
  ref: 'API reference',
  refN: '{n} routes',
  base: 'Base URL',
  guideT: 'How the API works',
  guide: [
    'Every request needs the header <b>Authorization: Bearer TOKEN</b>. Create the token above and turn external API access on.',
    'GET routes take their input in the query string, POST routes in a JSON body with <b>Content-Type: application/json</b>. GET routes also answer a POST with a JSON body.',
    'Every answer is JSON, all of its text is English, and it starts with the HTTP status in <b>code</b> — 200 on success. Every failure is an HTTP error (400, or 500 for a fault in the panel) with a stable name in <b>error</b> and an English explanation in <b>message</b> — a bot should decide on error, not on the text. Under each route are all the errors that route can return.',
    'Creating, editing, rebuilding, restarting and deleting a tunnel return an <b>act</b> at once and the work runs in the background. Read <b>/api/acts</b> until state goes from run to done or fail; a failed job has code (400, or 500 for a fault in the panel), error and message.',
    'Some routes work only from inside the panel and get 403 with a token: saving the settings, a new token, backup and restore, rotating the update signing key, and every CDN route (cdn, cdn-key, cdn-set, cdn-test, cdn-zones, cdn-check, cdn-notes, cdn-ports, cdn-make, cdn-drop, cdn-sync and cdn-edge).',
  ],
  search: 'Search routes…',
  empty: 'No route found',
  deny: 'panel only',
  denyD: 'Does not work with a token and gets 403 — only from inside the panel, signed in.',
  pQuery: 'Input in the query string',
  pBody: 'Input in the JSON body',
  pNone: 'No input.',
  req: 'required',
  example: 'Example request',
  exampleBody: 'Example body',
  copy: 'Copy',
  answers: 'Responses',
  rowsAct: 'Every error a failure of this job can carry (next to state=fail):',
  rowsAll: 'Every error this route can return:',
  c: {
    200: 'Success',
    act: 'The job result in /api/acts — one finished and one failed sample',
    400: 'Invalid input or an action that did not happen',
    401: 'No token was sent, or the token is invalid',
    403: 'External API access is off, or this route is not allowed with a token',
    405: 'This route only accepts POST',
    413: 'The body is too large — a core binary up to 15 MB, a backup up to 32 MB, anything else up to 1 MB',
    429: 'After 8 failed attempts from one IP within 5 minutes (an invalid token, or a request while the API is off), that IP is locked until those 5 minutes end',
    500: "The panel's store (Redis) is unavailable or its data is damaged, or an internal error",
    503: 'The panel is busy — try again in a moment',
  },
}

export const GROUPS = [
  ['panel', 'Panel and dashboard', ['summary', 'readiness', 'ui-config', 'settings', 'settings-set', 'api-token-new', 'next-port']],
  [
    'nodes',
    'Nodes',
    [
      'nodes',
      'node-names',
      'node-add',
      'node-install-cmd',
      'node-install',
      'install-status',
      'node-install-batch',
      'install-batch',
      'install-batch-stop',
      'install-batch-retry',
      'install-forget-key',
      'node-edit',
      'node-del',
      'node-toggle',
      'node-test',
      'node-stats',
      'node-ips',
      'traffic',
      'traffic-history',
      'node-kernel-tune',
      'node-adopt-ip',
    ],
  ],
  [
    'links',
    'Tunnels',
    [
      'fleet',
      'create-tunnel',
      'edit-link',
      'rebuild-link',
      'link-rebuild-info',
      'restart-link',
      'delete-link',
      'stray-del',
      'link-toggle',
      'check-link',
      'link-speed',
      'link-view',
      'traffic-reset',
    ],
  ],
  ['pools', 'Edge and IP pools', ['edge-status', 'pool-retest-now', 'pool-select', 'peer-status', 'peer-retest-now', 'peer-select']],
  ['portfw', 'Port forwards', ['portfw-list', 'portfw', 'portfw-edit', 'portfw-toggle', 'portfw-next', 'portfw-del']],
  ['proxies', 'Proxies', ['proxies', 'proxy-add', 'proxy-edit', 'proxy-test', 'proxy-del']],
  ['cdn', 'CDN automation', ['cdn', 'cdn-key', 'cdn-set', 'cdn-test', 'cdn-zones', 'cdn-check', 'cdn-notes', 'cdn-ports', 'cdn-make', 'cdn-drop', 'cdn-sync', 'cdn-edge']],
  [
    'updates',
    'Agent and core',
    [
      'agent-info',
      'agent-fetch-git',
      'agent-upload',
      'update-agent',
      'core-versions',
      'core-check',
      'core-stage',
      'core-stage-status',
      'core-stage-cancel',
      'core-upload',
      'core-delete-blob',
      'update-core',
      'push-status',
      'push-pause',
      'push-cancel',
    ],
  ],
  ['acts', 'Background jobs', ['acts', 'act-cancel']],
  ['order', 'Order and colour', ['reorder', 'link-tag']],
  ['logs', 'Log', ['events', 'events-clear']],
  ['backup', 'Backup', ['backup', 'backup-restore', 'sign-key-rotate']],
]

const PROXY_REF = [
  ['proxy_on', 0, B, "reach the node's agent through a proxy"],
  ['proxy_id', 0, S, 'id of that proxy (from proxies) — required with proxy_on'],
]

const TUNNEL_FIELDS = [
  ['cipher', 0, S, 'auto, aes-256-gcm, aes-128-gcm, chacha20-poly1305, xchacha20-poly1305 or none (default auto)'],
  ['transport', 0, S, 'core carrier: udp, tcp, raw or ws (default udp)'],
  ['server_side', 0, S, 'a or b — which end listens (default a)'],
  ['obfs', 0, B, 'packet obfuscation — needs a cipher (default on, off with cipher none)'],
  ['gso', 0, B, 'batched sending (GSO) (default on)'],
  ['cover', 0, B, 'TLS cover on the tcp carrier — needs cover_sni'],
  ['cover_sni', 0, S, 'cover domain of the TLS cover'],
  ['raw_profile', 0, S, 'raw profile the client sends (upload): bare, ipip, gre, icmp, udp, tcp, sctp, esp, ah, etherip, ipcomp or l2tpv3'],
  ['raw_profile_down', 0, S, 'raw profile the server sends (download), any of the same 12 — empty or equal to raw_profile = one profile both ways'],
  ['raw_gre_ptype', 0, N, 'GRE protocol-type field the client sends (1 to 65535; 0 or empty = the default 0x0800) — raw_profile must be gre; the receiver does not read it'],
  ['raw_gre_ptype_down', 0, N, 'GRE protocol-type field the server sends (same range, same default, not tied to raw_gre_ptype) — the download profile must be gre'],
  ['raw_proto', 0, N, 'IP protocol number — when either direction is the bare profile'],
  ['raw_port', 0, N, 'server-side port (1 to 65535): the upload destination and the download source — when either direction is udp, tcp or sctp'],
  ['raw_sport', 0, N, 'fixed client-side port: the upload source and the download destination — when either direction is udp, tcp or sctp'],
  ['raw_sport_random', 0, B, 'random client source port instead of a fixed one — raw_profile (upload) must be udp, tcp or sctp; not together with raw_sport'],
  ['raw_sport_rotate', 0, N, 'a fresh source port every few packets (range in ui-config limits.raw_sport_rotate), on each direction that is udp, tcp or sctp'],
  ['raw_dports', 0, N, 'number of client destination ports (range in ui-config limits.raw_dports) — only with raw_sport_rotate and a udp, tcp or sctp raw_profile (upload)'],
  ['conntrack_bypass', 0, B, 'bypass the conntrack table — when either direction is udp, tcp or sctp; turns on when sctp newly appears in either direction and the body leaves it out'],
  ['raw_facade', 0, B, 'dress the carrier as DNS (udp, port 53) or HTTP (tcp, port 80) — both directions udp or both tcp (ports in ui-config enums.raw_facade); sets the destination port itself, so leave raw_port and raw_dports empty'],
  ['sport_lo', 0, N, 'start of the source port band (1024 and up) — udp, tcp and ws; on raw only with raw_sport_random or raw_sport_rotate on a udp, tcp or sctp profile, otherwise ignored'],
  ['sport_hi', 0, N, 'end of the source port band — the band is at least 100 ports wide'],
  ['port_tries', 0, N, 'number of source port draws (range in ui-config limits.port_tries) — udp and tcp; on ws only with ws_port_roll on; on raw only with raw_sport_random; otherwise ignored'],
  ['fec', 0, B, 'forward error correction — udp and raw only'],
  ['fec_data', 0, N, 'data packets per FEC group (default 16, at most 64)'],
  ['fec_parity', 0, N, 'parity packets (default 4; data plus parity at most 255)'],
  ['a_workers', 0, N, 'parallel queues on end a (1 to 8), any carrier but not with FEC; on tcp and ws (http and grpc included) each queue is its own connection and the panel form sets both ends to one number'],
  ['b_workers', 0, N, 'parallel queues on end b (1 to 8)'],
  ['fake_desync', 0, B, 'send decoy packets before the handshake — raw, tcp and ws; ignored with cdn_carrier http or grpc'],
  ['fake_ttl', 0, N, 'decoy TTL (1 to 8, default 4)'],
  ['fake_count', 0, N, 'number of decoys (1 to 64, default 2)'],
  ['fake_mode', 0, S, 'ttl, badsum or both. On raw, badsum and both need an upload profile with a checksum (udp, tcp, sctp, icmp); on the others they get fake_mode_no_sum'],
  ['ip_rotate', 0, B, 'rotate between several node IPs — udp, tcp and raw'],
  ['a_ip_pool', 0, L, 'IPs of end a to rotate over'],
  ['b_ip_pool', 0, L, 'IPs of end b to rotate over'],
  ['rotate_secs', 0, N, 'IP rotation interval in seconds, 0 = only on failure (default 600)'],
  ['cdn_carrier', 0, S, 'CDN carrier on ws: ws, http or grpc (grpc needs ws_tls)'],
  ['ws_host', 0, S, 'CDN domain'],
  ['ws_path', 0, S, 'WebSocket path — starts with /, no // and no . or .. segment (bad_ws_path)'],
  ['ws_tls', 0, B, 'wss (TLS up to the CDN edge) — needs ws_host and edge_ip'],
  ['edge_ip', 0, S, 'CDN edge IP, with or without a port'],
  ['ech', 0, B, 'Encrypted ClientHello — needs ws_tls'],
  ['ech_proxy', 0, B, 'fetch the ECH key through a proxy'],
  ['ech_proxy_id', 0, S, 'id of that proxy'],
  ['self_ech', 0, B, 'self-hosted ECH on the ws transport (cdn_carrier ws or http, not grpc): TLS and ECH end on the server itself and the client dials the server IP directly; ws_host is the inner name on the server certificate; the panel turns ws_tls on and makes the ECH key and certificate; needs ech_public; not with ech, ws_pool, edge_ip or edges'],
  ['ech_public', 0, S, 'with self_ech: the public decoy domain that goes on the wire in the clear (for example www.google.com); a valid domain different from ws_host; on an edit, not sent = keep the stored one'],
  ['http_up_workers', 0, N, 'تعداد درخواست‌های هم‌زمان آپلود در حامل HTTP (۱ تا ۹۶)'],
  ['http_up_batch_kb', 0, N, 'http carrier: batch size in KB (8 to 512)'],
  ['http_up_rate', 0, N, 'http carrier: upload POSTs per second (0 to 1000; 0 = unpaced)'],
  ['http_streams', 0, N, 'http and grpc carriers: number of streams (1 to 16)'],
  ['sni_split', 0, B, 'split the SNI in the ClientHello — needs ws_tls'],
  ['split_pos', 0, N, 'split point (0 to 1400; 0 = the middle of the domain)'],
  ['sni_mode', 0, S, 'split, disorder or fake'],
  ['split_ttl', 0, N, 'TTL of the first segment in disorder mode'],
  ['ws_pool', 0, B, 'edge pool: rotate over several edge IPs and domains'],
  ['ws_edge_ips', 0, L, 'edge IPs as IPv4:port (at most 64)'],
  ['ws_edge_ip_groups', 0, O, 'only for a pool whose domains the panel made on both Cloudflare and ArvanCloud: each edge IP to cf or ar. Every domain then dials only the edge IPs of its own CDN; every domain must be panel-made (pool_mixed_manual), every edge IP needs a CDN (pool_ip_group) and every CDN at least one edge IP (pool_group_no_ip). Ignored for a pool on one CDN'],
  ['ws_edge_snis', 0, L, 'domains (at most 64); every domain uses ws_path. A domain the panel made with cdn-make is set up by the panel on save: its record points at the server (ArvanCloud: with the tunnel port) and it joins the Origin Rule of the tunnel port, one rule per port and zone for the whole pool (wss on port 80 takes no rule); it must not be used by another tunnel (cdn_host_taken). A made domain the edit leaves is detached and ready again. With a token a pool that adds a panel-made domain gets 403 token_cdn'],
  ['ws_pool_auto', 0, B, 'edge pool: replace a burned panel-made domain by itself (default true; stored, not used yet)'],
  ['ws_rotate_secs', 0, N, 'edge rotation interval in seconds (default 600)'],
  ['ws_port_roll', 0, B, 'ws, http and grpc client, with or without ws_pool: re-dial a failed path on a fresh source port (default off)'],
  ['edges', 0, L, "up to two private-CDN edges (cdn-edge), each {node, ips}. node is the id of a live edge, not one of the tunnel's two ends; ips says which of its public IPv4 addresses the client dials (from ips in cdn-edge), empty = the node's own address. Works on every carrier. ws, http and grpc: the edge ends TLS and ECH and forwards by a hidden inner name the panel makes, so not with ws_pool, ech, self_ech, edge_ip or cdn. udp, tcp and raw: the edge rewrites the addresses and forwards every packet unopened, which needs a public client IP (edge_client_private), does not mix with ip_rotate (edge_vs_rotate), and refuses two tunnels the edge could not tell apart (edge_wire_taken). The client never learns the server IP. With two or more IPs in total the client rotates every edge_rotate seconds and leaves a failed IP on its own, so a second edge is the way out when the first one dies. An IP the node no longer has refuses the save or rebuild with edge_ip_gone. On an edit an empty list takes the tunnel off its edges. Only from inside the panel: with a token a non-empty edges gets 403 token_cdn"],
  ['edge_rotate', 0, N, 'with two or more edge IPs in total: rotation interval in seconds, 0 = only on failure (default 600)'],
]

const CDN_PARAM =
  'use a subdomain the panel made with cdn-make — {"provider": "cf" or "ar", "zone", "label"}; the host label.zone must be in the panel\'s list (cdn_host_unknown otherwise) and not used by another tunnel. ws transport only, not with ws_pool; ech only with Cloudflare (the panel sets the record up first, reads the ECH key from the zone nameservers, then builds the nodes). The panel sets ws_host to label.zone and, when edge_ip is empty, edge_ip to that host. On save it points the record at the server (ArvanCloud: with the tunnel port) and puts the host in the Origin Rule of the tunnel port, one rule per port and each host in one rule only; wss on port 80 takes no rule, because Flexible already sends edge 443 to port 80. Without ech a CDN failure does not fail the job: it ends done with a note and the tunnel card offers a retry (cdn-sync). With ech the CDN part runs before the nodes, so a CDN failure, or no key within 30 seconds (cdn_ech_missing), undoes the CDN changes and fails the job. An edit that keeps a host which already had ECH on this tunnel uses the stored key instead (an ech-stale event), like rebuild. Only from inside the panel: with a token a non-null cdn gets 403 token_cdn.'

const CDN_PROVIDER = ['provider', 1, S, 'cf (Cloudflare) or ar (ArvanCloud)']

export const DOCS = {
  summary: {
    t: 'Dashboard summary',
    d: "Node and tunnel counts, the health score, the panel's own resource use, alerts and the number of unread log events — what the overview page shows. heat lists each node with its highest use (pct) and which one it is (met: cpu, ram or disk); tunnel_groups lists the tunnels in each state (down, drift, noping, wait, up, off).",
    p: [['seen', 0, S, 'id of the last log event you saw; unread is counted after it']],
  },
  readiness: {
    t: 'Agent and core readiness',
    d: 'Whether the agent and the core are ready on the panel to reach the nodes, and if not, which core architecture is missing.',
  },
  'ui-config': {
    t: 'User interface configuration',
    d: 'Fixed values the user interface needs: tuning and settings defaults and ranges, uptime windows, event types, tunnel form options, and the list of these API routes with the method of each.',
  },
  settings: {
    t: 'Read the settings',
    d: 'All panel settings. The API token hash is not in the answer.',
  },
  'settings-set': {
    t: 'Save the settings',
    d: 'Only the keys you send change, and the answer is the full new settings. A value outside its range is refused with a 400 (setting_range, tuning_range, tuning_step, bad_uptime_window or cdn_edges_too_many) and nothing from the request is saved.',
    p: [
      ['reconcile_mode', 0, S, 'auto (repair by itself) or alert (only warn)'],
      ['reconcile_interval', 0, N, 'repair check interval in seconds; the range is in ui-config settings_ranges'],
      ['poll_interval', 0, N, 'node poll interval in seconds; the range is in ui-config settings_ranges'],
      ['ui_interval', 0, N, 'screen refresh interval in seconds; the range is in ui-config settings_ranges'],
      ['uptime_window', 0, N, 'uptime chart window in hours, one of ui-config uptime_windows'],
      ['ech_refresh_mins', 0, N, 'ECH key refresh in minutes: 0 = off, otherwise within ui-config settings_ranges'],
      ['agent_delivery', 0, S, 'agent delivery: push, github or panel'],
      ['core_delivery', 0, S, 'core delivery: push, github or panel'],
      ['api_external', 0, B, 'turn API access with a token on or off'],
      ['dl_proxy_on', 0, B, 'download from GitHub through a proxy'],
      ['dl_proxy_id', 0, S, 'id of that proxy'],
      ['log_hidden', 0, L, 'event types hidden from the log'],
      ['tuning', 0, O, 'tuning values; keys and ranges are in ui-config'],
      ['cdn_edges', 0, L, 'clean CDN edge IPs the tunnel form offers: IPv4 or IPv4:port with a CDN edge port (at most 64)'],
    ],
  },
  'api-token-new': {
    t: 'Create a new token',
    d: 'Creates a new token and shows it only this once. The previous token stops working at that moment.',
  },
  'next-port': {
    t: 'Suggest a free port',
    d: 'A random port from 20000 to 29999 that no tunnel uses — for the port field when creating a tunnel.',
  },

  nodes: {
    t: 'List the nodes',
    d: 'Every node with its state, uptime, traffic, proxy, and agent and core versions. uptime holds 60 availability percentages over the chart window (null = no data); the last one ends at uptime_end (unix seconds).',
    p: [['q', 0, S, 'search in the name and the address']],
  },
  'node-names': {
    t: 'Light node list',
    d: 'Id, name, address, online state and IPs of every node — for picking a node in forms.',
    p: [['q', 0, S, 'search in the name and the address']],
  },
  'node-add': {
    t: 'Add a node',
    d: "Adds a node whose agent is already installed. Install it with the command from node-install-cmd so it holds this panel's signing key; an agent without it refuses agent and core updates. The panel connects to it in the background; read its state from nodes.",
    p: [
      ['name', 1, S, 'unique name: Latin letters, digits, space and _ . -, up to 40 characters'],
      ['host', 1, S, 'IPv4'],
      ['port', 1, N, 'agent port (usually 8099)'],
      ['token', 1, S, 'agent token, at least 16 characters'],
      ...PROXY_REF,
    ],
  },
  'node-install': {
    t: 'Install the agent over SSH',
    d: 'Installs the agent on the server over SSH and adds the node. The work runs in the background; read its progress with install-status and that job.',
    p: [
      ['name', 1, S, 'unique node name'],
      ['ssh_host', 1, S, 'IPv4'],
      ['ssh_port', 0, N, 'SSH port (default 22)'],
      ['ssh_user', 0, S, 'SSH user (default root)'],
      ['ssh_pass', 0, S, 'SSH password — this or ssh_key is required'],
      ['ssh_key', 0, S, 'the full text of the private key'],
      ['agent_port', 0, N, 'port the agent listens on (default 8099)'],
      ...PROXY_REF,
    ],
  },
  'node-install-cmd': {
    t: 'Install command for a manual node',
    d: "The two lines to run as root on a server so its agent is installed with this panel's signing key; add the node afterwards with node-add. An agent installed without the key refuses agent and core updates.",
    p: [['port', 0, N, 'port the agent will listen on (default 8099)']],
  },
  'install-status': {
    t: 'Install progress',
    d: "The steps of an install started by node-install, whether it finished, and the result. hostkey is true when it stopped because the server's SSH host key changed — see install-forget-key.",
    p: [['job', 1, S, 'job id from the node-install answer']],
  },
  'node-install-batch': {
    t: 'Install the agent on many servers',
    d: 'Checks every row first and refuses the whole list if one row is wrong, naming that row. Then installs the agent on each server over SSH, a few at a time in list order, and adds the nodes. Only one such install runs at a time. Read its progress with install-batch.',
    p: [
      ['rows', 1, L, 'servers, each {"name", "ssh_host", "ssh_port", "ssh_user", "ssh_pass", "ssh_key", "agent_port"}; only name and ssh_host (IPv4) are required, and a key a row leaves out comes from the shared field of the same name (a row with its own ssh_pass or ssh_key takes neither shared one)'],
      ['ssh_port', 0, N, 'SSH port for rows that do not give one (default 22)'],
      ['ssh_user', 0, S, 'SSH user for rows that do not give one (default root)'],
      ['ssh_pass', 0, S, 'SSH password for rows without their own — this, ssh_key or a password on every row is required'],
      ['ssh_key', 0, S, 'the full text of the private key, for rows without their own password or key'],
      ['agent_port', 0, N, 'port the agents listen on, for rows that do not give one (default 8099)'],
      ...PROXY_REF,
    ],
  },
  'install-batch': {
    t: 'Many-server install progress',
    d: "Each row of an install started by node-install-batch: state (wait, run, ok, warn, err or stop), the step it is at out of how many, its job, and for a failure its detail, log and hostkey (true when the server's SSH host key changed). Without batch, answers the install that is running now, or an empty batch.",
    p: [['batch', 0, S, 'batch id from the node-install-batch answer']],
  },
  'install-batch-stop': {
    t: 'Stop a many-server install',
    d: 'Servers still waiting are not installed and turn to stop; those already installing finish.',
    p: [['batch', 1, S, 'batch id from the node-install-batch answer']],
  },
  'install-batch-retry': {
    t: 'Install one failed row again',
    d: "Runs one failed row of a many-server install again, in the same batch and through the batch's proxy. Send the row as it was sent and the same shared SSH fields as node-install-batch. The answer is the batch, as install-batch gives it.",
    p: [
      ['batch', 1, S, 'batch id from the node-install-batch answer'],
      ['row', 1, N, 'row number, counted from 0'],
      ['entry', 1, O, 'the row as it was sent, with an IPv4 ssh_host: {"name", "ssh_host", "ssh_port", "ssh_user", "ssh_pass", "ssh_key", "agent_port"}'],
      ['ssh_port', 0, N, 'SSH port if the row does not give one (default 22)'],
      ['ssh_user', 0, S, 'SSH user if the row does not give one (default root)'],
      ['ssh_pass', 0, S, "SSH password if the row has none — this, ssh_key or the row's own password is required"],
      ['ssh_key', 0, S, 'the full text of the private key, if the row has no password or key'],
      ['agent_port', 0, N, 'port the agent listens on, if the row does not give one (default 8099)'],
    ],
  },
  'install-forget-key': {
    t: 'Forget a changed SSH host key',
    d: "For an install that stopped because the server's SSH host key differs from the one the panel saw before (hostkey true), removes that server's old key, so the next install trusts the new one. Use it only when the server was reinstalled or its IP moved to a new server.",
    p: [['job', 1, S, 'job id from node-install, or the job of an install-batch row']],
  },
  'node-edit': {
    t: 'Edit a node',
    d: "Changes the node's name, address, port, token or proxy.",
    p: [
      ['id', 1, S, 'node id'],
      ['name', 1, S, 'unique name'],
      ['host', 1, S, 'IPv4'],
      ['port', 1, N, 'agent port'],
      ['token', 0, S, 'new agent token; empty = keep the current one'],
      ...PROXY_REF,
    ],
  },
  'node-del': {
    t: 'Delete a node',
    d: "Deletes the node and all of its tunnels, and forgets the node's SSH host key. The CDN records and rules of its tunnels are removed first, then the node is cleaned. If the CDN step fails, nothing is deleted and the answer has offer=cdn_skip, its error naming what was undone. If the node step fails, the CDN changes are put back, the node and its tunnels stay, and the error names what was put back (after pending_write_failed the node itself may already be wiped). On success cdn lists what was done in the CDN.",
    p: [
      ['id', 1, S, 'node id'],
      ['force', 0, B, 'if the panel has confirmed the node is down, delete it from the panel without cleaning the node'],
      ['cdn_skip', 0, B, 'after a failed CDN removal (offer=cdn_skip): delete anyway and leave the tunnels\' records and rules in the CDN (logged as cdn-left)'],
    ],
  },
  'node-toggle': {
    t: 'Hide a node',
    d: 'Hides the node from the node picker when creating a tunnel, or shows it again.',
    p: [
      ['id', 1, S, 'node id'],
      ['disabled', 0, B, 'true = hide, false = show'],
    ],
  },
  'node-test': {
    t: 'Test the connection to a node',
    d: "Asks the node's agent right now: version, IPs and the panel address it knows.",
    p: [['id', 1, S, 'node id']],
  },
  'node-stats': {
    t: 'Node resources',
    d: "CPU, RAM, disk, load, operating system and network interfaces of the node from the last poll.",
    p: [['id', 1, S, 'node id']],
  },
  'node-ips': {
    t: 'Node IPs',
    d: "The node's IPs and which tunnel or port forward sits on each.",
    p: [['id', 1, S, 'node id']],
  },
  traffic: {
    t: 'Node traffic',
    d: 'Speed and volume of the traffic of the whole node, each tunnel and each port forward on it.',
    p: [['id', 1, S, 'node id']],
  },
  'traffic-history': {
    t: 'Traffic history',
    d: 'Average download and upload speed (bit/s) over a past range, for one node or the whole fleet. Point i covers the step seconds that end at end - (n - 1 - i) * step; null = no data (the panel or the node was down). History is kept by the panel and starts when it starts collecting.',
    p: [
      ['range', 1, S, '1h, 4h, 6h, 8h, 12h, 1d, 3d or 7d'],
      ['id', 0, S, 'node id; empty = the sum of every node'],
    ],
  },
  'node-kernel-tune': {
    t: 'Node kernel tuning',
    d: "Reads the node's BBR and network queue state, or turns the tuning on or off. overridden lists each value another program changed after the tuning was applied (key, want, now).",
    p: [
      ['id', 1, S, 'node id'],
      ['action', 0, S, 'status (default), apply or revert'],
    ],
  },
  'node-adopt-ip': {
    t: "Adopt the node's new address",
    d: "When the node reported another address (moved_to in nodes), makes that address the node's address.",
    p: [['id', 1, S, 'node id']],
  },

  fleet: {
    t: 'List the tunnels',
    d: 'Tunnels with the health of both ends and live traffic.',
    p: [
      ['kind', 0, S, 'core = core tunnels only, tunnels = system tunnels only; empty = all'],
      ['q', 0, S, 'search'],
    ],
  },
  'create-tunnel': {
    t: 'Create a tunnel',
    act: true,
    d: 'Creates a tunnel between two nodes. The answer comes at once with only the job id; read the result (or the input error) from acts with that act. The core fields are read only when type=core.',
    p: [
      ['a_node', 1, S, 'node id of end a'],
      ['b_node', 1, S, 'node id of end b'],
      ['type', 1, S, 'core, vxlan, gre, sit, ipip, l2tpv3, fou or ipsec'],
      ['a_ip', 0, S, 'which IP of node a (default the first IP)'],
      ['b_ip', 0, S, 'which IP of node b'],
      ['subnet_base', 0, S, '192.168 (default), 172.16 or 10 — the subnet is picked from this range'],
      ['subnet', 0, S, 'manual subnet with a prefix, for example 192.168.9.0/24'],
      ['id', 0, N, 'manual tunnel id; empty = the first free id'],
      ['port', 0, N, 'tunnel port; empty = automatic (vxlan: 4789)'],
      ...TUNNEL_FIELDS,
      ['cdn', 0, O, CDN_PARAM],
    ],
  },
  'edit-link': {
    t: 'Edit a tunnel',
    act: true,
    d: 'Rebuilds the tunnel on both ends with the new values. A field you do not send keeps its current value if it fits the new shape of the tunnel. Read the result from acts.',
    p: [
      ['id', 1, S, 'tunnel id'],
      ['type', 1, S, 'tunnel type; if it differs from the current type, the tunnel is built with the new type'],
      ['a_node', 0, S, 'new node of end a'],
      ['b_node', 0, S, 'new node of end b'],
      ['a_ip', 0, S, 'new IP of end a'],
      ['b_ip', 0, S, 'new IP of end b'],
      ['subnet', 0, S, 'new subnet'],
      ['port', 0, N, 'new port; not sent = keep the current one, empty = automatic'],
      ...TUNNEL_FIELDS,
      ['cdn', 0, O, CDN_PARAM + ' Not sent = keep what the tunnel has; null = stop using it. A host the edit leaves (null or another label) is detached: it leaves the Origin Rule of its port, if it has one, keeps its record and SSL, and is ready for another tunnel.'],
    ],
  },
  'rebuild-link': {
    t: 'Rebuild a tunnel',
    act: true,
    d: 'Rebuilds the tunnel on both ends with the saved settings — for when one end lost something. Read the result from acts.',
    p: [
      ['id', 1, S, 'tunnel id'],
      ['a_ip', 0, S, 'another IP of node a (from link-rebuild-info)'],
      ['b_ip', 0, S, 'another IP of node b'],
      ['pin', 0, B, 'false = the new IP is not saved and the tunnel is marked as "IP changed" (default true)'],
    ],
  },
  'link-rebuild-info': {
    t: 'IPs to pick for a rebuild',
    d: 'For each end of the tunnel: whether it is online, whether the saved IP is still on the node, and the IPs it has. edge is true when the tunnel sits on a private-CDN edge whose port, IPs or ECH key changed after its client was last set up; a rebuild without new IPs brings it up to date.',
    p: [['id', 1, S, 'tunnel id']],
  },
  'restart-link': {
    t: 'Restart a tunnel',
    act: true,
    d: 'Restarts the tunnel on both ends. Read the result from acts.',
    p: [['id', 1, S, 'tunnel id']],
  },
  'delete-link': {
    t: 'Delete a tunnel',
    act: true,
    d: 'Deletes the tunnel from both ends and from the panel. A tunnel the panel set up in a CDN is removed from the CDN first (record, then its rule); if that fails nothing is deleted and the job ends with offer=cdn_skip, its error naming what was undone. If an end is down or answers an error, the job ends with offer=force: the tunnel stays in the panel, its CDN is put back, and an end that already answered has removed its half (the error names it); then send it again with force=true.',
    p: [
      ['id', 1, S, 'tunnel id'],
      ['force', 0, B, 'delete even if one end is down'],
      ['cdn_keep', 0, B, 'detach instead of remove: the host leaves the Origin Rule of its port, if it has one, keeps its record and SSL, and is ready for another tunnel (default false = remove the record, the rule host and the SSL host, and forget the subdomain)'],
      ['cdn_skip', 0, B, 'after a failed CDN removal (offer=cdn_skip): delete the tunnel only and leave the record and rule in the CDN (logged as cdn-left)'],
    ],
  },
  'stray-del': {
    t: 'Delete an unregistered tunnel',
    d: "Deletes a tunnel that is on a node but has no record in the panel — the dashboard's unregistered-tunnel alert carries its node and name in stray. It is queued and removed on the node's next poll.",
    p: [
      ['node', 1, S, 'node id'],
      ['name', 1, S, 'the tunnel name on that node'],
    ],
  },
  'link-toggle': {
    t: 'Turn a tunnel on or off',
    d: 'Turns the tunnel on or off on both ends. If one end fails, the other end goes back to its previous state.',
    p: [
      ['id', 1, S, 'tunnel id'],
      ['enabled', 0, B, 'true = on, false = off'],
    ],
  },
  'check-link': {
    t: 'Check tunnel health',
    d: 'Gets the health of both ends right now: up or not, latency and packet loss.',
    p: [['id', 1, S, 'tunnel id']],
  },
  'link-speed': {
    t: 'Tunnel speed test',
    d: 'Measures the upload and download speed inside the tunnel for a few seconds and returns it in megabits.',
    p: [['id', 1, S, 'tunnel id']],
  },
  'link-view': {
    t: 'Switch the viewed end',
    d: "Switches the end whose view of the tunnel's traffic is shown between a and b.",
    p: [['id', 1, S, 'tunnel id']],
  },
  'traffic-reset': {
    t: 'Reset a traffic counter',
    d: 'مقصد ریست را با شناسهٔ تونل، شناسهٔ نود، یا گزینهٔ فلیت مشخص کنید. برای پورت‌فوروارد نام آن را هم با شناسهٔ نود بفرستید.',
    p: [
      ['id', 0, S, 'tunnel id'],
      ['node', 0, S, 'node id'],
      ['name', 0, S, 'port forward name on that node; empty = the whole node'],
      ['fleet', 0, B, 'با مقدار true و بدون هدف دیگر، شمارش مجموع ورودی و خروجی نمای کلی از صفر آغاز می‌شود'],
    ],
  },

  'edge-status': {
    t: 'Edge status',
    d: 'For a core tunnel: the active path and the recent core events, and if it has an edge pool, the health of every edge IP and domain. On a private edge label names the edge behind a domain.',
    p: [['id', 1, S, 'tunnel id']],
  },
  'pool-retest-now': {
    t: 'Retest an edge pool member',
    d: 'Tests an IP or a domain of the edge pool again right now.',
    p: [
      ['id', 1, S, 'tunnel id'],
      ['kind', 1, S, 'ip or sni'],
      ['key', 1, S, 'that IP:port or domain'],
    ],
  },
  'pool-select': {
    t: 'Pick an edge pool member',
    d: 'Moves the tunnel to a given IP or domain of the edge pool.',
    p: [
      ['id', 1, S, 'tunnel id'],
      ['kind', 1, S, 'ip or sni'],
      ['key', 1, S, 'that IP:port or domain'],
    ],
  },
  'peer-status': {
    t: 'IP pool status',
    d: 'For a tunnel with IP rotation, or a udp, tcp or raw tunnel on two or more edge IPs: the active address and the health of every destination and source IP.',
    p: [['id', 1, S, 'tunnel id']],
  },
  'peer-retest-now': {
    t: 'Retest an IP',
    d: 'Tests an address of the rotation pool again right now.',
    p: [
      ['id', 1, S, 'tunnel id'],
      ['kind', 1, S, 'dst (destination) or src (source)'],
      ['key', 1, S, 'that address exactly as peer-status lists it: IP:port for a udp or tcp destination, a bare IP for a raw destination and for every source'],
    ],
  },
  'peer-select': {
    t: 'Pick an IP',
    d: 'Moves the tunnel to a given address of the rotation pool.',
    p: [
      ['id', 1, S, 'tunnel id'],
      ['key', 1, S, 'that address exactly as peer-status lists it: IP:port for a udp or tcp destination, a bare IP for a raw destination and for every source'],
      ['side', 0, S, 'dst (default) or src'],
    ],
  },

  'portfw-list': {
    t: 'List the port forwards',
    d: 'Every port forward on every node with its active destination and traffic. lip_gone is true when listen_ip is no longer an address of the node; the forward then usually receives nothing.',
    p: [['q', 0, S, 'search in the node name, the ports and the IPs']],
  },
  portfw: {
    t: 'Create a port forward',
    d: "Sends the traffic of a node port to one or more destination IPs. The answer has the created name.",
    p: [
      ['node', 1, S, 'node id'],
      ['listen_port', 1, N, 'listen port on the node'],
      ['dst_port', 1, N, 'destination port'],
      ['dst_ips', 1, L, 'destination IPs — an array or a comma-separated string'],
      ['rotate', 0, B, 'rotate between the destinations'],
      ['interval_min', 0, N, 'rotation interval in minutes (1 to 1440) — required with rotate'],
      ['iface', 0, S, 'network interface'],
      ['listen_ip', 0, S, 'listen only on this node IP'],
    ],
  },
  'portfw-edit': {
    t: 'Edit a port forward',
    d: "Only the fields you send change. An empty listen_ip means all IPs. With to_node it moves to that node: it is created there first, then removed here, and the answer has its new name and node.",
    p: [
      ['node', 1, S, 'node id'],
      ['name', 1, S, 'port forward name'],
      ['to_node', 0, S, 'move it to this node id — listen_ip and iface then belong to the new node'],
      ['listen_port', 0, N, 'listen port'],
      ['dst_port', 0, N, 'destination port'],
      ['dst_ips', 0, L, 'destination IPs'],
      ['rotate', 0, B, 'rotate between the destinations'],
      ['interval_min', 0, N, 'rotation interval in minutes'],
      ['iface', 0, S, 'network interface'],
      ['listen_ip', 0, S, 'listen IP'],
    ],
  },
  'portfw-toggle': {
    t: 'Turn a port forward on or off',
    d: 'Off removes the forwarding rule on the node and keeps its settings; on builds it again. An off forward does not rotate.',
    p: [
      ['node', 1, S, 'node id'],
      ['name', 1, S, 'port forward name'],
      ['enabled', 0, B, 'true = on, false = off'],
    ],
  },
  'portfw-next': {
    t: 'Go to the next destination',
    d: 'Switches the active destination to the next one right now — at least two destinations are needed.',
    p: [
      ['node', 1, S, 'node id'],
      ['name', 1, S, 'port forward name'],
    ],
  },
  'portfw-del': {
    t: 'Delete a port forward',
    d: 'Deletes the port forward from the node.',
    p: [
      ['node', 1, S, 'node id'],
      ['name', 1, S, 'port forward name'],
    ],
  },

  proxies: {
    t: 'List the proxies',
    d: 'Proxies with their state and the nodes and tunnels that use them; cdn lists the CDN providers (cf, ar) whose API calls go through the proxy. The password is never returned (only has_pass).',
  },
  'proxy-add': {
    t: 'Add a proxy',
    d: 'Adds a socks5 or http proxy.',
    p: [
      ['name', 1, S, 'unique name, up to 40 characters'],
      ['host', 1, S, 'IP or domain'],
      ['port', 1, N, 'port (1 to 65535)'],
      ['scheme', 0, S, 'socks5 (default) or http'],
      ['user', 0, S, 'username'],
      ['pass', 0, S, 'password'],
    ],
  },
  'proxy-edit': {
    t: 'Edit a proxy',
    d: 'Changes the proxy and can give it to nodes or take it from them.',
    p: [
      ['id', 1, S, 'proxy id'],
      ['name', 1, S, 'unique name'],
      ['host', 1, S, 'IP or domain'],
      ['port', 1, N, 'port'],
      ['scheme', 0, S, 'socks5 or http'],
      ['user', 0, S, 'username'],
      ['pass', 0, S, 'new password; empty = keep the current one (with an empty user the password is cleared too)'],
      ['nodes_on', 0, L, 'ids of nodes that should use this proxy'],
      ['nodes_off', 0, L, 'ids of nodes that should stop using it'],
    ],
  },
  'proxy-test': {
    t: 'Test a proxy',
    d: 'Connects from the panel to the proxy right now. A broken proxy answers 400 with the error and message of the failure.',
    p: [['id', 1, S, 'proxy id']],
  },
  'proxy-del': {
    t: 'Delete a proxy',
    d: 'Deletes the proxy.',
    p: [['id', 1, S, 'proxy id']],
  },

  cdn: {
    t: 'CDN keys',
    d: 'Whether a key is saved for each provider (set), its last 4 characters (tail), the proxy its API calls go through (proxy_id, empty = direct) and how many tunnels were built with it (used). hosts lists the subdomains the panel made (host, provider, zone, made as unix seconds, link = the id of the tunnel that uses it or empty when ready), newest first. edges is the clean edge IP list from the settings key cdn_edges. fronts lists the nodes that are a live private-CDN edge, in the shape of cdn-edge. Cloudflare also has ssl_mode: host (default — one Configuration Rule per zone sets SSL Flexible only for the tunnels\' hostnames) or zone (the zone SSL goes to Flexible and Automatic SSL off). The key itself is not returned here; cdn-key returns it.',
  },
  'cdn-key': {
    t: 'Read a CDN key',
    d: 'Returns the saved key of one provider in full (key), for copying it from the panel. Fails with cdn_no_key when none is saved.',
    p: [CDN_PROVIDER],
  },
  'cdn-set': {
    t: 'Save a CDN key',
    d: 'Saves the key, the route or both for one provider and returns the same shape as cdn. A key that tunnels or panel-made subdomains still use cannot be cleared.',
    p: [
      CDN_PROVIDER,
      ['key', 0, S, 'Cloudflare API token (Bearer) or ArvanCloud API key; empty = keep the saved one'],
      ['proxy_id', 0, S, 'reach the provider API through this proxy; empty = direct'],
      ['clear', 0, B, 'delete the saved key'],
      ['ssl_mode', 0, S, 'Cloudflare only: host (SSL Flexible per tunnel hostname through one Configuration Rule, needs Config Settings Edit) or zone (the whole zone to Flexible); existing tunnels move on their next edit-link or rebuild-link'],
    ],
  },
  'cdn-test': {
    t: 'Test a CDN key',
    d: 'Reads the account with the saved key: how many domains it sees (zones) and can use (usable), and on Cloudflare whether it may read DNS, zone settings, Origin Rules and Configuration Rules (checks: dns, settings, rules, config). Write access is only known at the first build. via says whether the call went direct or through the proxy.',
    p: [CDN_PROVIDER],
  },
  'cdn-zones': {
    t: 'CDN domains',
    d: "The account's domains with their plan (Cloudflare: free, pro, business, enterprise; ArvanCloud: a plan level), ok, and why when a domain cannot be used (paused, pending, initializing, moved or an ArvanCloud restriction). An ArvanCloud domain restricted as \"unfair\" is usable (ok true, why \"unfair\"): it passes traffic and the usage is billed from the wallet.",
    p: [CDN_PROVIDER],
  },
  'cdn-check': {
    t: 'Check a CDN subdomain',
    d: 'For one label: state is free, manual (the zone already has records of that name, listed in records), tunnel (a tunnel uses it; tunnel = its name) or ready (the panel made it and no tunnel uses it). With count instead of label it returns that many free random names (5 characters) in hosts. Writes nothing.',
    p: [
      CDN_PROVIDER,
      ['zone', 1, S, 'domain'],
      ['label', 0, S, 'one label; the host is label.zone'],
      ['count', 0, N, 'instead of label: that many free random names (range in ui-config limits.cdn_make)'],
    ],
  },
  'cdn-notes': {
    t: 'What a CDN domain does to a tunnel',
    d: 'Reads the settings of one domain and lists in notes what they would change or break for a tunnel with this carrier and TLS, each as a Persian text t. block true marks a setting that keeps the tunnel down (the HTTPS redirect on both; DDoS protection on ArvanCloud); saving such a tunnel leaves its CDN side red with cdn_zone_blocks until the setting is changed, and the panel tries again every 15 minutes. The others say what the save changes (the zone SSL and WebSockets on Cloudflare; gRPC and the certificate on ArvanCloud) or what only the dashboard can do (gRPC on Cloudflare). Writes nothing.',
    p: [
      CDN_PROVIDER,
      ['zone', 1, S, 'domain'],
      ['ws_tls', 0, B, 'wss (TLS up to the CDN edge)'],
      ['cdn_carrier', 0, S, 'ws (default), http or grpc'],
    ],
  },
  'cdn-ports': {
    t: 'Port rules of a Cloudflare domain',
    d: 'Reads the Origin Rules of one Cloudflare domain for the tunnel form. cap is the plan limit (0 when the plan is unknown), hand counts the rules the panel did not make, rules lists the panel port rules as port and hosts (the subdomains the rule holds), and taken maps every port already held on that node and IP to its owner: the TCP port of another core tunnel (the tunnel named by id is left out) or the listen port of a port forward on that IP or on every IP. A tunnel with wss on port 80 takes no rule, because Flexible already sends edge 443 to port 80. Writes nothing.',
    p: [
      ['zone', 1, S, 'domain'],
      ['node', 1, S, 'id of the server node'],
      ['ip', 0, S, 'server IP on that node'],
      ['id', 0, S, 'tunnel id when editing'],
    ],
  },
  'cdn-make': {
    t: 'Make CDN subdomains',
    d: 'Makes the subdomains now, before any tunnel: a proxied A record to ip for each label (ArvanCloud: port 80 until a tunnel sets its own) and, on Cloudflare in the host SSL mode, the hosts in the tnl_ssl Configuration Rule. Any failure undoes everything this call made. A name the zone already has records for is refused (cdn_record_exists) unless replace is true, which deletes those records first and works for one label only. Answers hosts and steps (what was done); a failure is a 400 whose message names what was undone.',
    p: [
      CDN_PROVIDER,
      ['zone', 1, S, 'domain'],
      ['labels', 1, L, 'labels, as many as ui-config limits.cdn_make allows'],
      ['ip', 1, S, 'public IPv4 of the server the records point at'],
      ['replace', 0, B, 'delete the records the name already has (one label only)'],
    ],
  },
  'cdn-drop': {
    t: 'Delete CDN subdomains',
    d: 'Deletes panel-made subdomains no tunnel uses: the record, the host in tnl_ssl and in any Origin Rule still holding it, and the entry in the list. Each host is done on its own; dropped lists the deleted ones and failed the others with their error (cdn_host_attached names the tunnel that uses it).',
    p: [['hosts', 1, L, '1 to 64 full host names']],
  },
  'cdn-sync': {
    t: 'Retry the CDN side',
    d: 'Makes the CDN match the tunnel again right now — the record to the current server IP, the rule to the current port. The panel also retries by itself every 15 minutes. The answer carries the new cdn state of the tunnel.',
    p: [['id', 1, S, 'tunnel id']],
  },
  'cdn-edge': {
    t: 'Private-CDN edges',
    d: "Turns one of your own nodes into a private-CDN edge, or back. For ws, http and grpc tunnels that picked it (edges) an edge ends TLS 1.3 with ECH on its port under one ECH key whose public name is the decoy, and forwards each one to its server by the tunnel's hidden inner name; a connection without that ECH key gets a handshake alert. udp, tcp and raw tunnels go through it unopened: it only rewrites the addresses, with no connection tracking. edges lists every node with on, port, decoy, buf_mb, routes (the enabled CDN tunnels on it), relays (the enabled udp, tcp and raw tunnels on it), tunnels (one row per tunnel: id, name, transport, family, raw_profile, raw_profile_down, raw_proto, raw_gre_ptype, raw_gre_ptype_down, port, client, server, front, enabled and reach: for a relay, true when the server sent traffic back in the last check, false when traffic went to it and nothing came back, null when nothing passed; for a CDN tunnel, whether the edge can open the server's tunnel port), online, front (whether the edge process is running), relay_live (forward rows the edge reports), hidden (the node is hidden from the tunnel lists) and ips (its public IPv4 addresses a tunnel can pick in edges). on and off answer with the same edges, plus msg when the edge node or a tunnel client could not be updated, or note when an on save pushed new edge settings to the tunnels on the edge.",
    p: [
      ['act', 0, S, 'state (default), on (turn on, or save a new port, decoy or buffer) or off'],
      ['id', 0, S, 'node id — needed for on and off'],
      ['port', 0, N, 'on: TCP port to listen on, default 443; refused when the agent, a tunnel or a port forward holds it on that node (edge_port_agent, edge_port_held)'],
      ['decoy', 0, S, 'on: the public name sent in clear, default www.google.com; a new decoy makes a new ECH key. An on save goes to the edge node first and is stored only when the edge took it; when tunnels use the edge and it did not, nothing is stored (edge_not_taken). Then a new port or decoy is pushed to the client end of every tunnel on the edge, which reconnects within seconds; a client that cannot be reached is listed in msg and shows as needing a rebuild (drift with edge_stale in fleet). Refused while a tunnel build, edit or rebuild on the edge is running (edge_busy) or another save of the same edge is (edge_saving). off is refused while tunnels use the edge (edge_in_use)'],
      ['buf_mb', 0, N, 'on: TCP socket buffer of the edge in MB, 0..64, default 16; 0 leaves the size to the kernel (bad_edge_buf). A new value restarts the edge, so its tunnels drop for a few seconds and reconnect'],
    ],
  },

  'agent-info': {
    t: 'Agent ready on the panel',
    d: 'Version, sha256, size and source of the agent file the panel delivers to the nodes.',
  },
  'agent-fetch-git': {
    t: 'Fetch the agent from GitHub',
    d: "Fetches the agent's latest release from GitHub, checks its checksum and makes it ready on the panel.",
  },
  'agent-upload': {
    t: 'Upload an agent file',
    d: 'Puts a tnl-node.py file in place of the agent ready on the panel.',
    p: [['code', 1, S, 'the full text of the tnl-node.py file']],
  },
  'update-agent': {
    t: "Update the nodes' agent",
    d: 'Delivers the ready agent to the chosen nodes. The work runs in the background; read the progress from push-status.',
    p: [['ids', 1, L, 'node ids']],
  },
  'core-versions': {
    t: 'Core versions',
    d: 'The core versions on GitHub and the version ready on the panel.',
  },
  'core-check': {
    t: 'Check for a new core version',
    d: 'Refreshes the version list from GitHub and tells whether a newer version came out. A GitHub error answers 400.',
  },
  'core-stage': {
    t: 'Make a core ready on the panel',
    d: 'Downloads a core version from GitHub to the panel. Read the progress from core-stage-status. If the core delivery mode is github, only its version and the checksum of each binary are fetched.',
    p: [['version', 0, S, 'version tag, for example v2.136.0 (default latest)']],
  },
  'core-stage-status': {
    t: 'Core download progress',
    d: 'Percent, whether it finished and the fetched architectures of a download started by core-stage; a failed or cancelled download answers 400 with error and message.',
  },
  'core-stage-cancel': {
    t: 'Cancel the core download',
    d: 'Stops the running core download.',
  },
  'core-upload': {
    t: 'Upload a core binary',
    d: 'Puts a custom core binary on the panel (at most 15 MB, amd64 or arm64; arch in the answer says which). It reaches the nodes of that architecture with update-core and version=custom.',
    p: [
      ['data', 1, S, 'the binary in base64'],
      ['name', 0, S, 'file name'],
    ],
  },
  'core-delete-blob': {
    t: 'Delete the custom binary',
    d: 'Deletes the core binary uploaded with core-upload.',
  },
  'update-core': {
    t: "Update the nodes' core",
    d: 'Installs the core on the chosen nodes. The work runs in the background; read the progress from push-status.',
    p: [
      ['ids', 1, L, 'node ids'],
      ['version', 0, S, 'empty = the version ready on the panel, a tag like v2.136.0, or custom for the uploaded binary (a node of another architecture fails with core_bad_arch)'],
    ],
  },
  'push-status': {
    t: 'Node update progress',
    d: 'The state of every node in an agent or core update; a failed node has its code in err and the reason in detail.',
    p: [['job', 0, S, 'job id; empty = all running jobs']],
  },
  'push-pause': {
    t: 'Pause or resume an update',
    d: 'Holds the update or starts it again. Queued nodes do not start, and a node that has started finishes the step it is on (check, deliver or install) and waits before its next step, so a core update paused after deliver leaves the new core sent but not installed until it resumes.',
    p: [
      ['job', 0, S, 'job id; empty = all'],
      ['paused', 0, B, 'true (default) = pause, false = resume'],
    ],
  },
  'push-cancel': {
    t: 'Cancel an update',
    d: 'Nodes still in the queue are left out of the update.',
    p: [['job', 0, S, 'job id; empty = all']],
  },

  acts: {
    t: 'Background jobs',
    d: 'The state of tunnel create, edit, rebuild, restart and delete jobs: state is one of run, done, fail or cancel; while it runs, step names what it is doing now, down to each CDN call, and si of sn is its place among the steps; a failed job has code (400, or 500 for a fault in the panel), error and message. A create job also has name (the name of the new tunnel, once its id is picked) and link (the id of the new tunnel, once it is saved).',
  },
  'act-cancel': {
    t: 'Cancel a background job',
    d: 'Cancels a job that has not reached its point of no return.',
    p: [['act', 1, S, 'job id from the answer of create-tunnel and the like']],
  },

  reorder: {
    t: 'Change the order',
    d: 'Swaps item id with each of targets in turn — the same as dragging and dropping the cards.',
    p: [
      ['kind', 1, S, 'nodes, core, tunnels or portfw'],
      ['id', 1, S, 'id of the item that moves'],
      ['targets', 1, L, 'ids of the items it swaps places with (at most 256)'],
    ],
  },
  'link-tag': {
    t: 'Tag colour',
    d: "Gives a tunnel's card a tag colour.",
    p: [
      ['id', 1, S, 'tunnel id'],
      ['tag', 0, N, '0 to 6; 0 = no colour'],
    ],
  },

  events: {
    t: 'Log',
    d: 'The events of the last 24 hours, except the types hidden in the settings. The text of each event is in text and its details in detail.',
  },
  'events-clear': {
    t: 'Clear the log',
    d: 'Deletes every event.',
  },

  backup: {
    t: 'Take a backup',
    d: "Returns all panel data, the signing key and every earlier signing key compressed and in base64 in data, with the counts of nodes, tunnels and proxies.",
  },
  'backup-restore': {
    t: 'Restore a backup',
    d: 'Without apply it only reads the file and returns the comparison with the current state. With apply=true the data is replaced and the panel restarts by itself (restarting=true in the answer). If the backup has another signing key, the current key is kept among the earlier keys so nodes that hold it can still be moved.',
    p: [
      ['data', 1, S, 'the backup file in base64 (at most 32 MB)'],
      ['apply', 0, B, 'true = really restore'],
    ],
  },
  'sign-key-rotate': {
    t: 'Rotate the update signing key',
    d: 'Makes a new key for signing agent and core updates, keeps every earlier key, and sends every node the new key signed with an earlier one. rotated counts the nodes that took it; nodes in pending did not take it now (no answer or an error) and are tried again with the next update sent to them; nodes in no_key were installed without the panel key, and nodes in other_key hold a key of another panel; both take nothing until they are reinstalled with the command from node-install-cmd. Take a new backup afterwards.',
  },
}
