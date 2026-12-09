import { num } from '../../../lib/num.js'
import { subnetBaseOf, subnetDefaultBase } from '../../../lib/subnet.js'
import { endIp, seedIp } from '../../../lib/nodes.js'
import { wkClamp } from './gates.js'
import { CDN_FIELD_NAMES, cdnShape } from './presets.js'
import { ptypeHex } from './ptype.js'

function cdnInitial(enums, link) {
  const shape = cdnShape(enums)
  const out = {}
  for (const name of CDN_FIELD_NAMES) {
    const field = shape[name]
    if (link?.[field.k] != null) out[name] = String(link[field.k])
  }
  return out
}

function textOf(value) {
  return value ? String(value) : ''
}

export function createForm(cfg) {
  return {
    Srv: 'a',
    Tr: 'udp',
    Obfs: true,
    Cover: false,
    aDownIp: '',
    bDownIp: '',
    RawProfile: 'bare',
    RawProfileDown: 'bare',
    GrePtype: '',
    GrePtypeDown: '',
    SportRandom: false,
    Sprot: false,
    Ctb: false,
    Facade: false,
    Gso: true,
    WsTls: false,
    Ech: false,
    EchProxy: false,
    SelfEch: false,
    EdgeOn: false,
    SniSplit: false,
    SniMode: 'split',
    Cdn: 'ws',
    UpPath: 'stream',
    DownPath: 'stream',
    PortRoll: false,
    Fec: false,
    FecData: 16,
    FecParity: 4,
    Desync: false,
    DesyncMode: 'ttl',
    WorkersA: 1,
    WorkersB: 1,

    cipher: 'auto',
    rawProto: '',
    rawPort: '',
    rawSport: '',
    rawSprot: '',
    rawDports: '',
    bandLo: '',
    bandHi: '',
    portTries: '',
    dsTtl: '4',
    dsCount: '2',
    splitPos: '0',
    splitTtl: '0',
    wsHost: '',
    echPublic: '',
    edges: [],
    edgeRotate: 600,
    wsEdge: '',
    wsPath: '',
    echProxyId: '',
    coverSni: '',
    port: '',
    portAuto: false,
    cdnOwner: '',
    poolCdn: false,
    cdnZone: '',
    cdnEdgeAuto: true,
    range: subnetDefaultBase(cfg.subnet_bases),
    subnet: '',
    cdn: cdnInitial(cfg.enums, null),

    aNode: '',
    bNode: '',
    aIp: '',
    bIp: '',
    rot: { on: false, secs: 600, aSel: {}, bSel: {} },
    pool: { pool: false, rotate: 600, ip: [], sni: [], ipCdn: {} },
  }
}

export function editForm(cfg, link) {
  const rotSel = (list, single) => {
    const out = {}
    for (const ip of list || []) out[ip] = true
    if (single) out[single] = true
    return out
  }

  return {
    Srv: link.server_side === 'b' ? 'b' : 'a',
    Tr: link.transport,
    Obfs: !!link.obfs,
    Cover: !!link.cover,
    aDownIp: link.a_raw_down_ip || '',
    bDownIp: link.b_raw_down_ip || '',
    RawProfile: link.raw_profile || 'bare',
    RawProfileDown: link.raw_profile_down || link.raw_profile || 'bare',
    GrePtype: ptypeHex(link.raw_gre_ptype),
    GrePtypeDown: ptypeHex(link.raw_gre_ptype_down),
    SportRandom: !!link.raw_sport_random,
    Sprot: !!link.raw_sport_rotate,
    Ctb: !!link.conntrack_bypass,
    Facade: !!link.raw_facade,
    Gso: !!link.gso,
    WsTls: !!link.ws_tls,
    Ech: !!link.ech,
    EchProxy: !!link.ech_proxy,
    SelfEch: !!link.self_ech,
    EdgeOn: !!(link.edges || []).length,
    SniSplit: !!link.sni_split,
    SniMode: link.sni_mode || 'split',
    Cdn: link.cdn_carrier || 'ws',
    UpPath: link.cdn_uplink || (link.http_direct_return && link.http_direct_upload ? 'direct' :
      link.http_direct_return && link.cdn_carrier === 'http' && link.ech ? 'chunked' : 'stream'),
    DownPath: link.cdn_downlink || (!link.http_direct_return ? 'stream' : !link.http_direct_upload ? 'direct' :
      link.cdn_download_mode || (link.cdn_carrier === 'http' ? 'chunked' : 'stream')),
    PortRoll: !!link.ws_port_roll,
    Fec: !!link.fec,
    FecData: link.fec_data || 16,
    FecParity: link.fec_parity || 4,
    Desync: !!link.fake_desync,
    DesyncMode: link.fake_mode || 'ttl',
    WorkersA: wkClamp(link.a_workers, cfg.workers_max),
    WorkersB: wkClamp(link.b_workers, cfg.workers_max),

    cipher: link.cipher || 'auto',
    rawProto: textOf(link.raw_proto),
    rawPort: textOf(link.raw_port),
    rawSport: textOf(link.raw_sport),
    rawSprot: textOf(link.raw_sport_rotate),
    rawDports: textOf(link.raw_dports),
    bandLo: textOf(link.sport_lo),
    bandHi: textOf(link.sport_hi),
    portTries: textOf(link.port_tries),
    dsTtl: String(link.fake_ttl || 4),
    dsCount: String(link.fake_count || 2),
    splitPos: String(link.split_pos || 0),
    splitTtl: String(link.split_ttl || 0),
    wsHost: (link.edges || []).length ? '' : (link.cdn && link.cdn.host) || link.ws_host || '',
    echPublic: link.ech_public || '',
    edges: (link.edges || []).map((e) => ({ node: e.node, ips: e.ips || [] })),
    edgeRotate: link.edge_rotate ?? 600,
    wsEdge: link.edge_ip || '',
    wsPath: link.ws_path || '',
    echProxyId: link.ech_proxy_id || '',
    coverSni: link.cover_sni || '',
    port: textOf(link.port),
    portAuto: false,
    cdnOwner: link.cdn && !link.cdn.pool ? link.cdn.provider : '',
    poolCdn: !!(link.cdn && link.cdn.pool),
    cdnZone: link.cdn && !link.cdn.pool ? link.cdn.zone : '',
    cdnEdgeAuto: !link.cdn || !link.edge_ip || link.edge_ip === link.cdn.host,
    range: subnetBaseOf(cfg.subnet_bases, link),
    subnet: link.subnet || '',
    cdn: cdnInitial(cfg.enums, link),

    aNode: link.a_node,
    bNode: link.b_node,
    aIp: '',
    bIp: '',
    rot: {
      on: !!link.ip_rotate,
      secs: link.rotate_secs != null ? link.rotate_secs : 600,
      aSel: rotSel(link.a_ip_pool, link.a_ip),
      bSel: rotSel(link.b_ip_pool, link.b_ip),
    },
    pool: {
      pool: !!link.ws_pool,
      rotate: link.ws_rotate_secs != null ? link.ws_rotate_secs : 600,
      ip: (link.ws_edge_ips || []).slice(),
      sni: (link.ws_edge_snis || []).map((s) => s.host),
      ipCdn: { ...(link.ws_edge_ip_groups || {}) },
    },
  }
}

export function pickedIp(form, ips, selected, chosen, stored) {
  if (form.rot.on && ips.length > 1) {
    if (stored && selected[stored]) return stored
    return ips.find((ip) => selected[ip]) || seedIp(ips, chosen, stored) || ''
  }
  return endIp(ips, chosen, stored)
}

export function nodeCpus(nodes, id) {
  const node = (nodes || []).find((n) => n.id === id)
  return node ? num(node.cpus) : 0
}
