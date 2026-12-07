import { T } from '../../../i18n/fa.js'
import { cdnSingle, labelOf } from '../../../lib/cdn.js'
import {
  bandOn,
  sharedCdnOrigin,
  cdnShapeApplies,
  cdnShapeOn,
  desyncOk,
  directReturnAvailable,
  dportsOn,
  dsTtlUsed,
  facadeOn,
  fecDatagram,
  portTriesOn,
  protoVisOn,
  rawPorted,
  sprotLive,
  wkCarrier,
} from './gates.js'
import { CDN_FIELD_NAMES, cdnShape } from './presets.js'
import { ptypeErr, ptypeInt } from './ptype.js'
import { RAW_PROTO_BARE } from '../carrier.js'
import {
  bandErr,
  cdnShapeErr,
  cdnShapeValue,
  intOf,
  limitErr,
  poolCaps,
  singleCfEdgeError,
  portErr,
  portTriesRangeErr,
  rawProtoErr,
  sportErr,
  sprotErr,
  sprotOf,
} from './validate.js'

function poolCollect(form, owners, body) {
  const pool = form.pool
  if (!pool.ip.length) return T('pool_need_ip')
  if (!pool.sni.length) return T('pool_need_clean')
  if (pool.ip.length < 2 && pool.sni.length < 2) return T('pool_need_axis')
  const caps = poolCaps(form, owners)
  if (caps.length) return caps[0].text
  body.ws_pool = true
  body.ws_tls = true
  body.ws_edge_ips = pool.ip
  body.ws_edge_ip_groups = pool.ipCdn
  body.ws_edge_snis = pool.sni
  body.ws_rotate_secs = pool.rotate
  return ''
}

function shapeCollect(form, enums, body) {
  body.cdn_carrier = form.Cdn
  body.cdn_uplink = directReturnAvailable(form) ? form.UpPath : 'stream'
  body.cdn_downlink = directReturnAvailable(form) ? form.DownPath : 'stream'
  if (sharedCdnOrigin(form) && form.cipher === 'none') return 'برای این مسیر، رمزنگاری تونل را فعال کنید.'
  if (!cdnShapeOn(form)) return ''
  const shapeError = cdnShapeErr(form, enums)
  if (shapeError) return shapeError
  const shape = cdnShape(enums)
  for (const name of CDN_FIELD_NAMES) {
    const field = shape[name]
    if (cdnShapeApplies(field, form.Cdn, enums)) {
      body[field.k] = cdnShapeValue(form, name, enums)
    }
  }
  return ''
}

function selfEchCollect(form, enums, body) {
  const inner = form.wsHost.trim()
  const decoy = form.echPublic.trim()
  if (!inner) return T('selfech_need_inner')
  if (!decoy) return T('selfech_need_public')
  if (inner.toLowerCase() === decoy.toLowerCase()) return T('selfech_decoy_eq')
  body.ech = false
  body.ws_pool = false
  body.ws_tls = true
  body.ws_host = inner
  body.ech_public = decoy
  body.edge_ip = ''
  return shapeCollect(form, enums, body)
}

export function edgeValidate(form) {
  if (!form.EdgeOn) return ''
  if (!form.edges.length || form.edges.some((e) => !e.node)) return T('pedge_need_pick')
  if (form.edges.some((e) => e.node === form.aNode || e.node === form.bNode)) return T('pedge_is_end')
  return ''
}

function edgeWsCollect(form, enums, body) {
  body.ech = false
  body.ws_pool = false
  body.self_ech = false
  body.ws_tls = true
  body.edge_ip = ''
  return shapeCollect(form, enums, body)
}

function rotPicked(ips, selected) {
  if (!ips.length) return Object.keys(selected).filter((ip) => selected[ip])
  return ips.filter((ip) => selected[ip])
}

export function rotCollect(form, aIps, bIps) {
  if (!form.rot.on) return null
  const a = rotPicked(aIps, form.rot.aSel)
  const b = rotPicked(bIps, form.rot.bSel)
  return { a_ip_pool: a, b_ip_pool: b, rotate_secs: form.rot.secs }
}

export function rotValidate(form, aIps, bIps) {
  if (!form.rot.on) return ''
  if (rotPicked(aIps, form.rot.aSel).length < 2 && rotPicked(bIps, form.rot.bSel).length < 2) {
    return T('rot_min2')
  }
  return ''
}

export function collectCarrier(form, cfg, owners, body) {
  const enums = cfg.enums
  const limits = cfg.limits

  body.edges = form.EdgeOn ? form.edges : []
  if (form.EdgeOn) body.edge_rotate = form.edgeRotate

  if (form.Tr === 'raw') {
    for (const side of ['a', 'b']) {
      body[side + '_raw_down_ip'] = form.rot.on || form.EdgeOn ? '' : form[side + 'DownIp']
    }
    body.raw_profile = form.RawProfile
    body.raw_profile_down = form.RawProfileDown !== form.RawProfile ? form.RawProfileDown : ''
    const upGre = form.RawProfile === 'gre'
    const dnGre = form.RawProfileDown === 'gre'
    const ptypeError = (upGre && ptypeErr(form.GrePtype)) || (dnGre && ptypeErr(form.GrePtypeDown))
    if (ptypeError) return ptypeError
    body.raw_gre_ptype = upGre ? ptypeInt(form.GrePtype) : 0
    body.raw_gre_ptype_down = dnGre ? ptypeInt(form.GrePtypeDown) : 0
    if (protoVisOn(form)) {
      const protoError = rawProtoErr(form.rawProto, enums)
      if (protoError) return protoError
      body.raw_proto = intOf(form.rawProto) || RAW_PROTO_BARE
    }
    const sprotError = sprotErr(form, enums, limits)
    if (sprotError) return sprotError
    body.raw_facade = facadeOn(form, enums)
    body.raw_sport_rotate = sprotLive(form, enums) ? sprotOf(form) : 0
    body.raw_dports = sprotLive(form, enums) && dportsOn(form, enums) ? intOf(form.rawDports) : 0
    body.conntrack_bypass = rawPorted(form, enums) && !!form.Ctb
    if (rawPorted(form, enums)) {
      const dportError = body.raw_facade ? '' : portErr(form.rawPort, limits)
      if (dportError) return dportError
      body.raw_port = body.raw_facade ? 0 : intOf(form.rawPort)
      if (body.raw_sport_rotate) {
        body.raw_sport_random = false
        body.raw_sport = 0
      } else {
        const sportError = sportErr(form.rawSport, limits)
        if (sportError) return sportError
        body.raw_sport_random = !!form.SportRandom
        body.raw_sport = form.SportRandom ? 0 : intOf(form.rawSport)
      }
    }
  }

  if (bandOn(form, enums)) {
    const bandError = bandErr(form, limits)
    if (bandError) return bandError
    body.sport_lo = intOf(form.bandLo)
    body.sport_hi = intOf(form.bandHi)
  }

  if (portTriesOn(form, enums)) {
    const triesError = portTriesRangeErr(form, limits)
    if (triesError) return triesError
    body.port_tries = intOf(form.portTries)
  }

  if (fecDatagram(form)) {
    body.fec = !!form.Fec
    if (body.fec) {
      body.fec_data = form.FecData
      body.fec_parity = form.FecParity
    }
  }

  if (wkCarrier(form)) {
    body.a_workers = form.WorkersA
    body.b_workers = form.WorkersB
  }

  if (desyncOk(form)) {
    body.fake_desync = form.Desync
    if (form.Desync) {
      if (dsTtlUsed(form)) {
        const ttlError = limitErr(form, 'dsTtl', limits)
        if (ttlError) return ttlError
        body.fake_ttl = intOf(form.dsTtl) || 4
      }
      const countError = limitErr(form, 'dsCount', limits)
      if (countError) return countError
      body.fake_count = intOf(form.dsCount) || 2
      body.fake_mode = form.DesyncMode
      if (body.fake_mode === 'both' && body.fake_count < 2) return T('ds_both_needs2')
    }
  }

  if (form.Tr === 'ws') {
    body.ws_path = form.wsPath.trim()
    body.ws_port_roll = form.PortRoll
    if (form.EdgeOn) return edgeWsCollect(form, enums, body)
    body.self_ech = form.SelfEch
    if (form.SelfEch) {
      const selfError = selfEchCollect(form, enums, body)
      if (selfError) return selfError
      return ''
    }
    body.ws_tls = form.WsTls
    body.ech = form.Ech
    body.ech_proxy = form.Ech && form.EchProxy
    if (form.Ech && form.EchProxy) body.ech_proxy_id = form.echProxyId
    body.sni_split = form.SniSplit
    if (form.SniSplit) {
      const posError = limitErr(form, 'splitPos', limits)
      if (posError) return posError
      body.split_pos = intOf(form.splitPos)
      body.sni_mode = form.SniMode
      if (form.SniMode === 'disorder') {
        const ttlError = limitErr(form, 'splitTtl', limits)
        if (ttlError) return ttlError
        body.split_ttl = intOf(form.splitTtl)
      }
      if (form.Ech && !body.split_pos) return T('sni_ech_need_pos')
    }
    const shapeError = shapeCollect(form, enums, body)
    if (shapeError) return shapeError
    if (form.pool.pool) {
      const poolError = poolCollect(form, owners, body)
      if (poolError) return poolError
    } else if (cdnSingle(form)) {
      body.ws_pool = false
      body.ws_host = ''
      body.edge_ip = form.cdnEdgeAuto ? '' : form.wsEdge.trim()
      if (form.Cdn === 'grpc' && !form.WsTls) return T('cdn_need_wss')
    } else {
      body.ws_pool = false
      body.ws_host = form.wsHost.trim()
      body.edge_ip = form.wsEdge.trim()
      const needsEdge = form.WsTls && (body.cdn_uplink !== 'direct' || body.cdn_downlink !== 'direct')
      if (needsEdge && !body.ws_host) return T('wss_need_host')
      if (needsEdge && !body.edge_ip) return T('wss_need_edge')
      if (form.Cdn === 'grpc' && !form.WsTls) return T('cdn_need_wss')
    }
  }

  return ''
}

export function cdnCollect(form, link, body) {
  if (!cdnSingle(form)) {
    if (link && link.cdn) body.cdn = null
    return ''
  }
  if (form.Ech && form.cdnOwner !== 'cf') return T('cdn_ech_cf_only')
  const portError = singleCfEdgeError(form)
  if (portError) return portError
  if (link && link.cdn && link.cdn.host === form.wsHost) return ''
  body.cdn = { provider: form.cdnOwner, zone: form.cdnZone, label: labelOf(form.wsHost, form.cdnZone) }
  return ''
}
