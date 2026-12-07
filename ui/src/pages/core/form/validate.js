import { T, TF } from '../../../i18n/fa.js'
import { latinDigits } from '../../../lib/num.js'
import { edgePort, isIpv4, providerName } from '../../../lib/cdn.js'
import { POOL_MAX, SPROT_DEFAULT, cdnLabel, cdnShape } from './presets.js'
import { sharedCdnOrigin, cdnShapeApplies, cdnShapeOn, dportsOn, sprotLive } from './gates.js'

function blank(text) {
  return latinDigits(text).trim() === ''
}

export function intOf(text) {
  const s = latinDigits(text).trim()
  if (!s) return 0
  return /^\d+$/.test(s) ? Number(s) : NaN
}

function inRange(n, range) {
  return n >= range[0] && n <= range[1]
}

function outside(text, range) {
  return !blank(text) && !inRange(intOf(text), range)
}

const LIMITED = {
  splitPos: ['split_pos', 'cf_f_split_pos'],
  splitTtl: ['split_ttl', 'cf_f_split_ttl'],
  dsTtl: ['fake_ttl', 'ds_ttl_lbl'],
  dsCount: ['fake_count', 'ds_count_lbl'],
}

export function limitErr(form, key, limits) {
  const [limit, name] = LIMITED[key]
  const range = limits[limit]
  return outside(form[key], range)
    ? TF('cf_range_bad', { f: T(name), lo: range[0], hi: range[1] })
    : ''
}

function rawProtoOwner(value, enums) {
  const map = enums.raw_protos
  for (const key of Object.keys(map)) if (map[key] === value) return key
  return ''
}

export function rawProtoErr(text, enums) {
  if (blank(text)) return ''
  const n = intOf(text)
  if (!(n >= 1 && n <= 255)) return T('raw_proto_bad')
  const owner = rawProtoOwner(n, enums)
  return owner ? TF('raw_proto_owned', { n, p: owner }) : ''
}

export function portErr(text, limits) {
  return outside(text, limits.port) ? T('raw_port_bad') : ''
}

export function sportErr(text, limits) {
  return outside(text, limits.port) ? T('raw_sport_bad') : ''
}

export function sprotOf(form) {
  return blank(form.rawSprot) ? SPROT_DEFAULT : intOf(form.rawSprot)
}

export function sprotErr(form, enums, limits) {
  if (!sprotLive(form, enums)) return ''
  const every = limits.raw_sport_rotate
  if (!inRange(sprotOf(form), every)) return TF('raw_sprot_bad', { lo: every[0], hi: every[1] })
  if (!dportsOn(form, enums)) return ''
  const dports = intOf(form.rawDports)
  const spread = limits.raw_dports
  return dports === 0 || inRange(dports, spread) ? '' : TF('raw_dports_bad', { lo: spread[0], hi: spread[1] })
}

export function bandErr(form, limits) {
  const lo = intOf(form.bandLo)
  const hi = intOf(form.bandHi)
  if (lo === 0 && hi === 0) return ''
  const band = [limits.band_min_lo, limits.port[1]]
  if (!inRange(lo, band) || !inRange(hi, band) || hi < lo) {
    return TF('band_bad', { n: limits.band_min_lo })
  }
  if (hi - lo + 1 < limits.band_min_span) {
    return TF('band_narrow', { n: limits.band_min_span })
  }
  return ''
}

export function portTriesRangeErr(form, limits) {
  const range = limits.port_tries
  return outside(form.portTries, range)
    ? TF('cf_range_bad', { f: T('porttries_lbl'), lo: range[0], hi: range[1] })
    : ''
}

export function cdnShapeValue(form, name, enums) {
  const raw = form.cdn[name]
  return blank(raw) ? cdnShape(enums)[name].d : intOf(raw)
}

export function cdnShapeErr(form, enums) {
  if (!cdnShapeOn(form)) return ''
  const shape = cdnShape(enums)
  for (const name of Object.keys(shape)) {
    const field = shape[name]
    if (!cdnShapeApplies(field, form.Cdn, enums)) continue
    const value = cdnShapeValue(form, name, enums)
    if (isNaN(value) || value < field.lo || value > field.hi) {
      return TF('cf_range_bad', { f: cdnLabel(name), lo: field.lo, hi: field.hi })
    }
  }
  return ''
}

export const DOMAIN = /^(?=.{1,253}$)([A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?\.)+([A-Za-z]{2,}|xn--[A-Za-z0-9-]*[A-Za-z0-9])$/

export function poolValid(kind, value, enums) {
  if (kind !== 'ip') return DOMAIN.test(value)
  let host = value
  const colon = value.lastIndexOf(':')
  if (colon >= 0) {
    host = value.slice(0, colon)
    const port = value.slice(colon + 1)
    const allowed = enums.edge_ports.tls
    if (!(/^\d+$/.test(port) && allowed.includes(+port))) return false
  }
  return isIpv4(host)
}

export function poolOwners(pool, owners) {
  const owned = pool.sni.map((h) => (owners || {})[h]).filter(Boolean)
  const provs = [...new Set(owned.map((r) => r.provider))]
  const mixed = provs.length > 1
  const groupOf = (ip) => (mixed ? pool.ipCdn[ip] || owned[0].provider : '')
  return { owned, provs, mixed, groupOf }
}

export function cfEdgePortError(form, pool = false) {
  if (form.Cdn === 'grpc') return T('cdn_grpc_443')
  if (sharedCdnOrigin(form)) return ''
  return T(pool ? 'cdn_pool_443' : 'cdn_cf_443')
}

export function singleCfEdgeError(form) {
  if (form.cdnOwner !== 'cf' || !form.WsTls || form.cdnEdgeAuto) return ''
  const port = edgePort(form.wsEdge.trim())
  return port && port !== 443 ? cfEdgePortError(form) : ''
}

export function poolCaps(form, owners) {
  const pool = form.pool
  const { provs, mixed, groupOf } = poolOwners(pool, owners)
  const caps = []
  if (mixed) {
    for (const p of provs) {
      if (pool.ip.some((ip) => groupOf(ip) === p)) continue
      caps.push({ text: TF('pool_group_no_ip', { p: providerName(p) }) })
    }
    const manual = pool.sni.find((h) => !(owners || {})[h])
    if (manual) caps.push({ text: TF('pool_mixed_manual', { h: manual }) })
  }
  const off443 = pool.ip.some((v) => (!mixed || groupOf(v) === 'cf') && edgePort(v) !== 443)
  const portError = provs.includes('cf') && off443 && cfEdgePortError(form, true)
  if (portError) caps.push({ text: portError, tone: 'gold' })
  if (form.Ech && provs.includes('ar')) caps.push({ text: T('cdn_pool_ech_ar') })
  if (pool.ip.length > POOL_MAX || pool.sni.length > POOL_MAX) {
    caps.push({ text: TF('pool_too_big', { n: POOL_MAX }) })
  }
  return caps
}
