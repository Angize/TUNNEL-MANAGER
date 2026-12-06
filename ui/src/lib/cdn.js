import { T, TF } from '../i18n/fa.js'

export const CDN_PROVIDERS = ['cf', 'ar']

const LABEL_RE = /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/

const CF_PLAN = { free: 'Free', pro: 'Pro', business: 'Business', enterprise: 'Enterprise' }

export function providerName(provider) {
  return T('cdn_p_' + provider)
}

export function labelError(label) {
  if (!label) return T('cdn_label_need')
  if (label.includes('.')) return T('cdn_label_dot')
  if (!LABEL_RE.test(label)) return T('cdn_label_bad')
  return ''
}

export function labelOf(host, zone) {
  const tail = '.' + (zone || '')
  return host && zone && host.endsWith(tail) ? host.slice(0, -tail.length) : ''
}

function planWord(provider, plan) {
  if (provider === 'cf') return CF_PLAN[plan] || String(plan || '')
  return plan == null || plan === '' ? '' : TF('cdn_ar_level', { n: plan })
}

function zoneState(zone) {
  const why = zone.why || ''
  if (zone.ok && !why) return T('cdn_zone_on')
  const key = 'cdn_zone_' + why
  return T(key) === key ? why : T(key)
}

export function zoneKey(provider, zone) {
  return provider + ':' + zone
}

export function splitZoneKey(key) {
  const at = key.indexOf(':')
  return { provider: key.slice(0, at), zone: key.slice(at + 1) }
}

export function zoneItems(zonesBy, echOn) {
  const out = []
  for (const provider of CDN_PROVIDERS) {
    for (const z of zonesBy[provider] || []) {
      const blocked = echOn && provider !== 'cf'
      out.push({
        v: zoneKey(provider, z.name),
        label: z.name,
        sub: [providerName(provider), planWord(provider, z.plan), blocked ? T('cdn_zone_no_ech') : zoneState(z)]
          .filter(Boolean)
          .join(' · '),
      })
    }
  }
  return out
}

export function cdnSingle(form) {
  return !!form && form.Tr === 'ws' && !form.pool.pool && !!form.cdnOwner
}

export function cdnAuto(form) {
  return cdnSingle(form) || (!!form && form.Tr === 'ws' && !!form.pool.pool && !!form.poolCdn)
}

export function cfHosts(form, owners) {
  if (form.Tr !== 'ws') return {}
  if (!form.pool.pool) return form.cdnOwner === 'cf' ? { [form.cdnZone]: [form.wsHost] } : {}
  const out = {}
  for (const h of form.pool.sni) {
    const o = owners[h]
    if (o && o.provider === 'cf') (out[o.zone] = out[o.zone] || []).push(h)
  }
  return out
}

export function cfWantsRule(port, flexible) {
  return !(flexible && Number(port) === 80)
}

export function hasCdnKey(keys) {
  return CDN_PROVIDERS.some((p) => keys && keys[p] && keys[p].set)
}

export function edgeFits(edge, tls, ports) {
  const port = edgePort(edge)
  return !port || (tls ? ports.tls : ports.plain).includes(port)
}

export function tlsEdges(edges, ports) {
  return (edges || []).filter((e) => edgeFits(e, true, ports)).map((e) => (edgePort(e) ? e : e + ':443'))
}

export const IPV4 = /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/

export function isIpv4(host) {
  return IPV4.test(host)
}

export function edgeError(value, ports) {
  const at = value.lastIndexOf(':')
  const host = at >= 0 ? value.slice(0, at) : value
  const port = at >= 0 ? value.slice(at + 1) : ''
  if (!isIpv4(host)) return T('edge_bad_ip')
  if (at >= 0 && !(/^\d+$/.test(port) && ports.tls.concat(ports.plain).includes(+port)))
    return TF('edge_bad_port', { tls: ports.tls.join('، '), plain: ports.plain.join('، ') })
  return ''
}

export function edgePort(edge) {
  const colon = edge.lastIndexOf(':')
  const port = colon >= 0 ? edge.slice(colon + 1) : ''
  return /^\d+$/.test(port) ? +port : 0
}

export function edgePortLabel(edge) {
  const port = edgePort(edge)
  return port ? TF('edges_port', { p: port }) : T('edges_port_any')
}
