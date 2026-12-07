import { Fragment } from 'react'
import Icon from '../../components/Icon.jsx'
import CopyValue from '../../components/CopyValue.jsx'
import { CT_WARN_PCT, carrierFamily, carrierProfile, edgeCount, edgePool } from './carrier.js'
import { poolRotateItems } from './form/presets.js'
import { hostAddress } from '../../lib/subnet.js'
import { useUiConfig } from '../../state/UiConfigContext.jsx'
import { T, TF } from '../../i18n/fa.js'
import { num } from '../../lib/num.js'

const SERVER_HOST = 1
const CLIENT_HOST = 2
const compact = new Intl.NumberFormat('en', { notation: 'compact', maximumFractionDigits: 1 })

function capabilities(link) {
  const tags = []
  if (edgePool(link)) tags.push('pool')
  if (link.transport === 'ws' && link.ws_tls) tags.push('wss')
  if (link.sni_split) tags.push('SNI' + (link.sni_mode || 'split'))
  if (link.transport === 'ws' && (link.ech || link.self_ech || (link.edge_at || []).length)) tags.push('ECH')
  if (link.obfs) tags.push('obfs')
  if (link.cover) tags.push('TLS')
  if (link.gso) tags.push('GSO')
  if (link.fec) tags.push('FEC ' + link.fec_data + '+' + link.fec_parity)
  if (link.fake_desync) tags.push('desync')
  return tags
}

function ConntrackWarning({ link, ported }) {
  if (!rawPorted(link, ported) || !rawRotating(link) || link.conntrack_bypass) return null

  const ct = link.ct || {}
  const pct = num(ct.pct)
  if (!pct || pct < CT_WARN_PCT) return null

  const parts = TF('ctb_warn', { p: pct }).split('{n}')

  return (
    <div className="warncap no emwarn">
      <Icon name="warn" />
      <span>
        {parts[0]}
        <b className="mono iso">{String(ct.node || '')}</b>
        {parts[1]}
      </span>
    </div>
  )
}

function cell(label, value, wrap) {
  return { label, value, wrap }
}

function mono(value) {
  return <b className="mono">{value}</b>
}

function portCell(label, port) {
  return cell(label, mono(num(port) || '—'))
}

function TunnelIp({ subnet, host }) {
  const [ip, prefix] = hostAddress(subnet, host).split('/')
  return (
    <span className="iso">
      <CopyValue text={ip} />
      {prefix ? mono('/' + prefix) : null}
    </span>
  )
}

function rawPorted(link, ported) {
  return link.transport === 'raw' && (ported.includes(link.raw_profile) || ported.includes(link.raw_profile_down))
}

function rawRotating(link) {
  return !!num(link.raw_sport_rotate) || !!link.raw_sport_random
}

function sidePorts(link, rungTransports, ported, facadePorts, defaults) {
  const transport = link.transport
  if (transport === 'raw') {
    if (!rawPorted(link, ported)) return []
    const live = link.rot_live || {}
    const shell = link.raw_facade ? facadePorts[link.raw_profile] : 0
    const dst = num(live.dport) || shell || num(link.raw_port) || defaults.raw_port
    if (!rawRotating(link)) {
      const client = num(link.sport_live) || num(link.raw_sport) || defaults.raw_sport
      return [[portCell(T('port_src'), client), portCell(T('port_dst'), dst)]]
    }
    return [
      [portCell(T('port_src'), live.cli), portCell(T('port_dst'), dst)],
      [portCell(T('port_dst'), live.cli), portCell(T('port_src'), live.srv)],
    ]
  }
  const client = rungTransports.includes(transport) ? num(link.sport_live) : 0
  const server = num(link.port)
  if (!client && !server) return []
  return [[portCell(T('port_src'), client), portCell(T('port_dst'), server)]]
}

function capCells(link) {
  const tags = capabilities(link)
  if (!tags.length) return []
  return [
    cell(
      T('caps'),
      tags.map((tag) => (
        <span key={tag} className="tag obfs">
          {tag}
        </span>
      )),
      true
    ),
  ]
}

function rawCells(link, ported, defaults) {
  if (!rawPorted(link, ported)) return []
  const live = link.rot_live || {}
  const cells = []
  const dports = num(live.dports) || num(link.raw_dports)
  if (dports > 1) cells.push(cell(T('rot_dst'), <b>{TF('n_ports', { n: dports })}</b>))
  if (!rawRotating(link)) return cells

  const every = num(live.every) || num(link.raw_sport_rotate)
  const lo = num(live.lo) || num(link.sport_lo) || defaults.band[0]
  const hi = num(live.hi) || num(link.sport_hi) || defaults.band[1]
  const drawn = num(live.drawn)
  cells.push(cell(T('rot_src'), <b>{every ? TF('rot_every', { n: every }) : T('rot_on_fail')}</b>))
  cells.push(cell(T('rot_band'), <b className="mono iso">{lo + '–' + hi}</b>))
  if (drawn) cells.push(cell(T('rot_drawn'), <b>{TF('n_ports', { n: compact.format(drawn) })}</b>))
  return cells
}

function edgeRotation(link) {
  const secs = num(link.ws_pool ? link.ws_rotate_secs : link.edge_rotate)
  if (!secs) return T('rot_on_fail')
  const item = poolRotateItems().find((x) => x.v === secs)
  return item ? item.label : secs + 's'
}

function sharedCells(link, ported, defaults) {
  const profile = carrierProfile(link)
  const cipher = link.cipher !== 'none' ? (link.cipher === 'auto' ? 'aes-256-gcm' : link.cipher) : ''
  const cells = [
    ...(profile ? [cell(T('raw_prof'), <span className={'ctag c-' + carrierFamily(link)}>{profile}</span>)] : []),
    cell(
      T('enc_short'),
      cipher ? (
        <span className="encval" title={cipher}>
          {cipher.replace('-poly1305', '')}
        </span>
      ) : (
        <b>{T('no_cipher')}</b>
      )
    ),
    ...capCells(link),
    ...rawCells(link, ported, defaults),
  ]
  if (edgePool(link) || edgeCount(link) > 1) cells.push(cell(T('rot_edge'), <b>{edgeRotation(link)}</b>))
  return cells
}

function pairs(cells) {
  const rows = []
  for (let i = 0; i < cells.length; i += 2) rows.push([cells[i + 1] || null, cells[i]])
  return rows
}

function Cell({ c }) {
  return (
    <div className={'cgc' + (c && c.wrap ? ' wrap' : '')}>
      {c && c.label ? c.label + ': ' : null}
      {c ? c.value : null}
    </div>
  )
}

const pathLabel = { direct: 'مستقیم', stream: 'از CDN با اتصال ماندگار', chunked: 'از CDN به‌صورت تکه‌ای' }

export default function CoreMeta({ link }) {
  const { enums, defaults } = useUiConfig()
  const rungTransports = (enums && enums.tr_rung) || []
  const ported = (enums && enums.raw_ported) || []
  const facadePorts = (enums && enums.raw_facade) || {}
  const rows = [
    [
      cell(T('tun_ip'), <TunnelIp subnet={link.subnet} host={CLIENT_HOST} />),
      cell(T('tun_ip'), <TunnelIp subnet={link.subnet} host={SERVER_HOST} />),
    ],
    ...sidePorts(link, rungTransports, ported, facadePorts, defaults),
    ...(link.cdn_uplink ? [[cell('آپلود', <b>{pathLabel[link.cdn_uplink]}</b>), cell('دانلود', <b>{pathLabel[link.cdn_downlink]}</b>)]] :
      link.http_direct_return ? [[cell('ارسال', <b>{link.http_direct_upload ? 'مستقیم' : 'از طریق CDN'}</b>), cell('ارسال', <b>{link.http_direct_upload ? 'از طریق CDN' : 'مستقیم'}</b>)]] : []),
    ...pairs(sharedCells(link, ported, defaults)),
  ]

  return (
    <>
      <div className="enmeta cgrid">
        {rows.map(([client, server], i) => (
          <Fragment key={i}>
            <Cell c={client} />
            {i ? (
              <i />
            ) : (
              <span className="tnarrow earrow">
                <Icon name="arrows" />
              </span>
            )}
            <Cell c={server} />
          </Fragment>
        ))}
      </div>
      <ConntrackWarning link={link} ported={ported} />
    </>
  )
}
