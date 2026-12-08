import { useState } from 'react'
import AccordionCard from '../../components/AccordionCard.jsx'
import ActBtn from '../../components/ActBtn.jsx'
import CardResult from '../../components/CardResult.jsx'
import CopyValue from '../../components/CopyValue.jsx'
import Icon from '../../components/Icon.jsx'
import { useDiagnostic } from '../../state/Operations.jsx'
import { apiPost } from '../../lib/api.js'
import { confirmBox } from '../../lib/dialog.js'
import { postError } from '../../lib/errors.js'
import { openCard } from '../../lib/openCards.js'
import { T } from '../../i18n/fa.js'
import speedResult from '../../lib/speedResult.js'
import { hostAddress } from '../../lib/subnet.js'
import { toast } from '../../lib/toast.js'
import { useActionBusy } from '../../lib/useBusy.js'
import { TunnelEndContent } from '../tunnels/TunnelEndpoints.jsx'
import TunnelTraffic from '../tunnels/TunnelTraffic.jsx'
import { at, carrier, laneHeading, other, pathIP } from './path.js'
import { nodeState, routeProgress, RouteProgress } from './RouteProgress.jsx'
import './directional.css'

function RouteHop({ hop, data, stateFor, details, children }) {
  const { path, from, to } = hop
  const profile = path && carrier(path, from)
  const family = profile?.split(' ')[0].toLowerCase()
  function end(node, role) {
    const state = stateFor(node)
    return <div className="route-end" title={state.title}>
      <div className="route-role"><i className={'sdot ' + state.kind} />{role}</div>
      <TunnelEndContent name={at(data, node) || '—'} address={path && pathIP(path, node)} />
    </div>
  }

  return <li className="route-hop">
    <div className="route-leg-head">
      {children}
      {path ? <bdi className="route-member">{path.name}</bdi> : <span className="flderr">تونل عضو حذف شده است</span>}
      {profile && <bdi className={'ctag ' + family + ' c-' + family}>{profile}</bdi>}
    </div>
    <div className="route-ends" dir="rtl">
      {end(from, 'فرستنده')}
      {end(to, 'گیرنده')}
    </div>
    {details && path && <div className="route-leg-meta">
      <span>شبکهٔ تونل عضو <CopyValue text={path.subnet} /></span>
      {path.edge && <span>آی‌پی لبه <CopyValue text={path.edge} /></span>}
    </div>}
  </li>
}

function RouteLane({ lane, data, stateFor, details }) {
  const { label, icon, hops } = lane
  const heading = <h4><Icon name={icon} />{label}</h4>
  const relayed = hops.length > 1
  return <section className={'tnnode route-leg ' + icon} aria-label={label}>
    {relayed && heading}
    <ol className="route-hops" role="list">
      {hops.map((hop, index) => <RouteHop key={hop.id} hop={hop} data={data} stateFor={stateFor} details={details}>
        {relayed ? <span className="route-stage">{index === 0 ? '۱. ارسال به نود رابط' : '۲. ارسال از رابط به مقصد'}</span> : heading}
      </RouteHop>)}
    </ol>
  </section>
}

function trafficViewedFromPeer(ingress) {
  return ingress && {
    rx_bps: ingress.tx_bps,
    tx_bps: ingress.rx_bps,
    rx_total: ingress.tx_total,
    tx_total: ingress.rx_total,
  }
}

function speedViewedFromPeer({ secs, up_mbit, down_mbit, up_streams, down_streams }) {
  return speedResult({
    secs,
    down_mbit: up_mbit,
    up_mbit: down_mbit,
    down_streams: up_streams,
    up_streams: down_streams,
  }, 'سرعت مسیر', 'سرعت هر جهت بر اساس حجم دریافتی در مقصد همان جهت است.')
}

function pingResult({ received, sent, rtt_ms }) {
  const ok = received > 0
  const head = ok && received < sent ? 'اتصال برقرار با پاسخ ناقص' : T(ok ? 'conn_ok' : 'conn_bad')
  const loss = 'بی‌پاسخ ' + Math.round(100 * (sent - received) / sent) + '٪'
  return {
    cls: ok ? 'ok' : 'err',
    lines: {
      ok, head,
      a: received + ' پاسخ از ' + sent + ' تلاش',
      b: ok && rtt_ms != null ? loss + ' · کمترین تأخیر ' + rtt_ms + ' میلی‌ثانیه' : loss,
    },
  }
}

const requestLabels = {
  enable: 'ارسال درخواست روشن کردن مسیر',
  disable: 'ارسال درخواست توقف مسیر',
  rebuild: 'ارسال درخواست بازسازی مسیر',
}

const confirmAction = {
  reset: ['شمارنده‌های مصرف این مسیر صفر شوند؟', 'صفر کردن مصرف'],
  rebuild: ['مسیر بازسازی شود؟ اتصال هنگام بازسازی موقتاً قطع می‌شود.', 'بازسازی مسیر'],
}

export default function RouteCard({ row, data, byId, stale, onEdit, onRemove, onRefresh }) {
  const [busy, withBusy] = useActionBusy()
  const [details, setDetails] = useState(false)
  const [result, setResult] = useState(null)
  const [submitting, setSubmitting] = useState('')
  const [up, down, via] = [row.up, row.down, row.via].map(id => byId.get(id))
  const exit = other(up, row.ingress), relay = other(down, row.ingress)
  const stateFor = node => nodeState(row.steps.find(s => s.node === node), row.paused, stale)
  const progress = routeProgress(row, data)
  const failed = progress.tone === 'fail'
  const complete = !stale && progress.tone === 'done'
  const testable = complete && !row.paused
  const status = stale ? 'بدون گزارش' : failed ? 'خطا' : !complete ? 'در انتظار' : row.paused ? 'خاموش' : 'اعمال شده'
  const toggle = row.paused ? 'enable' : 'disable'
  const toggleLabel = row.paused ? 'روشن کردن مسیر' : 'توقف مسیر'
  const diagnostic = useDiagnostic('directional', row.id, row.revision)
  const last = diagnostic.row
  let saved = null
  if (last) {
    if (last.state === 'wait' || last.state === 'run') saved = { text: last.action === 'speed' ? 'در حال اندازه‌گیری سرعت مسیر…' : 'در حال بررسی اتصال از نود ورودی…' }
    else if (last.result && ('received' in last.result || 'secs' in last.result)) {
      saved = { ...(last.action === 'speed' ? speedViewedFromPeer(last.result) : pingResult(last.result)), time: last.time * 1000 }
    } else saved = { cls: 'err', text: last.detail }
  }
  const message = result?.revision === row.revision ? result.message : saved
  const ingressName = at(data, row.ingress)
  const lanes = [
    { ...laneHeading(ingressName, false), hops: [{ id: row.up, path: up, from: row.ingress, to: exit }] },
    { ...laneHeading(ingressName, true), hops: [
      ...(row.via ? [{ id: row.via, path: via, from: exit, to: relay }] : []),
      { id: row.down, path: down, from: relay, to: row.ingress },
    ] },
  ]

  async function run(action) {
    if (action === 'delete') { await onRemove(); return }
    if (confirmAction[action] && !await confirmBox(...confirmAction[action])) return
    const test = action === 'check' || action === 'speed'
    const show = message => setResult({ revision: row.revision, message })
    if (test) {
      setResult(null)
      await diagnostic.start(action === 'check' ? 'ping' : 'speed')
      return
    }
    const request = requestLabels[action]
    if (request) {
      openCard('dir-' + row.id)
      setSubmitting(request)
    }
    try {
      const response = await apiPost('directional-action', { id: row.id, revision: row.revision, action })
      if (!response.ok || !response.d.ok) {
        const text = postError(response)
        if (action === toggle) toast(text, 'err')
        else show({ cls: 'err', text })
        return
      }
      await onRefresh()
    } finally {
      if (request) setSubmitting('')
    }
  }
  const act = (key, title, icon, cls, disabled = false) => <ActBtn title={title} icon={icon} cls={cls}
    busy={busy === key} locked={!!busy || disabled || (last?.state === 'wait' || last?.state === 'run') && (key === 'check' || key === 'speed')} onClick={() => withBusy(key, () => run(key))} />
  const entry = stateFor(row.ingress)
  const head = <div className="hmain"><div className="hrow1">
    <bdi className="hname" title={row.name}>{row.name}</bdi>
    <span className={'ctag route-status' + (stale ? '' : failed ? ' bad' : testable ? ' ok' : '')}>{status}</span>
    <span className="hpeers"><span className={'sdot ' + entry.kind} title={entry.title} />ورودی <bdi className="pn" title={ingressName}>{ingressName}</bdi></span>
  </div></div>
  const control = <button type="button" className={'tsw' + (row.paused ? '' : ' on') + (busy === toggle ? ' busy' : '')}
    role="switch" aria-checked={!row.paused} aria-busy={busy === toggle} aria-label={toggleLabel} title={toggleLabel}
    disabled={!!busy} onClick={() => withBusy(toggle, () => run(toggle))} />

  return <AccordionCard id={'dir-' + row.id} className={'acc direction-record' + (row.paused ? ' off' : '') + (submitting || (!stale && progress.tone === 'run') ? ' acting' : '')} headerControl={control} head={head}>
    <div className="route-legs">
      {lanes.map(lane => <RouteLane key={lane.icon} lane={lane} data={data} stateFor={stateFor} details={details} />)}
    </div>
    <dl className="route-meta">
      <div><dt>آی‌پی داخلی <bdi>{ingressName}</bdi></dt><dd><CopyValue text={hostAddress(row.subnet, 1).split('/')[0]} /></dd></div>
      <div><dt>آی‌پی داخلی <bdi>{at(data, exit) || 'نود خروجی'}</bdi></dt><dd><CopyValue text={hostAddress(row.subnet, 2).split('/')[0]} /></dd></div>
      {details && <>
        <div><dt>شبکهٔ داخلی مسیر</dt><dd><CopyValue text={row.subnet} /></dd></div>
        <div><dt>اندازهٔ بسته</dt><dd>{row.mtu} بایت</dd></div>
      </>}
    </dl>
    <TunnelTraffic flat value={trafficViewedFromPeer(row.traffic)} live={!stale && row.traffic?.rx_bps != null}
      label="ترافیک مسیر" unavailable="نرخ لحظه‌ای در دسترس نیست" />
    <RouteProgress key={row.revision} progress={progress} stale={stale} details={details} submitting={submitting} />
    <div className="nact iconly">
      {act('check', 'تست اتصال (پینگ)', 'probe', 'ok', !testable)}
      {act('speed', 'تست سرعت مسیر', 'gauge', 'info', !testable)}
      <ActBtn title="جزئیات مسیر" icon="list" cls="info" expanded={details} onClick={() => setDetails(v => !v)} />
      {act('reset', 'صفر کردن مصرف', 'reset', 'reset', !row.traffic)}
      <ActBtn title="ویرایش" icon="pen" cls="warn" locked={!!busy} onClick={onEdit} />
      {act('rebuild', 'بازسازی مسیر', 'rebuild', '', row.paused || !!row.error)}
      {act('delete', 'حذف', 'trash', 'danger')}
    </div>
    <CardResult message={message} />
  </AccordionCard>
}
