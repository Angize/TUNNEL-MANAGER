import { useState } from 'react'
import AccordionCard from '../../components/AccordionCard.jsx'
import ActBtn from '../../components/ActBtn.jsx'
import CopyValue from '../../components/CopyValue.jsx'
import Icon from '../../components/Icon.jsx'
import { apiPost } from '../../lib/api.js'
import { confirmBox } from '../../lib/dialog.js'
import { postError } from '../../lib/errors.js'
import { fmtClock } from '../../lib/num.js'
import { hostAddress } from '../../lib/subnet.js'
import { toast } from '../../lib/toast.js'
import { useActionBusy } from '../../lib/useBusy.js'
import { TunnelEndContent } from '../tunnels/TunnelEndpoints.jsx'
import TunnelTraffic from '../tunnels/TunnelTraffic.jsx'
import { at, carrier, other, pathIP } from './path.js'
import { nodeState, RouteProgress, PingResult } from './RouteProgress.jsx'
import './directional.css'

function RouteLane({ lane, data, stateFor, details }) {
  const { label, icon, path, from, to } = lane
  const profile = path && carrier(path, from)
  const family = profile?.split(' ')[0].toLowerCase()
  function end(node, role) {
    const state = stateFor(node)
    return <div className="route-end" title={state.title}>
      <div className="route-role"><i className={'sdot ' + state.kind} />{role}</div>
      <TunnelEndContent name={at(data, node) || '—'} address={path && pathIP(path, node)} />
    </div>
  }

  return <section className={'tnnode route-leg ' + lane.key} aria-label={label}>
    <div className="route-leg-head">
      <h4><Icon name={icon} />{label}</h4>
      {path ? <bdi className="route-member">{path.name}</bdi> : <span className="flderr">تونل عضو حذف شده است</span>}
      {profile && <bdi className={'ctag ' + family + ' c-' + family}>{profile}</bdi>}
    </div>
    <div className="route-ends" dir="rtl">
      {end(from, 'مبدأ')}
      <span className="tnarrow" aria-hidden="true"><Icon name="forward" /></span>
      {end(to, 'مقصد')}
    </div>
    {details && path && <div className="route-leg-meta">
      <span>شبکهٔ تونل عضو <CopyValue text={path.subnet} /></span>
      {path.edge && <span>آی‌پی لبه <CopyValue text={path.edge} /></span>}
    </div>}
  </section>
}

const confirmAction = {
  reset: ['شمارنده‌های مصرف این مسیر صفر شوند؟', 'صفر کردن مصرف'],
  rebuild: ['مسیر بازسازی شود؟ اتصال هنگام بازسازی موقتاً قطع می‌شود.', 'بازسازی مسیر'],
  disable: ['مسیر جهت‌دار متوقف شود؟', 'توقف مسیر'],
}

export default function RouteCard({ row, data, byId, stale, onEdit, onRemove, onRefresh }) {
  const [busy, withBusy] = useActionBusy()
  const [details, setDetails] = useState(false)
  const [results, setResults] = useState({})
  const [up, down, via] = [row.up, row.down, row.via].map(id => byId.get(id))
  const exit = other(up, row.ingress), relay = other(down, row.ingress)
  const stateFor = node => nodeState(row.steps.find(s => s.node === node), row.paused, stale)
  const failed = !!row.error || row.steps.some(s => nodeState(s, row.paused, false).kind === 'bad')
  const complete = !stale && !failed && row.steps.length > 0 && row.steps.every(s => s.state === 'applied')
  const testable = complete && !row.paused
  const status = stale ? 'بدون گزارش' : failed ? 'خطا' : !complete ? 'در انتظار' : row.paused ? 'خاموش' : 'اعمال شده'
  const toggle = row.paused ? 'enable' : 'disable'
  const toggleLabel = row.paused ? 'روشن کردن مسیر' : 'توقف مسیر'
  const { ping, speed, error } = results.revision === row.revision ? results : {}
  const lanes = [
    { key: 'up', label: 'آپلود از ورودی', icon: 'upload', path: up, from: row.ingress, to: exit },
    ...(row.via ? [{ key: 'via', label: 'تونل رابط برگشت', icon: 'route', path: via, from: exit, to: relay }] : []),
    { key: 'down', label: 'دانلود به ورودی', icon: 'download', path: down, from: relay, to: row.ingress },
  ]

  async function run(action) {
    if (action === 'delete') { await onRemove(); return }
    if (confirmAction[action] && !await confirmBox(...confirmAction[action])) return
    setResults(last => last.error ? { ...last, error: '' } : last)
    const test = action === 'check' || action === 'speed'
    const result = await apiPost(test ? 'directional-' + action : 'directional-action', { id: row.id, revision: row.revision, action })
    if (!result.ok || !result.d.ok) {
      const message = postError(result)
      if (action === toggle) toast(message, 'err')
      else setResults(last => ({ ...(last.revision === row.revision ? last : {}), revision: row.revision, error: message }))
      return
    }
    if (test) {
      const field = action === 'check' ? 'ping' : 'speed'
      const verdict = { ...result.d, time: Date.now() }
      setResults(last => ({ ...(last.revision === row.revision ? last : {}), revision: row.revision, [field]: verdict }))
    } else await onRefresh()
  }
  const act = (key, title, icon, cls, disabled = false) => <ActBtn title={title} icon={icon} cls={cls}
    busy={busy === key} locked={!!busy || disabled} onClick={() => withBusy(key, () => run(key))} />
  const entry = stateFor(row.ingress)
  const head = <div className="hmain"><div className="hrow1">
    <bdi className="hname" title={row.subnet}>{row.subnet}</bdi>
    <span className={'ctag route-status' + (stale ? '' : failed ? ' bad' : testable ? ' ok' : '')}>{status}</span>
    <span className="hpeers"><span className={'sdot ' + entry.kind} title={entry.title} />ورودی <bdi className="pn" title={at(data, row.ingress)}>{at(data, row.ingress)}</bdi></span>
  </div></div>
  const control = <button type="button" className={'tsw' + (row.paused ? '' : ' on') + (busy === toggle ? ' busy' : '')}
    role="switch" aria-checked={!row.paused} aria-busy={busy === toggle} aria-label={toggleLabel} title={toggleLabel}
    disabled={!!busy} onClick={() => withBusy(toggle, () => run(toggle))} />

  return <AccordionCard id={'dir-' + row.id} className={'acc direction-record' + (row.paused ? ' off' : '')} headerControl={control} head={head}>
    <div className="route-legs">
      {lanes.map(lane => <RouteLane key={lane.key} lane={lane} data={data} stateFor={stateFor} details={details} />)}
    </div>
    <div className="route-meta">
      <span>داخلی ورودی <CopyValue text={hostAddress(row.subnet, 1).split('/')[0]} /></span>
      <span>مقصد پورت‌فوروارد <CopyValue text={hostAddress(row.subnet, 2).split('/')[0]} /></span>
      {details && <><span>شبکهٔ داخلی مسیر <CopyValue text={row.subnet} /></span>
        <span>اندازهٔ بسته <b>{row.mtu}</b> بایت</span></>}
    </div>
    <TunnelTraffic flat value={row.traffic} live={!stale && row.traffic?.rx_bps != null}
      label="ترافیک مسیر" unavailable="نرخ لحظه‌ای در دسترس نیست" />
    <div className="nact iconly">
      {act('check', 'تست اتصال (پینگ)', 'probe', 'ok', !testable)}
      {act('speed', 'تست سرعت مسیر', 'gauge', 'info', !testable)}
      <ActBtn title="جزئیات مسیر و مراحل اعمال" icon="list" cls="info" expanded={details} onClick={() => setDetails(v => !v)} />
      {act('reset', 'صفر کردن مصرف', 'reset', 'reset', !row.traffic)}
      <ActBtn title="ویرایش" icon="pen" cls="warn" locked={!!busy} onClick={onEdit} />
      {act('rebuild', 'بازسازی مسیر', 'rebuild', '', row.paused || !!row.error)}
      {act('delete', 'حذف', 'trash', 'danger')}
    </div>
    {busy === 'speed' && <p className="fldhint" role="status">در حال اندازه‌گیری سرعت آپلود و دانلود…</p>}
    {speed && <p className="fldhint" role="status"><span>تست سرعت ({fmtClock(speed.time, true)}) · آپلود <bdi>{speed.up_mbit}</bdi> و دانلود <bdi>{speed.down_mbit}</bdi> مگابیت بر ثانیه</span></p>}
    <PingResult result={ping} />
    {error && <p className="flderr" role="alert">{error}</p>}
    {!stale && (details || !complete) && <RouteProgress row={row} data={data} />}
  </AccordionCard>
}
