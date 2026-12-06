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
import { TunnelEnd, TunnelEndpoints } from '../tunnels/TunnelEndpoints.jsx'
import TunnelTraffic from '../tunnels/TunnelTraffic.jsx'
import { at, carrier, other, pathIP } from './path.js'
import { nodeState, RouteProgress, PingResult } from './RouteProgress.jsx'
import './directional.css'

function Member({ path, from }) {
  if (!path) return <span>تونل عضو حذف شده است</span>
  const profile = from && carrier(path, from)
  const family = profile?.split(' ')[0].toLowerCase()
  return <><bdi title={path.name}><b>{path.name}</b></bdi>{' '}{profile && <bdi className={'ctag ' + family + ' c-' + family}>{profile}</bdi>}</>
}

function RouteDetails({ lanes, row, data }) {
  return <div className="route-details">
    <div className="route-network">شبکهٔ داخلی مسیر <CopyValue text={row.subnet} /></div>
    {lanes.map(({ key, label, path, from, to }) => <section key={key} aria-label={label}>
      <strong>{label}</strong>{' · '}<Member path={path} from={from} />
      {path && <>
        <div className="route-leg-ends">
          {[[from, 'از'], [to, 'به']].map(([node, prefix]) => <span key={prefix}>
            {prefix} <bdi>{at(data, node) || '—'}</bdi>{' '}<CopyValue text={node && pathIP(path, node)} />
          </span>)}
        </div>
        <span>شبکهٔ تونل عضو <CopyValue text={path.subnet} /></span>
        {path.edge && <span> · آی‌پی لبه <CopyValue text={path.edge} /></span>}
      </>}
    </section>)}
  </div>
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
    { key: 'up', label: 'آپلود', path: up, from: row.ingress, to: exit },
    ...(row.via ? [{ key: 'via', label: 'تونل رابط', path: via, from: exit, to: relay }] : []),
    { key: 'down', label: 'دانلود', path: down, from: relay, to: row.ingress },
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
  const peer = node => <span className="pn" title={at(data, node)}>{at(data, node) || '—'}</span>
  const dot = node => {
    const { kind, title } = stateFor(node)
    return <span className={'sdot ' + kind} title={title} />
  }
  const head = <div className="hmain"><div className="hrow1">
    <bdi className="hname" title={row.subnet}>{row.subnet}</bdi>
    <span className={'ctag route-status' + (stale ? '' : failed ? ' bad' : testable ? ' ok' : '')}>{status}</span>
    <span className="hpeers" dir="ltr">{dot(row.ingress)}{peer(row.ingress)}<Icon name="arrows" />{peer(exit)}{dot(exit)}</span>
  </div></div>
  const control = <button type="button" className={'tsw' + (row.paused ? '' : ' on') + (busy === toggle ? ' busy' : '')}
    role="switch" aria-checked={!row.paused} aria-busy={busy === toggle} aria-label={toggleLabel} title={toggleLabel}
    disabled={!!busy} onClick={() => withBusy(toggle, () => run(toggle))} />
  function endpoint(path, node, upload) {
    return <TunnelEnd name={at(data, node) || '—'} address={node && path && pathIP(path, node)} state={stateFor(node)}>
      <span className={'rl ' + (upload ? 'srv' : 'cli')} title={upload ? 'مقصد آپلود' : 'مبدأ دانلود'}>{upload ? 'آپلود' : 'دانلود'}</span>
    </TunnelEnd>
  }

  return <AccordionCard id={'dir-' + row.id} className={'acc direction-record' + (row.paused ? ' off' : '')} headerControl={control} head={head}>
    <TunnelEndpoints left={endpoint(down, relay, false)} right={endpoint(up, exit, true)} />
    <div className="enmeta cgrid">
      <div className="cgc wrap"><Member path={down} from={relay} /></div>
      <span className="tnarrow earrow"><Icon name="arrows" /></span>
      <div className="cgc wrap"><Member path={up} from={row.ingress} /></div>
      <div className="cgc wrap">ورودی ایران <CopyValue text={hostAddress(row.subnet, 1).split('/')[0]} /></div><i />
      <div className="cgc wrap">مقصد فوروارد <CopyValue text={hostAddress(row.subnet, 2).split('/')[0]} /></div>
      <div className="cgc">اندازهٔ بسته <b>{row.mtu}</b> بایت</div><i />
      {row.via && <div className="cgc">رابط <bdi><b>{via?.name || 'حذف شده'}</b></bdi></div>}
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
    {details && <RouteDetails lanes={lanes} row={row} data={data} />}
    {!stale && (details || !complete) && <RouteProgress row={row} data={data} />}
  </AccordionCard>
}
