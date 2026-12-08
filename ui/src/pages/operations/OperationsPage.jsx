import { useEffect, useRef, useState, useSyncExternalStore } from 'react'
import Icon from '../../components/Icon.jsx'
import LoadFail from '../../components/LoadFail.jsx'
import { ResultBody } from '../../components/CardResult.jsx'
import diagnosticResult from '../../lib/diagnosticResult.js'
import Select from '../../components/Select.jsx'
import SearchField from '../../components/SearchField.jsx'
import { apiGet } from '../../lib/api.js'
import { readError } from '../../lib/errors.js'
import { fmtClock, fmtDay, formatNumber } from '../../lib/num.js'
import { getLS } from '../../lib/storage.js'
import { setPageQuery } from '../../lib/pageQuery.js'
import { openCard } from '../../lib/openCards.js'
import { useOperations, operationInfo } from '../../state/Operations.jsx'
import { useOpenTransfer } from '../../state/NodeJobs.jsx'
import { toast } from '../../lib/toast.js'
import { confirmBox } from '../../lib/dialog.js'
import './operations.css'

const tabs = { run: 'در حال اجرا', wait: 'در صف', done: 'پایان‌یافته' }
const statuses = { run: 'در حال اجرا', wait: 'در صف', ok: 'موفق', fail: 'ناموفق', skip: 'اجرا نشد', unknown: 'نیاز به بررسی' }
const units = { nodes: 'نود', core: 'تونل', tunnels: 'تونل', proxies: 'پروکسی', directional: 'مسیر' }

function DestinationLink({ destination, onNavigate }) {
  const { page, id, name } = destination
  return <button type="button" className="op-row-link" aria-label={'مشاهدهٔ ' + units[page] + ' ' + name}
    onClick={() => onNavigate(page, () => {
      setPageQuery(page, '"' + name + '"')
      openCard(page === 'directional' ? 'dir-' + id : id)
    })}><Icon name="back" /></button>
}

function badge(job) {
  if (job.attention && !job.ended) return ['wait', 'منتظر انتخاب تونل']
  if (job.paused && !job.ended) return ['wait', 'مکث شده']
  if (job.state !== 'done') return [job.state, job.stopped ? 'در حال توقف' : tabs[job.state]]
  if (job.counts.unknown) return ['unknown', statuses.unknown]
  if (job.counts.fail) return ['fail', 'پایان با خطا']
  if (job.counts.skip) return ['skip', 'پایان با موارد اجرا نشده']
  return ['ok', 'انجام شد']
}

function Summary({ job, detail }) {
  const { title, icon } = operationInfo(job)
  const [tone, label] = badge(job)
  const done = job.total - job.counts.run - job.counts.wait
  const pct = Math.round(done * 100 / Math.max(1, job.total))
  const unit = ['install', 'transfer'].includes(job.action) && !job.transferStarted ? 'مرحله'
    : job.transferStarted ? 'تونل' : ['routeApply', 'enable', 'disable'].includes(job.action) ? 'نود' : units[job.scope]
  return <>
    <div className="op-heading">
      {!detail && <span className={'op-icon ' + tone}><Icon name={icon} /></span>}
      <div className="op-grow"><b>{detail ? 'پیشرفت عملیات' : title}</b>
        {!detail && <small>{job.target || (formatNumber(job.total) + ' ' + unit)} · شروع {fmtClock(job.created * 1000)}</small>}</div>
      <span className={'op-pill ' + tone}>{label}</span>
    </div>
    <div className="op-stat"><span><strong>{formatNumber(done)}</strong> از {formatNumber(job.total)} {unit} تکمیل شده</span><b>{formatNumber(pct)}٪</b></div>
    <progress className={'op-progress ' + tone} max="100" value={pct} aria-label="پیشرفت عملیات" />
  </>
}

function TaskDetails({ job, onBack, onNavigate }) {
  const { title, icon } = operationInfo(job)
  const { control } = useOperations()
  const resume = useOpenTransfer()
  const [filter, setFilter] = useState('')
  const [query, setQuery] = useState('')
  const [limit, setLimit] = useState(50)
  const [busy, setBusy] = useState(false)
  const rows = job.rows.filter(r => (!filter || r.state === filter) && r.name.toLowerCase().includes(query.trim().toLowerCase()))
  async function command(key) {
    if (busy) return
    setBusy(true)
    try {
      if (key === 'select') {
        const { nodes } = await apiGet('nodes')
        const source = nodes.find(n => n.id === job.source)
        if (!source) throw Error('نود مبدأ پیدا نشد.')
        resume(source, nodes, false, { job: job.handle, name: job.target })
      } else await control(job, key)
    } catch (e) { toast(readError(e), 'err') }
    finally { setBusy(false) }
  }
  return <section className="op-page">
    <button className="op-back" onClick={onBack}><Icon name="back" />همهٔ عملیات</button>
    <h1><Icon name={icon} />{title}</h1>
    <div className="card op-card"><Summary job={job} detail />
      <div className="op-counts">{['ok', 'run', 'wait', 'fail', 'skip', 'unknown'].filter(key => job.counts[key] || key === 'ok').map(key =>
        <span key={key} className={'op-state ' + key}>{formatNumber(job.counts[key])} {statuses[key]}</span>)}</div>
      {!job.ended && <div className="op-controls">
        {job.attention && <button className="primary" disabled={busy} onClick={() => command('select')}>انتخاب تونل‌ها</button>}
        {job.controls.map(k => <button key={k} className={'ghost ' + (k === 'stop' ? 'op-stop' : '')} disabled={busy} onClick={() => command(k)}>
          {k === 'stop' ? 'توقف عملیات' : k === 'pause' ? 'مکث' : 'ادامه'}</button>)}
      </div>}
    </div>
    <div className="op-filters"><h2>وضعیت هر {job.scope === 'nodes' && !job.attention && !job.transferStarted && !['install', 'transfer', 'stage'].includes(job.action) ? 'نود' : 'مورد'}</h2>
      <Select aria-label="فیلتر وضعیت" value={filter} items={[{ v: '', label: 'همهٔ وضعیت‌ها' }, ...Object.entries(statuses).map(([v, label]) => ({ v, label }))]}
        onChange={v => { setFilter(v); setLimit(50) }} />
    </div>
    <div className="toolbar">
      <SearchField type="search" value={query} placeholder="جستجوی نام…" aria-label="جستجوی نام"
        onValueChange={value => { setQuery(value); setLimit(50) }} />
    </div>
    <div className="card op-card">
      <ul className="op-rows">{rows.slice(0, limit).map(r => <li key={r.id}>
        <div className="op-grow"><bdi>{r.name}</bdi>{(job.action === 'ping' || job.action === 'speed') && !['run', 'wait'].includes(r.state)
          ? <div className="op-result"><ResultBody message={diagnosticResult(job.scope, r, job.action)} /></div>
          : r.detail && <small>{r.detail}</small>}</div>
        <span className={'op-state ' + r.state}>{statuses[r.state]}{r.state === 'run' && r.pct > 0 ? ' · ' + formatNumber(r.pct) + '٪' : ''}</span>
        {r.destination && <DestinationLink destination={r.destination} onNavigate={onNavigate} />}
      </li>)}</ul>
      {!rows.length && <p className="muted">موردی پیدا نشد.</p>}
      {rows.length > limit && <button className="ghost" onClick={() => setLimit(limit + 50)}>نمایش بیشتر</button>}
    </div>
    {job.action === 'installBatch' && !job.ended && <button className="ghost" onClick={() => onNavigate('nodes')}>مشاهدهٔ نصب گروهی در نودها</button>}
  </section>
}

function detailId() {
  return new URLSearchParams(location.hash.slice(1)).get('operation') || ''
}

function subscribeRoute(listener) {
  window.addEventListener('tnl-route', listener)
  return () => window.removeEventListener('tnl-route', listener)
}

export default function OperationsPage({ onNavigate }) {
  const { jobs, version, open, error, refresh, clearHistory } = useOperations()
  const [tab, setTab] = useState('run')
  const id = useSyncExternalStore(subscribeRoute, detailId)
  const [result, setResult] = useState(null)
  const [retry, setRetry] = useState(0)
  const [limit, setLimit] = useState(50)
  const [query, setQuery] = useState('')
  const [clearing, setClearing] = useState(false)
  const heading = useRef(null)
  useEffect(() => {
    if (!id) return
    let alive = true
    apiGet('operations?id=' + encodeURIComponent(id)).then(d => {
      if (alive) setResult({ id, job: d.job })
    }).catch(e => {
      if (alive) setResult({ id, missing: e.status === 404, error: readError(e) })
    })
    return () => { alive = false }
  }, [id, version, retry])
  useEffect(() => { heading.current?.focus(); window.scrollTo(0, 0) }, [id])
  async function clearFinished() {
    if (!await confirmBox('تاریخچه و جزئیات همهٔ عملیات پایان‌یافته پاک شود؟', 'پاک‌کردن تاریخچه')) return
    setClearing(true)
    try {
      await clearHistory()
      toast('تاریخچهٔ عملیات پایان‌یافته پاک شد.', 'ok')
    } catch (e) { toast(e.message, 'err') }
    finally { setClearing(false) }
  }
  const back = () => { setTab(jobs.find(j => j.id === id)?.state || 'run'); setResult(null); open() }
  const detail = result?.id === id ? result : null
  if (id) return <div ref={heading} className="op-focus" tabIndex={-1}>
    {detail?.job ? <TaskDetails key={id} job={detail.job} onBack={back} onNavigate={onNavigate} />
      : <section className="op-page">
        <button type="button" className="op-back" onClick={back}><Icon name="back" />همهٔ عملیات</button>
        <h1><Icon name="queue" />جزئیات عملیات</h1>
        {detail?.missing ? <p className="card empty muted" role="status">این عملیات در تاریخچه پیدا نشد.</p>
          : detail?.error ? <LoadFail text={detail.error} onRetry={() => { setResult(null); setRetry(n => n + 1) }} />
          : <p className="card empty muted" role="status">در حال دریافت جزئیات…</p>}
      </section>}
  </div>
  const needle = query.trim().toLowerCase()
  const matching = jobs.filter(j => !needle || [operationInfo(j).title, j.target, j.current, ...(j.names || [])].some(s => s?.toLowerCase().includes(needle)))
  const list = matching.filter(j => j.state === tab)
  const counts = { run: 0, wait: 0, done: 0 }
  for (const job of matching) counts[job.state]++
  return <section className="op-page op-focus" ref={heading} tabIndex={-1}>
    <button className="op-back" onClick={() => onNavigate(getLS('tnl_operations_from') || 'overview')}><Icon name="back" />بازگشت به پنل</button>
    <h1><Icon name="queue" />عملیات</h1>
    <div className="tbtnrow">
      <button type="button" className="ghost tone tone-del" disabled={clearing || !jobs.some(j => j.state === 'done')} onClick={clearFinished}>
        {clearing ? <span className="bspin ink sm" /> : <Icon name="trash" />}پاک‌کردن تاریخچه
      </button>
    </div>
    <div className="toolbar"><SearchField type="search" value={query} placeholder="جستجوی عملیات، نود یا تونل…" onValueChange={v => { setQuery(v); setLimit(50) }} /></div>
    <div className="lseg op-tabs" role="group" aria-label="وضعیت عملیات">{Object.entries(tabs).map(([v, t]) =>
      <button key={v} className={tab === v ? 'on' : ''} aria-pressed={tab === v} onClick={() => { setTab(v); setLimit(50) }}>{t}<i>{formatNumber(counts[v])}</i></button>)}</div>
    {error && <LoadFail text={error} onRetry={refresh} />}
    {list.slice(0, limit).map(job => <button key={job.id} className="card op-card op-link" onClick={() => open(job.id)}>
      <Summary job={job} /><span className="op-foot"><span>{job.current ? <>در حال اجرا روی <bdi>{job.current}</bdi>{job.counts.run > 1 && <> و {formatNumber(job.counts.run - 1)} مورد دیگر</>}</> :
        fmtDay(job.created * 1000) + '، ' + fmtClock(job.created * 1000)}</span><b>جزئیات <Icon name="back" /></b></span>
    </button>)}
    {!error && !list.length && <p className="card empty muted">{version ? needle ? 'عملیاتی با این عبارت در این بخش پیدا نشد.' : 'عملیاتی در این بخش نیست.' : 'در حال دریافت عملیات…'}</p>}
    {list.length > limit && <button className="ghost" onClick={() => setLimit(limit + 50)}>نمایش بیشتر</button>}
  </section>
}
