import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import Field from '../../components/Field.jsx'
import Icon from '../../components/Icon.jsx'
import Modal from '../../components/Modal.jsx'
import Select from '../../components/Select.jsx'
import { apiGet, apiPost } from '../../lib/api.js'
import { confirmBox } from '../../lib/dialog.js'
import { postError, readError } from '../../lib/errors.js'
import { LTR_TEXT } from '../../lib/form.js'
import { useActs } from '../../state/ActsContext.jsx'
import useBusy from '../../lib/useBusy.js'
import CoreFormModal from '../core/form/CoreFormModal.jsx'
import TunnelCreateModal from '../tunnels/TunnelCreateModal.jsx'

import RouteCard from './RouteCard.jsx'
import Toolbar from '../../components/Toolbar.jsx'
import TabLoading from '../../components/TabLoading.jsx'
import { hostAddress } from '../../lib/subnet.js'
import { openCardOnce } from '../../lib/openCards.js'
import { setPageRefresh } from '../../lib/poll.js'
import useCardList from '../../lib/useCardList.js'
import usePageQuery, { matchesPageQuery } from '../../lib/pageQuery.js'
import { at, carrier, laneHeading, other, pathIP } from './path.js'

function UnavailablePaths({ paths, bridge = false }) {
  const blocked = paths.filter(p => !p.fixed)
  if (!blocked.length) return null
  return <div className="direction-excluded">
    <strong>{bridge ? 'تونل‌های رابط غیرقابل انتخاب' : 'تونل‌های غیرقابل انتخاب در این مسیر'}</strong>
    <ul>{blocked.map(p => <li key={p.id}><bdi>{p.name}</bdi> · {p.unavailable_reason}</li>)}</ul>
  </div>
}

function LanePicker({ links, data, anchor, towardIngress, value, onChange }) {
  const selected = links.find(p => p.id === value)
  const remote = other(selected, anchor)
  const ingressName = at(data, anchor)
  const { label, icon } = laneHeading(ingressName, towardIngress)
  const family = p => carrier(p, towardIngress ? other(p, anchor) : anchor)
  const candidates = links.filter(p => other(p, anchor) === remote)
  const families = [...new Set(candidates.map(family))]
  const options = candidates.filter(p => selected && family(p) === family(selected))
  return <fieldset className={'direction-lane ' + icon}>
    <legend><span><Icon name={icon} />{label}</span></legend>
    <div className="grid2">
      <Field label={towardIngress ? 'نود مبدأ' : 'نود مقصد'} first><Select value={remote} placeholder="انتخاب نود"
        items={[...new Set(links.map(p => other(p, anchor)))].map(v => ({ v, label: at(data, v) }))}
        onChange={v => onChange(links.find(p => other(p, anchor) === v).id)} /></Field>
      <Field label="کریر" first><Select value={selected ? family(selected) : ''} placeholder="انتخاب کریر"
        items={families.map(v => ({ v, label: v }))}
        onChange={v => onChange(candidates.find(p => family(p) === v).id)} /></Field>
    </div>
    <Field label={towardIngress ? 'آی‌پی مبدأ و تونل' : 'آی‌پی مقصد و تونل'} hint={selected?.edge ? 'لبهٔ مسیر: ' + selected.edge : undefined}>
      <Select value={selected?.id || ''} placeholder="انتخاب آی‌پی و تونل"
        items={options.map(p => ({ v: p.id, label: '\u2066' + pathIP(p, remote) + '\u2069 · \u2068' + p.name + '\u2069',
          sub: 'آی‌پی ' + ingressName + ' · ' + pathIP(p, anchor) }))}
        onChange={onChange} />
    </Field>
  </fieldset>
}

function emptyRoute() {
  const id = Array.from(crypto.getRandomValues(new Uint8Array(6)), b => b.toString(16).padStart(2, '0')).join('')
  return { id, ingress: '', up: '', down: '', via: '', subnet: '', mtu: 1180 }
}

export default function DirectionalPage({ active }) {
  const [query, setQuery] = usePageQuery('directional')
  const [data, setData] = useState(null)
  const [loadError, setLoadError] = useState('')
  const [form, setForm] = useState(null)
  const [builder, setBuilder] = useState(null)
  const [builds, setBuilds] = useState([])
  const { acts } = useActs()
  const [error, setError] = useState('')
  const [busy, guard] = useBusy()
  const seq = useRef(0)
  const refresh = useCallback(async () => {
    const current = ++seq.current
    try {
      const result = await apiGet('directional')
      if (current === seq.current) {
        setData(result)
        setLoadError('')
      }
    } catch (e) {
      if (current === seq.current) setLoadError(readError(e))
    }
  }, [])
  const editing = Boolean(form)
  useEffect(() => {
    const requestSeq = seq
    if (!active || editing) return undefined
    refresh()
    const unregister = setPageRefresh(refresh)
    return () => {
      unregister()
      requestSeq.current++
    }
  }, [refresh, editing, active])

  useEffect(() => {
    const running = builds.filter(key => acts[key]?.state === 'run')
    if (running.length === builds.length) return
    setBuilds(running)
    refresh()
  }, [acts, builds, refresh])

  const byId = useMemo(() => new Map(data?.paths.map(p => [p.id, p])), [data])
  const connected = form?.ingress ? data.paths.filter(p => other(p, form.ingress)) : []
  const selectable = connected.filter(p => p.fixed)
  const exit = other(selectable.find(p => p.id === form?.up), form?.ingress)
  const relay = other(selectable.find(p => p.id === form?.down), form?.ingress)
  const bridges = exit && relay && exit !== relay ? data.paths.filter(p => other(p, exit) === relay) : []
  const vias = bridges.filter(p => p.fixed)
  const needsVia = exit && relay && exit !== relay
  const via = form?.via || (vias.length === 1 ? vias[0].id : '')
  const edit = changes => { setError(''); setForm(f => ({ ...f, ...changes })) }
  async function submit(row) {
    setError('')
    const result = await apiPost('directional-set', row)
    if (!result.ok || !result.d.ok) { setError(postError(result)); return }
    if (!row.delete) {
      setQuery('')
      openCardOnce('dir-' + row.id, row.id + ':' + (row.revision || 'new'))
    }
    setForm(null)
    if (row.delete) await refresh()
  }
  async function remove(row) {
    if (await confirmBox('مسیر جهت‌دار حذف شود؟ تونل‌های عضو همچنان در دسترس می‌مانند.', 'حذف مسیر')) {
      await submit({ id: row.id, revision: row.revision, delete: true })
    }
  }
  function openBuilder(type) {
    setBuilder({ type, ends: needsVia ? { from: exit, to: relay } : form.ingress ? { from: form.ingress } : null })
  }
  const trackBuild = key => setBuilds(keys => [...keys, key])
  const term = query.trim().toLowerCase()
  const matches = data?.routes.filter(row => {
    if (!term) return true
    const members = [row.up, row.down, row.via].map(id => byId.get(id)).filter(Boolean)
    return matchesPageQuery(term, [row.name, row.id, row.subnet, hostAddress(row.subnet, 1), hostAddress(row.subnet, 2), at(data, row.ingress), ...members.flatMap(p =>
      [p.name, p.subnet, p.edge, p.a_ip, p.b_ip, at(data, p.a_node), at(data, p.b_node), p.a_carrier, p.b_carrier]
    )])
  })
  const listBox = useRef(null)
  useCardList(listBox, form || !matches ? null : matches.map(row => row.id), query)
  if (!active && form) return null
  if (builder?.type === 'core') {
    return <CoreFormModal initialEnds={builder.ends} onDone={trackBuild} onClose={() => setBuilder(null)} />
  }
  if (builder?.type === 'native') {
    return <TunnelCreateModal initialEnds={builder.ends} onCreated={trackBuild} onClose={() => setBuilder(null)} />
  }
  if (!form) {
    return <>
      <div className="tbtnrow"><button className="primary glass" disabled={!data || busy}
        onClick={() => { setError(''); setForm(emptyRoute()) }}><Icon name="route" />مسیر جدید</button></div>
      <Toolbar value={query} placeholder="جستجوی مسیر، نود، تونل یا آی‌پی…" onSearch={setQuery} />
      {(error || loadError) && <p className="flderr" role="alert">{error || loadError}</p>}
      {!data && !loadError && <TabLoading label="در حال دریافت مسیرها…" />}
      <div ref={listBox} className="flist">
        {matches?.map(row => <RouteCard key={row.id} row={row} data={data} byId={byId}
          stale={Boolean(loadError)} onEdit={() => { setError(''); setForm(row) }} onRemove={() => remove(row)} onRefresh={refresh} />)}
        {matches?.length === 0 && <div className="card empty muted">{term ? 'مسیری پیدا نشد.' : 'هنوز مسیر جهت‌داری ثبت نشده است.'}</div>}
      </div>
    </>
  }
  const close = () => { setForm(null); setError('') }
  return <Modal cls="edit direction-modal" title={form.revision ? 'ویرایش مسیر جهت‌دار' : 'مسیر جهت‌دار جدید'}
    icon="route" subtitle={form.name} onClose={close} footer={<>
    <button className="primary" disabled={busy || !exit || !relay || (needsVia && !vias.some(p => p.id === via))}
      onClick={guard(() => {
        const selected = { up: form.up, down: form.down, via: needsVia ? via : '' }
        const pins = Object.fromEntries(Object.entries(selected).filter(([, id]) => id).map(([k, id]) => [k, byId.get(id)?.pin]))
        return submit({ id: form.id, revision: form.revision || '', ingress: form.ingress, subnet: form.subnet, mtu: form.mtu, ...selected, pins })
      })}>ثبت مسیر</button>
    <button className="ghost" disabled={busy} onClick={close}>بازگشت</button>
  </>}>
    {error && <div className="flderr" role="alert"><Icon name="warn" />{error}</div>}
      <Field label="نود ورودی" first><Select value={form.ingress} placeholder="انتخاب نود ورودی"
        items={data.nodes.map(n => ({ v: n.id, label: n.name }))}
        onChange={v => edit({ ingress: v, up: '', down: '', via: '' })} /></Field>
      {form.ingress && <>
        {selectable.length > 0 && <>
          <LanePicker data={data} links={selectable} anchor={form.ingress} value={form.up}
            onChange={up => edit({ up, via: '' })} />
          <LanePicker data={data} links={selectable} anchor={form.ingress} value={form.down} towardIngress
            onChange={down => edit({ down, via: '' })} />
        </>}
        {!connected.length && <p className="fldhint">برای این نود هیچ تونلی ثبت نشده است.</p>}
        <UnavailablePaths paths={connected} />
      </>}
      <div className={needsVia ? "direction-bridge" : undefined}>
        {needsVia && <Field first label="تونل رابط آپلود" hint={'از ' + at(data, exit) + ' به ' + at(data, relay)}>
          <Select value={via} disabled={!vias.length} placeholder={bridges.length ? 'انتخاب تونل رابط' : 'ابتدا یک تونل بین این دو نود بسازید'}
            items={vias.map(p => ({ v: p.id, label: p.name + ' · ' + carrier(p, exit) }))} onChange={v => edit({ via: v })} />
        </Field>}
        {needsVia && <UnavailablePaths paths={bridges} bridge />}
        <div className="tbtnrow direction-buttons">
          <button className="ghost tone" onClick={() => openBuilder('core')}><Icon name="addCore" />ساخت تونل هسته</button>
          <button className="ghost tone" onClick={() => openBuilder('native')}><Icon name="addTunnel" />ساخت تونل سیستمی</button>
        </div>
      </div>
      <div className="grid2">
        <Field label="شبکهٔ داخلی مسیر" hint="برای انتخاب خودکار خالی بگذارید"><input className="mono" {...LTR_TEXT} value={form.subnet}
          placeholder="10.240.0.0/30" onChange={e => edit({ subnet: e.target.value })} /></Field>
        <Field label="اندازهٔ بسته" hint="بر حسب بایت"><input type="number" className="mono" dir="ltr" min="576" max="9000"
          value={form.mtu} onChange={e => edit({ mtu: e.target.value })} /></Field>
      </div>
  </Modal>
}
