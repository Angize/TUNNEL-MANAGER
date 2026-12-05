import { useCallback, useEffect, useRef, useState } from 'react'
import Field from '../../components/Field.jsx'
import Icon from '../../components/Icon.jsx'
import Modal from '../../components/Modal.jsx'
import Select from '../../components/Select.jsx'
import { apiGet, apiPost } from '../../lib/api.js'
import { confirmBox } from '../../lib/dialog.js'
import { postError, readError } from '../../lib/errors.js'
import { hostAddress } from '../../lib/subnet.js'
import useBusy from '../../lib/useBusy.js'
import CoreFormModal from '../core/form/CoreFormModal.jsx'
import TunnelCreateModal from './TunnelCreateModal.jsx'

const other = (path, node) => !path ? '' : path.a_node === node ? path.b_node : path.b_node === node ? path.a_node : ''
const at = (data, id) => data.nodes.find(n => n.id === id)?.name || id

function carrier(path, from) {
  return path.a_node === from ? path.a_carrier : path.b_carrier
}

function LanePicker({ title, paths, data, anchor, backwards, value, onChange }) {
  const links = paths.filter(p => other(p, anchor))
  const selected = links.find(p => p.id === value)
  const remote = other(selected, anchor)
  const family = p => carrier(p, backwards ? other(p, anchor) : anchor)
  const candidates = links.filter(p => other(p, anchor) === remote)
  const families = [...new Set(candidates.map(family))]
  const options = candidates.filter(p => selected && family(p) === family(selected))
  return <fieldset className="direction-lane"><legend>{title}</legend>
    {links.length ? <>
      <div className="grid2">
        <Field label="نود خارجی"><Select value={remote} placeholder="انتخاب نود"
          items={[...new Set(links.map(p => other(p, anchor)))].map(v => ({ v, label: at(data, v) }))}
          onChange={v => onChange(links.find(p => other(p, anchor) === v).id)} /></Field>
        <Field label="کریر"><Select value={selected ? family(selected) : ''} placeholder="انتخاب کریر"
          items={families.map(v => ({ v, label: v }))}
          onChange={v => onChange(candidates.find(p => family(p) === v).id)} /></Field>
      </div>
      <Field label="آی‌پی خارجی و تونل" hint={selected?.edge ? 'لبهٔ مسیر: ' + selected.edge : undefined}>
        <Select value={selected?.id || ''} placeholder="انتخاب آی‌پی و تونل"
          items={options.map(p => ({ v: p.id, label: (p.a_node === remote ? p.a_ip : p.b_ip) + ' · ' + p.name,
            sub: 'آی‌پی سمت ایران: ' + (p.a_node === anchor ? p.a_ip : p.b_ip) }))}
          onChange={onChange} />
      </Field>
    </> : <p className="muted">برای این نود هنوز تونلی در دسترس نیست.</p>}
  </fieldset>
}

function emptyRoute() {
  const id = Array.from(crypto.getRandomValues(new Uint8Array(6)), b => b.toString(16).padStart(2, '0')).join('')
  return { id, ingress: '', up: '', down: '', via: '', subnet: '', mtu: 1180 }
}

function DirectionRoutes({ onClose }) {
  const [data, setData] = useState(null)
  const [form, setForm] = useState(null)
  const [builder, setBuilder] = useState('')
  const [error, setError] = useState('')
  const [busy, guard] = useBusy()
  const seq = useRef(0)
  const refresh = useCallback(async () => {
    const current = ++seq.current
    try {
      const result = await apiGet('directional')
      if (current === seq.current) setData(result)
    } catch (e) {
      if (current === seq.current) setError(readError(e))
    }
  }, [])
  const editing = Boolean(form)
  useEffect(() => {
    if (editing) return
    const requestSeq = seq
    refresh()
    const timer = setInterval(refresh, 6000)
    return () => { clearInterval(timer); requestSeq.current++ }
  }, [refresh, editing])

  const byId = new Map((data?.paths || []).map(p => [p.id, p]))
  const paths = [...byId.values()].filter(p => p.fixed)
  const exit = other(byId.get(form?.up), form?.ingress)
  const relay = other(byId.get(form?.down), form?.ingress)
  const vias = exit && relay && exit !== relay ? paths.filter(p => other(p, exit) === relay) : []
  const needsVia = exit && relay && exit !== relay
  const via = form?.via || (vias.length === 1 ? vias[0].id : '')
  const edit = changes => { setError(''); setForm(f => ({ ...f, ...changes })) }
  async function submit(row) {
    setError('')
    const result = await apiPost('directional-set', row)
    if (!result.ok || !result.d.ok) { setError(postError(result)); return }
    setForm(null)
    if (row.delete) await refresh()
  }
  async function remove(row) {
    if (await confirmBox('مسیر جهت‌دار حذف شود؟ تونل‌های عضو همچنان در دسترس می‌مانند.', 'حذف مسیر')) {
      await submit({ id: row.id, revision: row.revision, delete: true })
    }
  }
  if (builder === 'core') return <CoreFormModal onDone={refresh} onClose={() => setBuilder('')} />
  if (builder === 'native') return <TunnelCreateModal onCreated={refresh} onClose={() => setBuilder('')} />
  return <Modal title="مسیرهای جهت‌دار" icon="addTunnel" onClose={onClose} footer={form ? <>
    <button className="primary" disabled={busy || !exit || !relay || (needsVia && !vias.some(p => p.id === via))}
      onClick={guard(() => {
        const selected = { up: form.up, down: form.down, via: needsVia ? via : '' }
        const pins = Object.fromEntries(Object.entries(selected).filter(([, id]) => id).map(([k, id]) => [k, byId.get(id)?.pin]))
        return submit({ id: form.id, revision: form.revision || '', ingress: form.ingress, subnet: form.subnet, mtu: form.mtu, ...selected, pins })
      })}>ثبت مسیر</button>
    <button className="ghost" disabled={busy} onClick={() => { setForm(null); setError('') }}>بازگشت</button>
  </> : <button className="primary" disabled={!data || busy} onClick={() => { setError(''); setForm(emptyRoute()) }}>مسیر جدید</button>}>
    {error && <p role="alert">{error}</p>}
    {!data ? <p role="status">در حال دریافت مسیرها…</p> : !form ? <>
      {!data.routes.length && <p>برای ارسال و دریافت بین سرورها، تونل‌های هر جهت را جدا انتخاب کنید.</p>}
      {data.routes.map(row => {
        const name = key => byId.get(row[key])?.name || 'حذف شده'
        return <section className="direction-lane" key={row.id}>
          <b>{at(data, row.ingress)} · <bdi>{row.subnet}</bdi></b>
          <p>آپلود <bdi>{name('up')}</bdi> · دانلود <bdi>{name('down')}</bdi>{row.via && <> · رابط <bdi>{name('via')}</bdi></>}</p>
          <p>مقصد پورت‌فوروارد ایران <bdi>{hostAddress(row.subnet, 2).split('/')[0]}</bdi></p>
          <p role="status">{row.error || (row.failures.length ? row.failures.map(f => at(data, f.node) + ' — ' + f.reason).join('، ') :
            row.pending.length ? 'در انتظار اعمال روی ' + row.pending.map(n => at(data, n)).join('، ') : 'روی نودها اعمال شد')}</p>
          <button className="ghost" onClick={() => { setForm(row); setError('') }}>ویرایش</button>
          <button className="ghost" disabled={busy} onClick={guard(() => remove(row))}>حذف</button>
        </section>
      })}
    </> : <>
      <Field label="نود ورودی ایران"><Select value={form.ingress} placeholder="انتخاب نود ایران"
        items={data.nodes.map(n => ({ v: n.id, label: n.name }))}
        onChange={v => edit({ ingress: v, up: '', down: '', via: '' })} /></Field>
      {form.ingress && <>
        {data.paths.some(p => !p.fixed && other(p, form.ingress)) &&
          <p className="muted">برای ثابت ماندن آی‌پی هر جهت، فقط تونل‌های با آدرس ثابت در فهرست آمده‌اند.</p>}
        <LanePicker title="آپلود از ایران" data={data} paths={paths} anchor={form.ingress} value={form.up}
          onChange={up => edit({ up, via: '' })} />
        <LanePicker title="دانلود به ایران" data={data} paths={paths} anchor={form.ingress} value={form.down} backwards
          onChange={down => edit({ down, via: '' })} />
      </>}
      {needsVia && <Field label="تونل بین دو نود خارجی" hint={'از ' + at(data, exit) + ' به ' + at(data, relay)}>
        <Select value={via} placeholder={vias.length ? 'انتخاب تونل رابط' : 'ابتدا یک تونل بین این دو نود بسازید'}
          items={vias.map(p => ({ v: p.id, label: p.name + ' · ' + carrier(p, exit) }))} onChange={v => edit({ via: v })} />
      </Field>}
      <div className="tbtnrow"><button className="ghost" onClick={() => setBuilder('core')}>ساخت تونل هسته</button>
        <button className="ghost" onClick={() => setBuilder('native')}>ساخت تونل سیستمی</button></div>
      <div className="grid2">
        <Field label="شبکهٔ داخلی مسیر" hint="برای انتخاب خودکار خالی بگذارید"><input dir="ltr" value={form.subnet}
          placeholder="10.240.0.0/30" onChange={e => edit({ subnet: e.target.value })} /></Field>
        <Field label="اندازهٔ بسته" hint="بر حسب بایت"><input type="number" dir="ltr" min="576" max="9000"
          value={form.mtu} onChange={e => edit({ mtu: e.target.value })} /></Field>
      </div>
    </>}
  </Modal>
}

export default function DirectionButton() {
  const [open, setOpen] = useState(false)
  return <><button className="ghost" onClick={() => setOpen(true)}><Icon name="addTunnel" />مسیر جهت‌دار</button>
    {open && <DirectionRoutes onClose={() => setOpen(false)} />}</>
}
