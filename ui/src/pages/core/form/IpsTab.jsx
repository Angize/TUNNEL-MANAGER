import Field from '../../../components/Field.jsx'
import Reveal from '../../../components/Reveal.jsx'
import SwitchRow from '../../../components/SwitchRow.jsx'
import Select from '../../../components/Select.jsx'
import { Seg2, SegOpt} from './controls.jsx'
import IpField from '../../../components/IpField.jsx'
import RotIpPool from './RotIpPool.jsx'
import PeerLive from './PeerLive.jsx'
import EdgeLive from './EdgeLive.jsx'
import EdgeRoute from './EdgeRoute.jsx'
import { rotIntervalItems } from './presets.js'
import { rotMulti } from './gates.js'
import { nodeLabel, seedIp } from '../../../lib/nodes.js'
import { toast } from '../../../lib/toast.js'
import { LTR_TEXT } from '../../../lib/form.js'
import { subnetForBase, subnetRangeItems } from '../../../lib/subnet.js'
import { T } from '../../../i18n/fa.js'

function Side({ form, side, ips, stored, patch }) {
  const isServer = side === 'a' ? form.Srv === 'a' : form.Srv !== 'a'
  const label = isServer ? T('dst_ip') : T('src_ip')
  const selKey = side === 'a' ? 'aSel' : 'bSel'
  const ipKey = side === 'a' ? 'aIp' : 'bIp'

  if (form.rot.on && ips.length > 1) {
    return (
      <div style={{ order: isServer ? 0 : 1 }}>
        <RotIpPool
          label={label}
          ips={ips}
          selected={form.rot[selKey]}
          onToggle={(ip, count) => {
            const selected = { ...form.rot[selKey] }
            if (selected[ip]) {
              if (count <= 1) {
                toast(T('rot_keep_one'), 'err')
                return
              }
              delete selected[ip]
            } else selected[ip] = true
            patch({ rot: { ...form.rot, [selKey]: selected } })
          }}
        />
      </div>
    )
  }

  return (
    <div style={{ order: isServer ? 0 : 1 }}>
      <IpField
        label={label}
        ips={ips}
        value={seedIp(ips, form[ipKey], stored)}
        onChange={(v) => patch({ [ipKey]: v })}
      />
      <Reveal show={form.rot.on && !ips.length}>
        <div className="fldhint">{T('rot_ips_unknown')}</div>
      </Reveal>
    </div>
  )
}

function SubnetExtra({ form, bases, link, patch }) {
  if (form.range === 'custom') {
    return (
      <Field label={T('custom_subnet')}>
        <input
          className="mono"
          {...LTR_TEXT}
          placeholder={link ? undefined : T('ph_subnet')}
          value={form.subnet}
          onChange={(e) => patch({ subnet: e.target.value })}
        />
      </Field>
    )
  }
  if (!link) return null
  return (
    <div className="fldhint">
      {T('core_subnet_lbl') + ': '}
      <b className="mono" dir="ltr">
        {subnetForBase(bases, 'core', link.tunnel_id, form.range) || '—'}
      </b>
    </div>
  )
}

export default function IpsTab({
  form,
  cfg,
  link,
  items,
  aIps,
  bIps,
  storedA,
  storedB,
  peer,
  edgeLive,
  fronts,
  ends,
  subnetFree,
  patch,
  onNode,
}) {
  const serverIsA = form.Srv === 'a'
  const setServer = (side) => {
    if (form.Srv === side) return
    const ips = {}
    if (form.Tr === 'raw' && !form.rot.on && !form.EdgeOn) {
      for (const [end, list, stored] of [['a', aIps, storedA], ['b', bIps, storedB]]) {
        const down = form[end + 'DownIp']
        if (down) {
          ips[end + 'Ip'] = down
          ips[end + 'DownIp'] = seedIp(list, form[end + 'Ip'], stored) || ''
        }
      }
    }
    patch({
      ...ips,
      Srv: side,
      RawProfile: form.RawProfileDown,
      RawProfileDown: form.RawProfile,
      GrePtype: form.GrePtypeDown,
      GrePtypeDown: form.GrePtype,
    })
  }
  const aName = nodeLabel(items, form.aNode)
  const bName = nodeLabel(items, form.bNode)
  const multi = rotMulti(form, cfg.enums, aIps, bIps) && !form.EdgeOn

  const toggleRot = () => {
    if (form.rot.on) {
      patch({ rot: { ...form.rot, on: false } })
      return
    }
    const seed = (ips, selected, chosen, stored) =>
      !ips.length || ips.some((ip) => selected[ip]) ? selected : { [seedIp(ips, chosen, stored)]: true }
    patch({
      rot: {
        ...form.rot,
        on: true,
        aSel: seed(aIps, form.rot.aSel, form.aIp, storedA),
        bSel: seed(bIps, form.rot.bSel, form.bIp, storedB),
      },
    })
  }

  return (
    <>
      <div className="grid2">
        <Field
          label={serverIsA ? T('srv_node') : T('cli_node')}
          first
          style={{ order: serverIsA ? 0 : 1 }}
        >
          <Select
            items={items}
            value={form.aNode}
            placeholder={T('srv_node')}
            onChange={(v) => onNode('a', v)}
          />
        </Field>
        <Field
          label={serverIsA ? T('cli_node') : T('srv_node')}
          first
          style={{ order: serverIsA ? 1 : 0 }}
        >
          <Select
            items={items}
            value={form.bNode}
            placeholder={T('cli_node')}
            onChange={(v) => onNode('b', v)}
          />
        </Field>
      </div>

      <EdgeRoute form={form} fronts={fronts} ends={ends} patch={patch} />

      <Reveal show={multi}>
        <SwitchRow
          on={form.rot.on}
          title={T('rot_t')}
          note={T('rot_d')}
          onToggle={toggleRot}
        />
      </Reveal>
      <Reveal show={multi && form.rot.on}>
        <Field label={T('rot_int_lbl')} first style={{ marginTop: 8 }}>
          <Select
            items={rotIntervalItems()}
            value={form.rot.secs}
            placeholder={T('rot_int_lbl')}
            onChange={(v) => patch({ rot: { ...form.rot, secs: +v } })}
          />
        </Field>
      </Reveal>

      <div className="grid2" style={{ marginTop: 11 }}>
        <Side form={form} side="a" ips={aIps} stored={storedA} patch={patch} />
        <Side form={form} side="b" ips={bIps} stored={storedB} patch={patch} />
      </div>

      {peer ? <PeerLive live={peer} dstLabel={form.EdgeOn ? T('pedge_ips_lbl') : ''} /> : null}
      {edgeLive ? <EdgeLive live={edgeLive} lid={link.id} /> : null}

      <label>{T('roles_lbl')}</label>
      <Seg2 label={T('roles_lbl')}>
        <SegOpt
          on={serverIsA}
          title={aName + ' ' + T('role_server_word')}
          sub={bName + ' ' + T('role_client_word')}
          onClick={() => setServer('a')}
        />
        <SegOpt
          on={!serverIsA}
          title={bName + ' ' + T('role_server_word')}
          sub={aName + ' ' + T('role_client_word')}
          onClick={() => setServer('b')}
        />
      </Seg2>

      <Field label={T('core_range_lbl')}>
        <Select
          items={subnetRangeItems(cfg.subnet_bases, subnetFree)}
          value={form.range}
          placeholder={T('range')}
          onChange={(v) => patch({ range: v })}
        />
      </Field>
      <SubnetExtra form={form} bases={cfg.subnet_bases} link={link} patch={patch} />
    </>
  )
}
