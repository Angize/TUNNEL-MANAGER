import Field from '../../../components/Field.jsx'
import Reveal from '../../../components/Reveal.jsx'
import SwapCascade from '../../../components/SwapCascade.jsx'
import SwitchRow from '../../../components/SwitchRow.jsx'
import NumberInput from '../../../components/NumberInput.jsx'
import { Seg2, SegOpt, Tile, Tiles, WarnCap } from './controls.jsx'
import WsPool from './WsPool.jsx'
import CdnHostField from './CdnHostField.jsx'
import { cdnAuto } from '../../../lib/cdn.js'
import { cdnPathOff, directReturnAvailable } from './gates.js'
import { cdnShapeFields, wsProfiles } from './presets.js'
import { cdnShapeErr } from './validate.js'
import { T } from '../../../i18n/fa.js'
import { LTR_TEXT, rangeLabel } from '../../../lib/form.js'

function Shape({ form, fields, patch }) {
  const label = T('cdn_shape_lbl') + ' ' + (form.Cdn === 'grpc' ? 'gRPC' : form.Cdn.toUpperCase())

  return (
    <div style={{ marginBottom: 8 }}>
      <label>{label}</label>
      <div role="group" aria-label={label} className="cdn-shape-fields">
        {fields.map(({ name, label, hint, lo, hi, d }) => (
          <Field key={name} className="cshape" label={rangeLabel(label, lo, hi)} hint={hint}>
            <NumberInput
              value={form.cdn[name] ?? String(d)}
              onChange={(v) => patch({ cdn: { ...form.cdn, [name]: v } })}
            />
          </Field>
        ))}
      </div>
      {fields.some(f => f.name === 'uprate') && <div className="fldhint">{T('cdn_uprate_hint')}</div>}
      <WarnCap text={cdnShapeErr(form, fields)} />
    </div>
  )
}

function CdnShape(props) {
  const fields = cdnShapeFields(props.form, props.enums)
  return (
    <Reveal show={fields.length > 0}>
      <Shape {...props} fields={fields} />
    </Reveal>
  )
}

function PathChoice({ title, path, onChange }) {
  const direct = path === 'direct'
  return (
    <fieldset className="cdn-path-choice">
      <legend>{title}</legend>
      <Seg2 label={title}>
        <SegOpt on={direct} title="مستقیم" onClick={() => onChange('direct')} />
        <SegOpt on={!direct} title="CDN" onClick={() => { if (direct) onChange('stream') }} />
      </Seg2>
      <Reveal show={!direct}>
        <label>روش اتصال</label>
        <Seg2 label={`روش اتصال برای ${title}`}>
          <SegOpt on={path === 'stream'} title="اتصال ماندگار" onClick={() => onChange('stream')} />
          <SegOpt on={path === 'chunked'} title="تکه‌ای و موازی" onClick={() => onChange('chunked')} />
        </Seg2>
      </Reveal>
    </fieldset>
  )
}

function Ws({ form, cfg, sides, live, cdnKeys, cdnOwners, serverIp, onCdnMade, patch }) {
  const server = sides[form.Srv]?.name || 'سرور'
  const client = sides[form.Srv === 'a' ? 'b' : 'a']?.name || 'کلاینت'
  const toggleSelfEch = () => {
    if (form.SelfEch) {
      patch({ SelfEch: false, WsTls: false })
    } else {
      patch({ ...cdnPathOff(form), Cdn: form.Cdn === 'grpc' ? 'ws' : form.Cdn, SelfEch: true })
    }
  }

  return (
    <div>
      <label>{T('ws_prof_lbl')}</label>
      <Tiles label={T('ws_prof_lbl')}>
        {wsProfiles()
          .filter((profile) => !form.SelfEch || profile.v !== 'grpc')
          .map((profile) => (
            <Tile
              key={profile.v}
              on={profile.v === form.Cdn}
              name={profile.v}
              meta={profile.m}
              onClick={() => patch({ Cdn: profile.v })}
            />
          ))}
      </Tiles>
      {directReturnAvailable(form) && (
        <div className="cdn-paths">
          <PathChoice title={`آپلود از ${client} به ${server}`} path={form.UpPath} onChange={(v) => patch({ UpPath: v })} />
          <PathChoice title={`دانلود از ${server} به ${client}`} path={form.DownPath} onChange={(v) => patch({ DownPath: v })} />
        </div>
      )}
      <CdnShape form={form} enums={cfg.enums} patch={patch} />
      <Reveal show={!form.EdgeOn}>
        <SwitchRow on={form.SelfEch} title={T('selfech_t')} note={T('selfech_d')} onToggle={toggleSelfEch} />
      </Reveal>
      <Reveal show={!!form.SelfEch}>
        <div style={{ marginTop: 8 }}>
          <Field label={T('selfech_inner_lbl')}>
            <input
              {...LTR_TEXT}
              placeholder={T('selfech_inner_ph')}
              value={form.wsHost}
              onChange={(e) => patch({ wsHost: e.target.value })}
            />
          </Field>
          <Field label={T('selfech_public_lbl')} style={{ marginTop: 8 }}>
            <input
              {...LTR_TEXT}
              placeholder={T('selfech_public_ph')}
              value={form.echPublic}
              onChange={(e) => patch({ echPublic: e.target.value })}
            />
          </Field>
          <div className="fldhint">{T('selfech_note')}</div>
        </div>
      </Reveal>
      <Reveal show={!form.SelfEch && !form.EdgeOn}>
        <>
          <SwitchRow
            on={form.pool.pool}
            title={T('ws_pool_t')}
            note={T('ws_pool_d')}
            onToggle={() => patch({ pool: { ...form.pool, pool: !form.pool.pool } })}
          />
          <SwapCascade value={!!form.pool.pool}>
            <Reveal show={form.pool.pool}>
              <WsPool
                edges={cdnKeys && cdnKeys.edges}
                keys={cdnKeys}
                owners={cdnOwners}
                serverIp={serverIp}
                onCdnMade={onCdnMade}
                form={form}
                enums={cfg.enums}
                live={live}
                patch={patch}
              />
            </Reveal>
            <Reveal show={!form.pool.pool}>
              <div style={{ marginTop: 12 }}>
                <CdnHostField form={form} keys={cdnKeys} serverIp={serverIp} patch={patch} onMade={onCdnMade} />
              </div>
            </Reveal>
          </SwapCascade>
        </>
      </Reveal>
      <Field label={T('ws_path_lbl')}>
        <input
          {...LTR_TEXT}
          placeholder="/"
          value={form.wsPath}
          onChange={(e) => patch({ wsPath: e.target.value })}
        />
      </Field>
      <Reveal show={!cdnAuto(form) && !form.SelfEch && !form.EdgeOn}>
        <div className="fldhint">{T('ws_note')}</div>
      </Reveal>
    </div>
  )
}

export default function WsSection(props) {
  return (
    <Reveal show={props.form.Tr === 'ws'}>
      <Ws {...props} />
    </Reveal>
  )
}
