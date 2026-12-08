import { useEffect, useRef, useState } from 'react'
import { flushSync } from 'react-dom'
import Icon from '../../components/Icon.jsx'
import Select from '../../components/Select.jsx'
import NumberInput from '../../components/NumberInput.jsx'
import Stepper from '../../components/Stepper.jsx'
import ListField from '../../components/ListField.jsx'
import SettingRow from './SettingRow.jsx'
import SettingsGroup from './SettingsGroup.jsx'
import ModePicker, { modeLabel } from './ModePicker.jsx'
import SaveDock from './SaveDock.jsx'
import FormGate from './FormGate.jsx'
import { SKEL_ROWS, SkelBlocks, SkelZone } from '../../components/Skeleton.jsx'
import useRiseIn from '../../lib/useRiseIn.js'
import { useSettingsForm } from './SettingsForm.jsx'
import { FIELDS, fieldRange, fieldStep } from './tuning.js'
import { useUiConfig } from '../../state/UiConfigContext.jsx'
import { T, TF } from '../../i18n/fa.js'
import { reducedMotion } from '../../lib/motion.js'

const PICK_BEAT_MS = 140

function ValueRow({ name, helpKey, exampleKey, note, vars }) {
  const { form, set, touch, errors } = useSettingsForm()
  const config = useUiConfig()
  const spec = FIELDS[name]
  const list = spec.kind === 'list'
  const range = fieldRange(name, config)

  return (
    <SettingRow
      label={T(spec.labelKey)}
      helpKey={helpKey}
      exampleKey={exampleKey}
      vars={{ lo: range[0], hi: range[1], ...vars }}
      unit={list || spec.stepper ? '' : T(spec.unitKey)}
      error={errors[name]}
      note={note}
      wide={list}
      half={spec.half}
    >
      {list ? (
        <ListField
          value={form[name]}
          range={range}
          placeholder={T(spec.unitKey)}
          onChange={(value) => {
            set(name)(value)
            touch(name)
          }}
        />
      ) : spec.stepper ? (
        <Stepper
          min={range[0]}
          max={range[1]}
          step={fieldStep(name, config)}
          unit={T(spec.unitKey)}
          value={form[name]}
          onChange={set(name)}
          onBlur={() => touch(name)}
        />
      ) : (
        <NumberInput
          className="search"
          kind={spec.kind}
          value={form[name]}
          onChange={set(name)}
          onBlur={() => touch(name)}
        />
      )}
    </SettingRow>
  )
}

export default function ValuesTab({ active }) {
  const f = useSettingsForm()
  const config = useUiConfig()
  const [picking, setPicking] = useState(false)
  const pickBeat = useRef(0)

  useEffect(() => () => clearTimeout(pickBeat.current), [])
  const root = useRef(null)
  const shownTry = useRef(0)
  const { tried } = f

  useRiseIn(root, !!f.form)

  useEffect(() => {
    if (tried === shownTry.current) return
    shownTry.current = tried
    const bad = active && root.current && root.current.querySelector('[aria-invalid="true"]')
    if (!bad) return
    bad.scrollIntoView({ block: 'center', behavior: 'smooth' })
    bad.focus({ preventScroll: true })
  }, [tried, active])

  if (!f.form) {
    return (
      <div className="stpage">
        {f.loadError ? null : (
          <SkelZone>
            <SkelBlocks rows={SKEL_ROWS.values} />
          </SkelZone>
        )}
        <FormGate />
      </div>
    )
  }

  const { form, set, mode, setMode, probeSamples } = f
  const [probeLo, probeHi] = fieldRange('probeMin', config)
  const probePct = Math.max(probeLo, Math.min(probeHi, parseInt(form.probeMin, 10) || 0))
  const mustReturn = (pct) => Math.ceil((pct * probeSamples) / 100)
  const probeHint = TF('set_pm_hint', { n: mustReturn(probePct), c: probeSamples })
  const probeDefault = config.tuning_defaults.probe_min_pct
  const probeVars = {
    c: probeSamples,
    half: Math.ceil(probeSamples / 2),
    drop: 100 - probeLo,
    d: probeDefault,
    dn: mustReturn(probeDefault),
  }

  return (
    <div className="stpage" ref={root}>
      <div className="card sg">
        <SettingsGroup section icon="cog" titleKey="set_g1" chipKey="set_g1c" tone="sc-panel">
          <SettingRow label={T('set_on_ipchange')} helpKey="set_on_ipchange_d" exampleKey="set_x_ipchange">
            <button type="button" className="setfield" onClick={() => setPicking(true)}>
              <span className="val">{modeLabel(mode)}</span>
              <span className="cv">
                <Icon name="chev" />
              </span>
            </button>
          </SettingRow>

          <ValueRow name="reconcile" helpKey="set_rec_range" exampleKey="set_x_rec" />
          <ValueRow name="poll" helpKey="set_poll_range" exampleKey="set_x_poll" />
          <ValueRow name="ui" helpKey="set_ui_range" exampleKey="set_x_ui" />
          <ValueRow name="ech" helpKey="set_ech_range" exampleKey="set_x_ech" />

          <SettingRow
            label={T('set_upwin')}
            helpKey="set_upwin_d"
            exampleKey="set_x_upwin"
            vars={{ n: config.uptime_cells, m24: (24 * 60) / config.uptime_cells, m1: 60 / config.uptime_cells }}
          >
            <Select
              items={config.uptime_windows.map((h) => ({ v: String(h), label: T('h' + h) }))}
              value={form.window}
              onChange={set('window')}
            />
          </SettingRow>
        </SettingsGroup>

        <SettingsGroup section icon="activity" titleKey="set_gkd" chipKey="set_gkdc" tone="sc-conn">
          <ValueRow
            name="probeMin"
            helpKey="set_t_probemin_d"
            exampleKey="set_x_probemin"
            note={probeHint}
            vars={probeVars}
          />
          <ValueRow name="revive" helpKey="set_t_revive_d" exampleKey="set_x_revive" />
        </SettingsGroup>

        <SettingsGroup section icon="rotateTarget" titleKey="set_g2" chipKey="set_g2c" tone="sc-pool">
          <ValueRow name="suspect" helpKey="set_t_suspect_d" exampleKey="set_x_suspect" />
          <ValueRow name="deadRetest" helpKey="set_t_deadretest_d" exampleKey="set_x_deadretest" />
        </SettingsGroup>

        <SettingsGroup section icon="gauge" titleKey="set_g5" chipKey="set_g5c" tone="sc-perf">
          <ValueRow name="sockBuf" helpKey="set_t_sockbuf_d" exampleKey="set_x_sockbuf" />
          <ValueRow name="tcpBuf" helpKey="set_t_tcpbuf_d" exampleKey="set_x_tcpbuf" />
        </SettingsGroup>
      </div>

      <div className="stfoot">
        <p className="stnote">{T('set_apply_note')}</p>
        <button className="ghost tone tone-renew" onClick={f.reset} disabled={f.busy}>
          <Icon name="restore" />
          {T('set_reset_all')}
        </button>
      </div>
      <SaveDock show={active && !!f.valuesDirty} count={f.valuesDirty} busy={f.busy} onRevert={() => f.revert('values')} onSave={() => f.save('values')} />

      {picking ? (
        <ModePicker
          value={mode}
          onPick={(next, e) => {
            if (e && e.type === 'click' && e.detail && !reducedMotion()) {
              setMode(next)
              clearTimeout(pickBeat.current)
              pickBeat.current = setTimeout(() => setPicking(false), PICK_BEAT_MS)
              return
            }
            flushSync(() => setMode(next))
            setPicking(false)
          }}
          onClose={() => setPicking(false)}
        />
      ) : null}
    </div>
  )
}
