import { lazy, Suspense, useEffect, useRef, useState } from 'react'
import Icon from '../../components/Icon.jsx'
import CopyValue from '../../components/CopyValue.jsx'
import { SKEL_ROWS, SkelBlocks, SkelZone } from '../../components/Skeleton.jsx'
import useRiseIn from '../../lib/useRiseIn.js'
import SaveDock from './SaveDock.jsx'
import FormGate from './FormGate.jsx'
import { useSettingsForm } from './SettingsForm.jsx'
import { T } from '../../i18n/fa.js'
import { checkable } from '../../lib/keys.js'
import KnobCheck from '../../components/KnobCheck.jsx'

const ApiRef = lazy(() => import('./ApiRef.jsx'))

function ApiGroup({ f }) {
  const { form, set, token } = f

  return (
    <div className="card opc sc-panel apcard">
      <div className="ophd">
        <span className="sgt">
          <Icon name="api" />
        </span>
        <div className="hd2">
          <b>{T('set_api_title')}</b>
          <small>{T('set_api_card_sub')}</small>
        </div>
        <div
          className={'tglsw' + (form.apiOn ? ' on' : '')}
          aria-label={T('set_api_on')}
          {...checkable('switch', form.apiOn, () => set('apiOn')(!form.apiOn))}
        >
          <KnobCheck on={form.apiOn} />
        </div>
      </div>
      <div className="oprow">
        {token ? (
          <CopyValue key={token} text={token} className="aptok" />
        ) : (
          <div className="aptok">
            <Icon name="token" />
            {T('set_api_hidden')}
          </div>
        )}
        <button type="button" className="ghost tone tone-renew opfit" onClick={f.newToken}>
          <Icon name="token" />
          {T('set_api_new')}
        </button>
      </div>
      {token ? <div className="aponce">{T('set_api_once')}</div> : null}
    </div>
  )
}

export default function ApiTab({ active }) {
  const f = useSettingsForm()
  const [seen, setSeen] = useState(active)
  const box = useRef(null)

  useRiseIn(box, !!f.form)

  useEffect(() => {
    if (active) setSeen(true)
  }, [active])

  return (
    <div className="stpage" ref={box}>
      {f.form ? (
        <ApiGroup f={f} />
      ) : f.loadError ? (
        <FormGate />
      ) : (
        <SkelZone>
          <SkelBlocks rows={SKEL_ROWS.apiForm} />
        </SkelZone>
      )}

      {seen ? (
        <Suspense
          fallback={
            <SkelZone>
              <SkelBlocks rows={SKEL_ROWS.apiDocs} />
            </SkelZone>
          }
        >
          <ApiRef />
        </Suspense>
      ) : null}

      <SaveDock show={active && !!f.apiDirty} count={f.apiDirty} busy={f.busy} onRevert={() => f.revert('api')} onSave={() => f.save('api')} />
    </div>
  )
}
