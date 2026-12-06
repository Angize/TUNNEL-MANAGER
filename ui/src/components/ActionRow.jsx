import { useRef } from 'react'
import Icon from './Icon.jsx'
import Reveal from './Reveal.jsx'
import { T } from '../i18n/fa.js'
import { actAge, actBarPercent, actIsSpinner, actSeen, actWords } from '../lib/acts.js'
import { useActs } from '../state/ActsContext.jsx'

export function ActionProgress({ tone, text, step = text, percent, children }) {
  const firstStep = useRef(step)
  return (
    <div className="arow">
      <div className="arin">
        <span className={'ast ' + tone}>
          {tone === 'run' && <span className="apulse" />}
          {T('a_st_' + tone)}
        </span>
        <span className="astep" aria-live="polite" aria-atomic="true">
          <span key={step} className={step !== firstStep.current ? 'sw' : undefined}>{text}</span>
        </span>
        <span className="aend">{children}</span>
        <div className={'abar' + (tone === 'run' && percent == null ? ' spin' : ' ' + tone)}
          role="progressbar" aria-label={text} aria-valuenow={percent ?? undefined}>
          <i style={percent == null ? undefined : { width: percent + '%' }} />
        </div>
      </div>
    </div>
  )
}

function Row({ act, warn }) {
  const { now, cancel, dismiss } = useActs()
  const running = act.state === 'run'
  const tone = warn && act.state === 'done' && act.note ? 'warn' : act.state
  return (
    <ActionProgress tone={tone} text={actWords(act, now)} step={act.step}
      percent={actIsSpinner(act) ? null : actBarPercent(act)}>
      {running && <span className="aclock">{actAge(act, now)}</span>}
      {running && !!act.can && <button className="abtn danger" type="button" onClick={() => cancel(act.key)}>
        {T('a_cancel')}
      </button>}
      {!running && <button className="abtn x" type="button" title={T('a_dismiss')} aria-label={T('a_dismiss')}
        onClick={() => dismiss(actSeen(act))}><Icon name="x" /></button>}
    </ActionProgress>
  )
}

export default function ActionRow({ act, warn }) {
  return (
    <Reveal show={!!act}>
      {act ? <Row act={act} warn={warn} /> : null}
    </Reveal>
  )
}
