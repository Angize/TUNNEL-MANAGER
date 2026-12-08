import { useRef } from 'react'
import Icon from './Icon.jsx'
import { Check, Cross } from './Marks.jsx'
import RichText from './RichText.jsx'
import Reveal from './Reveal.jsx'
import { T } from '../i18n/fa.js'
import { fmtClock } from '../lib/num.js'
import useHeightTween from '../lib/useHeightTween.js'

export function ResultBody({ message }) {
  if (message.lines) {
    return (
      <>
        <div className="chh">
          {message.lines.ok ? <Check /> : <Cross />} {message.lines.head}
        </div>
        <div className="chl">{message.lines.a}</div>
        <div className="chl">{message.lines.b}</div>
      </>
    )
  }
  if (message.speed) {
    return (
      <>
        <div className="chh">
          {message.cls === 'ok' ? <Check /> : <Cross />} {message.speed.title}{' '}
          <span className="muted">{message.speed.how}</span>
        </div>
        <div className="chl">
          {T('speed_down')}: {'\u2066' + message.speed.down + '\u2069'}
        </div>
        <div className="chl">
          {T('speed_up')}: {'\u2066' + message.speed.up + '\u2069'}
        </div>
        <div className="wrap muted" style={{ marginTop: 6 }}>
          <RichText text={message.speed.note} />
        </div>
      </>
    )
  }
  return (
    <>
      {message.swap ? <Icon name="flip" /> : null}
      {message.text}
    </>
  )
}

export default function CardResult({ message }) {
  const box = useRef(null)
  useHeightTween(box, message, !!message)
  return (
    <Reveal show={!!message}>
      <div ref={box} role={message?.cls === 'err' ? 'alert' : 'status'} className={'msg' + (message && message.cls ? ' ' + message.cls : '')}>
        {message ? (
          <div className="mres" key={JSON.stringify(message)}>
            <ResultBody message={message} />
            {message.time && <small className="muted">زمان تست <bdi>{fmtClock(message.time, true)}</bdi></small>}
          </div>
        ) : null}
      </div>
    </Reveal>
  )
}
