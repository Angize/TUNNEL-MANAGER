import Icon from '../../components/Icon.jsx'
import { copyText } from '../../components/CopyValue.jsx'
import { pressable } from '../../lib/keys.js'
import { T } from '../../i18n/fa.js'

export function TunnelEndContent({ name, address, children }) {
  return <>
    <div className="tnhead">
      <span className="tnn" dir="auto" title={name}>{name}</span>
      {children}
    </div>
    {address ? <div className="tna mono cpv" title={T('tip_copy')} {...pressable(e => copyText(address, e))}>{address}</div>
      : <div className="tna mono">—</div>}
  </>
}

export function TunnelEnd({ state, ...content }) {
  return <div className={'tnnode st-' + state.kind} title={state.title}>
    <TunnelEndContent {...content} />
  </div>
}

export function TunnelEndpoints({ left, right }) {
  return <div className="tninfo">
    {left}<span className="tnarrow"><Icon name="arrows" /></span>{right}
  </div>
}
