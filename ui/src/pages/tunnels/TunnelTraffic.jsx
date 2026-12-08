import Icon from '../../components/Icon.jsx'
import { T } from '../../i18n/fa.js'
import { fmtBytes, fmtRate } from '../../lib/num.js'

export default function TunnelTraffic({ value, flat, label, view = value?.view_name, live, unavailable = T('no_live_side') }) {
  const hasData = value?.rx_total != null || value?.rx_bps != null
  return <>{view && <div className="traf-perspective">ترافیک از دید <bdi>{view}</bdi></div>}<div className={'ltraf' + (flat ? ' flat' : '')} aria-label={label}>
    {(live ?? hasData) ? <>
      <span className="din iso"><Icon name="rx" label="دریافت" /> {fmtRate(value.rx_bps)}</span>
      <span className="dout iso"><Icon name="tx" label="ارسال" /> {fmtRate(value.tx_bps)}</span>
    </> : <span className="muted" style={{ fontSize: 11 }}>{unavailable}</span>}
    <span className="tot">{T('total')}{' '}
      {hasData ? <span className="iso">
        <b className="din"><Icon name="rx" label="مصرف دانلود" /> {fmtBytes(value.rx_total)}</b>
        <b className="dout"><Icon name="tx" label="مصرف آپلود" /> {fmtBytes(value.tx_total)}</b>
      </span> : <b className="mono">—</b>}
    </span>
  </div></>
}
