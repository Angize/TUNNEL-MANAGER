import { memo } from 'react'
import { SelBox } from '../../components/Bulk.jsx'
import { resetNodeTraffic } from './nodeActions.js'
import AccordionCard from '../../components/AccordionCard.jsx'
import Icon from '../../components/Icon.jsx'
import ActBtn from '../../components/ActBtn.jsx'
import { useActionBusy } from '../../lib/useBusy.js'
import UptimeBar from './UptimeBar.jsx'
import { coreVersionName } from '../agent/versions.js'
import { T, TF } from '../../i18n/fa.js'
import { useDiagnostic } from '../../state/Operations.jsx'
import { postError, translateError } from '../../lib/errors.js'
import { confirmBox } from '../../lib/dialog.js'
import { toast } from '../../lib/toast.js'
import { fmtBytes, fmtRate, num } from '../../lib/num.js'
import { checkable } from '../../lib/keys.js'
import Msg from '../../components/Msg.jsx'

function NodeTraffic({ traffic }) {
  if (!traffic) return null
  return (
    <div className="ltraf ndtraf">
      <span className="din iso"><Icon name="rx" label="دریافت" /> {fmtRate(traffic.rx_bps)}</span>
      <span className="dout iso"><Icon name="tx" label="ارسال" /> {fmtRate(traffic.tx_bps)}</span>
      <span className="tot">
        {T('total')}{' '}
        <span className="iso">
          <b className="din"><Icon name="rx" label="دریافت" /> {fmtBytes(traffic.rx_total)}</b>
          <b className="dout"><Icon name="tx" label="ارسال" /> {fmtBytes(traffic.tx_total)}</b>
        </span>
      </span>
    </div>
  )
}

function NodeCard({
  node,
  sel,
  windowHours,
  onToggle,
  onChanged,
  onEdit,
  onDetails,
  onTune,
  onDelete,
  onMovedIp,
  onTransfer,
}) {
  const diagnostic = useDiagnostic('nodes', node.id)
  const message = diagnostic.row
  const info = node.info || {}
  const enabled = node.disabled !== true
  const dot = node.online ? 'on' : node.pending ? '' : 'off'

  const [busyAct, withBusy] = useActionBusy()
  const [toggleBusy, withToggle] = useActionBusy()

  const toggle = (e) => {
    e.stopPropagation()
    withToggle('toggle', () => onToggle(node))
  }

  const test = () => withBusy('test', () => diagnostic.start('ping'))

  const resetTraffic = async () => {
    if (!(await confirmBox(T('nreset_confirm'), T('reset_yes')))) return
    const r = await withBusy('reset', () => resetNodeTraffic(node.id))
    if (!r) return
    if (r.ok && r.d.ok) {
      toast(T('t_reset_done'), 'ok')
      onChanged()
      return
    }
    toast(postError(r), 'err')
  }

  const head = (
    <>
      {sel ? <SelBox on={sel.picked} decorative /> : <div
        className={'tsw' + (enabled ? ' on' : '') + (toggleBusy ? ' busy' : '')}
        aria-busy={!!toggleBusy}
        aria-label={T('nd_toggle')}
        title={T('nd_toggle')}
        {...checkable('switch', enabled, toggle)}
      />}
      <span
        className={'ndot ' + dot}
        title={node.online ? T('online') : node.pending ? T('pending_check') : T('offline')}
      />
      <div className="hmain" style={{ alignItems: 'flex-start', gap: 2 }}>
        <div className="name nmrow">
          <span className="nmtxt" dir="ltr">
            {node.name}
          </span>
          {node.pending_del > 0 ? (
            <span className="tag pdel" title={T('pend_del_t')}>
              <Icon name="trash" />
              {TF('pend_del_n', { n: num(node.pending_del) })}
            </span>
          ) : null}
          {node.proxy_on ? <span className="tag">{T('proxy')}</span> : null}
        </div>
        <div className="nmhost">
          <span className="muted mono nmtxt" dir="ltr">
            {node.host}:{node.port}
          </span>
          {node.moved_to && !sel ? (
            <button
              type="button"
              className="mvwarn"
              aria-label={T('nd_moved_t')}
              title={T('nd_moved_t')}
              onClick={(e) => {
                e.stopPropagation()
                onMovedIp(node)
              }}
            >
              <Icon name="warn" />
            </button>
          ) : null}
        </div>
      </div>
    </>
  )

  return (
    <AccordionCard
      id={node.id}
      kind="nodes"
      sel={sel}
      className={'node acc' + (enabled ? '' : ' off') + (sel?.picked ? ' sel' : '')}
      head={head}
      beforeBody={<NodeTraffic traffic={node.traffic} />}
    >
      {node.online ? (
        <div className="nchips">
          <span className="nchip">
            <Icon name="link" />
            {T('nd_tunnels')} <b>{num(info.tunnels)}</b>
          </span>
          <span className="nchip">
            <Icon name="portForward" />
            {T('nd_portfw')} <b>{num(info.portfw)}</b>
          </span>
          {info.version ? (
            <span className="nchip">
              <Icon name="agent" />
              {T('nd_agent')} <b>{info.version}</b>
            </span>
          ) : null}
          {info.core_sha ? (
            <span className="nchip">
              <Icon name="cpu" />
              {T('nd_core')} <b>{coreVersionName(info.core_ver) || '?'}</b>
            </span>
          ) : (
            <span className="nchip" style={{ color: 'var(--sub)' }}>
              <Icon name="cpu" />
              {T('nd_core')} <b>{T('nd_core_missing')}</b>
            </span>
          )}
        </div>
      ) : (
        <div className="noff">
          <Icon name="plugoff" />
          <b>{T('not_available')}</b>
          {info.error ? <span>· {translateError(info.error)}</span> : null}
        </div>
      )}

      <UptimeBar node={node} windowHours={windowHours} />

      <div className="nact iconly">
        <ActBtn cls="ok" icon="probe" title={T('tip_test')} busy={busyAct === 'test' || message?.state === 'run' || message?.state === 'wait'} locked={!!busyAct || message?.state === 'run' || message?.state === 'wait'} onClick={test} />
        {node.online ? (
          <ActBtn cls="tune" icon="tune" title={T('tip_tune')} locked={!!busyAct} onClick={() => onTune(node)} />
        ) : null}
        <ActBtn cls="reset" icon="reset" title={T('tip_nreset')} busy={busyAct === 'reset'} locked={!!busyAct} onClick={resetTraffic} />
        <ActBtn cls="info" icon="inspectNode" title={T('tip_details')} locked={!!busyAct} onClick={() => onDetails(node)} />
        <ActBtn cls="info" icon="nodeTransfer" title="انتقال نود" locked={!!busyAct} onClick={() => onTransfer(node)} />
        <ActBtn cls="warn" icon="pen" title={T('tip_edit')} locked={!!busyAct} onClick={() => onEdit(node)} />
        <ActBtn cls="danger" icon="trash" title={T('tip_delete')} locked={!!busyAct} onClick={() => onDelete(node)} />
      </div>

      <Msg text={message?.result?.hostname ? message.result.hostname + ' · ' + message.detail : translateError(message?.detail || '')}
        cls={message?.state === 'fail' ? 'err' : 'ok'} check={message?.state === 'ok'} />
    </AccordionCard>
  )
}

export default memo(NodeCard)
