import { useEffect, useRef, useState } from 'react'
import Modal from '../../components/Modal.jsx'
import modalLoading from '../../components/ModalLoading.jsx'
import NodeTile from './NodeTile.jsx'
import { T } from '../../i18n/fa.js'
import { changeKernelTune } from './nodeActions.js'
import { readError } from '../../lib/errors.js'
import { previewRow, useOperations } from '../../state/Operations.jsx'
import { toast } from '../../lib/toast.js'
import Msg from '../../components/Msg.jsx'
import { WarnCap } from '../core/form/controls.jsx'

export default function KernelTuneModal({ node, onClose }) {
  const [status, setStatus] = useState(null)
  const { tuning, previews, start } = useOperations()
  const [starting, setStarting] = useState(false)
  const job = tuning?.[node.id]
  const preview = previewRow(job, node.id, previews)
  const busy = starting || ['wait', 'run'].includes(job?.state)

  const closeRef = useRef(onClose)

  closeRef.current = onClose

  const count = status ? status.overridden.length : -1
  const [seenCount, setSeenCount] = useState(count)
  const [chgNew, setChgNew] = useState(false)
  if (count !== seenCount) {
    setSeenCount(count)
    setChgNew(seenCount === 0 && count > 0)
  }

  useEffect(() => {
    let alive = true
    changeKernelTune(node.id, 'status')
      .then((r) => {
        if (!alive) return
        if (!(r.ok && r.d.ok)) {
          toast(readError(r), 'err')
          closeRef.current()
          return
        }
        setStatus(r.d)
      })
    return () => {
      alive = false
    }
  }, [node.id, job?.state])

  if (!status) {
    return modalLoading({ icon: 'tune', title: T('kt_title'), subtitle: T('kt_sub'), onClose })
  }

  const active = !!status.active
  const bbr = !!status.bbr_available
  const changed = status.overridden

  const run = async (action) => {
    setStarting(true)
    try {
      await start('nodes', action, [node.id])
    } finally { setStarting(false) }
  }

  const footer = (
    <>
      {active ? (
        <button className="primary" disabled={busy} onClick={() => run('revert')}>
          {busy ? <span className="bspin" /> : T('kt_disable')}
        </button>
      ) : (
        <button className="primary" disabled={busy} onClick={() => run('apply')}>
          {busy ? <span className="bspin" /> : T('kt_enable')}
        </button>
      )}
      <button className="ghost" onClick={onClose}>
        {T('cancel')}
      </button>
    </>
  )

  return (
    <Modal icon="tune" title={T('kt_title')} subtitle={T('kt_sub')} footer={footer} onClose={onClose}>
      <div className="kt-desc">{T('kt_desc')}</div>
      <div className="nd-grid">
        <NodeTile icon="activity" label={T('kt_state')} wide line>
          <span className={'lpill' + (active ? (changed.length ? ' warn' : '') : ' off')}>
            <span className="pd" />
            {T(active ? (changed.length ? 'kt_on_changed' : 'kt_on') : 'kt_off')}
          </span>
        </NodeTile>
        <NodeTile icon="traf" label={T('kt_cc')}>
          <span className="mono">{status.cc || '?'}</span>
        </NodeTile>
        <NodeTile icon="queue" label={T('kt_qdisc')}>
          <span className="mono">{status.qdisc || '?'}</span>
        </NodeTile>
        {changed.length ? (
          <NodeTile icon="warn" label={T('kt_changed_head')} wide warn fresh={chgNew}>
            {changed.map((c) => (
              <span key={c.key} className="kt-chg">
                <span className="mono kt-k">{c.key}</span>
                <span className="kt-vs">
                  <span>
                    {T('kt_want')} <bdi className="mono">{c.want}</bdi>
                  </span>
                  <span>
                    {T('kt_now')} <bdi className="mono">{c.now || '?'}</bdi>
                  </span>
                </span>
              </span>
            ))}
          </NodeTile>
        ) : null}
      </div>
      <WarnCap tone="gold" text={bbr ? '' : T('kt_nobbr')} />
      <Msg text={busy ? T('kt_working') : preview ? (job.state === 'ok' ? T(job.action === 'apply' ? 'kt_enabled' : 'kt_disabled') : 'تیونینگ کامل نشد. جزئیات را در عملیات ببینید.') : ''} cls={job?.state === 'fail' ? 'err' : 'ok'} />
    </Modal>
  )
}
