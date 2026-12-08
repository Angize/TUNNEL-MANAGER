import { useEffect, useLayoutEffect, useRef, useState } from 'react'
import { createPortal } from 'react-dom'
import Icon from './Icon.jsx'
import { BULK_ACTIONS, bulkNames } from '../lib/useBulk.js'
import { T, TF } from '../i18n/fa.js'
import { restoreFocus, trapTab } from '../lib/focusTrap.js'
import { leaveGhost } from '../lib/leaveGhost.js'
import './bulk.css'

export function BulkButton({ bulk }) {
  const ran = useRef(false)
  if (bulk.run) ran.current = true
  if (bulk.run) {
    const { key, icon, i, k } = bulk.run
    return (
      <div className="bulkrun">
        <Icon name={icon} />
        <span className="tx">{T('bulk_p_' + key) + ' ' + i + ' ' + T('bulk_of') + ' ' + k}</span>
        <span className="bar">
          <i style={{ width: Math.round((100 * i) / Math.max(k, 1)) + '%' }} />
        </span>
        {key === 'ping' ? null : (
          <button type="button" className="stop" onClick={bulk.stop}>
            {T('bulk_stop')}
          </button>
        )}
      </div>
    )
  }
  return (
    <button
      className={'ghost tone bulkbtn' + (bulk.selecting ? ' on' : '') + (ran.current ? ' back' : '')}
      onClick={bulk.selecting ? bulk.exit : bulk.start}
    >
      <Icon name={bulk.selecting ? 'check' : 'grid'} />
      {bulk.selecting ? T('bulk_selecting') : T('bulk_btn')}
    </button>
  )
}

export function SelBox({ on, decorative }) {
  return (
    <span className={'selck' + (on ? ' on' : '')} role={decorative ? undefined : 'checkbox'} aria-checked={decorative ? undefined : on} aria-hidden={decorative}>
      <Icon name="check" />
    </span>
  )
}

function Bar({ bulk }) {
  const k = bulk.picked.size
  const box = useRef(null)

  useLayoutEffect(() => {
    const node = box.current
    return () => leaveGhost(node)
  }, [])

  useEffect(() => {
    document.body.classList.add('bulksel')
    return () => document.body.classList.remove('bulksel')
  }, [])

  return createPortal(
    <div ref={box} className="bulkbar">
      <button type="button" className="x" title={T('bulk_exit')} aria-label={T('bulk_exit')} onClick={bulk.exit}>
        <Icon name="x" />
      </button>
      <span className="cnt">{k + ' ' + T('bulk_of') + ' ' + bulk.count}</span>
      <button type="button" className="all" onClick={bulk.pickAll}>
        {bulk.allPicked ? T('bulk_none') : T('bulk_all')}
      </button>
      <button type="button" className="ghost tone go" disabled={!k} onClick={bulk.openSheet}>
        <Icon name="grid" />
        {T('bulk_go')}
      </button>
    </div>,
    document.body
  )
}

export function BulkBar({ bulk, active }) {
  return bulk.selecting && active ? <Bar bulk={bulk} /> : null
}

function Sheet({ bulk, links, core, actions = BULK_ACTIONS, titleKey = 'bulk_title' }) {
  const [group, setGroup] = useState(null)
  const box = useRef(null)
  const cancel = useRef(null)
  const close = bulk.closeSheet
  const veil = useRef(null)
  useEffect(() => {
    const onKey = (e) => {
      if (e.key === 'Escape') close()
    }
    document.addEventListener('keydown', onKey)
    return () => document.removeEventListener('keydown', onKey)
  }, [close])

  useLayoutEffect(() => {
    const node = veil.current
    return () => leaveGhost(node)
  }, [])

  useEffect(() => {
    const opener = document.activeElement
    return () => restoreFocus(opener)
  }, [])

  useEffect(() => {
    cancel.current?.focus()
  }, [group])

  const chosen = (links || []).filter((l) => bulk.picked.has(l.id))
  const choices = group ? group.choices : actions.filter((a) => core || !a.coreOnly)

  return createPortal(
    <div
      ref={veil}
      className="bsheetov"
      onMouseDown={(e) => {
        if (e.target === e.currentTarget) close()
      }}
    >
      <div ref={box} onKeyDown={e => trapTab(e, box.current)} className="bsheet" role="dialog" aria-modal="true" aria-label={TF(titleKey, { k: chosen.length })}>
        <div className="bst">{group ? T('bulk_t_' + group.key) : TF(titleKey, { k: chosen.length })}</div>
        <div className="bss">{bulkNames(chosen)}</div>
        <div className={'btiles' + (choices.length === 4 || choices.length === 2 ? ' pairs' : '')}>
          {choices.map((a, i) => (
            <button
              key={a.key}
              type="button"
              className={'btile t-' + a.tone}
              style={{ '--i': i }}
              onClick={() => a.choices ? setGroup(a) : bulk.perform(a)}
            >
              <span className="chip">
                <Icon name={a.icon} />
              </span>
              {T('bulk_t_' + a.key)}
            </button>
          ))}
        </div>
        <button type="button" ref={cancel} className="bcancel" onClick={group ? () => setGroup(null) : close}>
          {group ? T('nd_bulk_back') : T('cancel')}
        </button>
      </div>
    </div>,
    document.body
  )
}

export function BulkSheet(props) {
  return props.bulk.sheet ? <Sheet {...props} /> : null
}
