import { useEffect, useLayoutEffect, useRef, useState } from 'react'
import { createPortal } from 'react-dom'
import Icon from './Icon.jsx'
import SearchField from './SearchField.jsx'
import { T } from '../i18n/fa.js'
import { checkable } from '../lib/keys.js'
import { coarsePointer, trapTab } from '../lib/focusTrap.js'
import { leaveGhost } from '../lib/leaveGhost.js'

const SEARCH_FROM = 10
const GAP = 6
const EDGE = 12
const MIN_W = 180

function bounds(anchor) {
  const box = anchor.closest('.modal')
  const b = box ? box.getBoundingClientRect() : null
  return { lo: Math.max(EDGE, b ? b.left : 0), hi: Math.min(innerWidth - EDGE, b ? b.right : innerWidth) }
}

function place(pop, anchor, keep, refit) {
  if (!keep.current) {
    Object.assign(pop.style, { width: '', left: '0px', maxHeight: '', minHeight: '' })
    keep.current = { nw: pop.offsetWidth + 1, nh: pop.offsetHeight }
    refit = true
  }
  const k = keep.current
  const r = anchor.getBoundingClientRect()
  const { lo, hi } = bounds(anchor)
  const below = innerHeight - r.bottom - GAP - EDGE
  const above = r.top - GAP - EDGE
  if (refit) {
    k.w = Math.min(Math.max(r.width, MIN_W, k.nw), hi - lo)
    k.up = k.nh > below && above > below
  }
  const room = Math.max(k.up ? above : below, 120)
  const start = r.left + r.right > lo + hi ? r.right - k.w : r.left
  pop.classList.toggle('up', k.up)
  Object.assign(pop.style, {
    width: k.w + 'px',
    left: Math.min(Math.max(start, lo), hi - k.w) + 'px',
    top: k.up ? '' : r.bottom + GAP + 'px',
    bottom: k.up ? innerHeight - r.top + GAP + 'px' : '',
    maxHeight: room + 'px',
    minHeight: k.up ? Math.min(k.nh, room) + 'px' : '',
  })
}

export function SelectPop({ anchor, label, onClose, children }) {
  const veil = useRef(null)
  const box = useRef(null)
  const keep = useRef(null)

  useLayoutEffect(() => {
    place(box.current, anchor.current, keep)
  })

  useLayoutEffect(() => {
    const node = veil.current
    return () => leaveGhost(node)
  }, [])

  useLayoutEffect(() => {
    const pop = box.current
    const redo = () => place(pop, anchor.current, keep)
    const refit = () => place(pop, anchor.current, keep, true)
    const onScroll = (e) => {
      if (!pop.contains(e.target)) redo()
    }
    addEventListener('resize', refit)
    document.addEventListener('scroll', onScroll, true)
    return () => {
      removeEventListener('resize', refit)
      document.removeEventListener('scroll', onScroll, true)
    }
  }, [anchor])

  useEffect(() => {
    const pop = box.current
    const field = !coarsePointer() && pop.querySelector('input')
    const row = pop.querySelector('.msrow.sel:not([aria-disabled=true])') || pop.querySelector('.msrow:not([aria-disabled=true])')
    const target = field || row || pop
    target.focus()
  }, [])

  return createPortal(
    <div
      ref={veil}
      className="selov"
      onMouseDown={(e) => {
        if (e.target === e.currentTarget) onClose()
      }}
      onKeyDown={(e) => {
        if (e.key === 'Escape') {
          e.stopPropagation()
          onClose()
        } else if (e.key === 'Tab') {
          e.stopPropagation()
          trapTab(e, box.current)
        }
      }}
    >
      <div ref={box} className="selpop" role="dialog" aria-modal="true" aria-label={label} tabIndex={-1}>
        {children}
      </div>
    </div>,
    document.body
  )
}

export default function Select({ items, value, placeholder, onChange, id, textDir, triggerContent, ...aria }) {
  const [open, setOpen] = useState(false)
  const [q, setQ] = useState('')
  const buttonRef = useRef(null)
  const [focused, setFocused] = useState(null)

  const list = items || []
  const cur = list.find((x) => String(x.v) === String(value))
  const needle = q.trim().toLowerCase()
  const shown = needle
    ? list.filter((it) =>
        ((it.label || '') + ' ' + (it.sub || '')).toLowerCase().includes(needle)
      )
    : list

  const selectable = shown.filter(it => !it.disabled)
  const tabStop = selectable.find(it => it.v === focused) || selectable.find(it => String(it.v) === String(value)) || selectable[0]
  const close = () => {
    setFocused(null)
    setOpen(false)
    setQ('')
    if (buttonRef.current) buttonRef.current.focus()
  }

  const pick = (v) => {
    close()
    onChange(v)
  }

  return (
    <>
      <button
        ref={buttonRef}
        id={id}
        type="button"
        aria-haspopup="dialog"
        aria-expanded={open ? 'true' : 'false'}
        {...aria}
        className={'msbtn' + (cur ? '' : ' ph') + (open ? ' open' : '')}
        onClick={() => list.length && setOpen(true)}
      >
        {triggerContent ?? <span dir={textDir}>{cur ? (cur.selectedLabel ?? cur.label) : placeholder || T('select')}</span>}
        <span className="cv">
          <Icon name="chev" />
        </span>
      </button>
      {open ? (
        <SelectPop anchor={buttonRef} label={placeholder || T('select')} onClose={close}>
          <div className="sspop" onKeyDown={e => {
            if (!selectable.length || !['ArrowDown', 'ArrowUp', 'Home', 'End'].includes(e.key)) return
            if (e.target.tagName === 'INPUT' && ['Home', 'End'].includes(e.key)) return
            e.preventDefault()
            const rows = [...e.currentTarget.querySelectorAll('[role=radio]:not([aria-disabled=true])')]
            const at = rows.indexOf(document.activeElement)
            const next = e.key === 'Home' ? 0 : e.key === 'End' ? rows.length - 1
              : e.key === 'ArrowDown' ? (at + 1) % rows.length : (Math.max(0, at) + rows.length - 1) % rows.length
            rows[next]?.focus()
          }}>
            {list.length > SEARCH_FROM ? (
              <SearchField
                placeholder={T('search')}
                autoComplete="off"
                value={q}
                onValueChange={setQ}
              />
            ) : null}
            <div className="sspoplist" role="radiogroup">
              {shown.map((it) => (
                <div
                  key={String(it.v)}
                  className={'msrow' + (String(it.v) === String(value) ? ' sel' : '')}
                  {...checkable('radio', String(it.v) === String(value), () => pick(it.v), it.disabled)}
                  tabIndex={it === tabStop ? 0 : -1} onFocus={() => setFocused(it.v)}
                >
                  <span className="mscheck" />
                  <span className="mstx">
                    <span className="msl" dir={textDir}>{it.label}</span>
                    {it.sub ? <span className="mssub">{it.sub}</span> : null}
                  </span>
                </div>
              ))}
            </div>
          </div>
        </SelectPop>
      ) : null}
    </>
  )
}
