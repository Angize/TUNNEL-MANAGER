import { useEffect, useId, useLayoutEffect, useRef } from 'react'
import { createPortal } from 'react-dom'
import Icon from './Icon.jsx'
import { T } from '../i18n/fa.js'
import { coarsePointer, restoreFocus, trapTab } from '../lib/focusTrap.js'
import { confirmBox } from '../lib/dialog.js'
import { leaveGhost } from '../lib/leaveGhost.js'
import { EASE_OUT, reducedMotion } from '../lib/motion.js'
import { formRows } from '../lib/formRows.js'
import { stepFor } from '../lib/riseIn.js'
import { SwapRoot } from '../lib/revealSwap.js'
import { refitToasts } from '../lib/toast.js'

const ROW_STEP_MS = 30
const ROW_SPAN_MS = 330

const open = []
let bodyOverflow = ''

function cascadeIn(el, from) {
  if (reducedMotion()) return
  const body = el.querySelector('.mbody')
  const bottom = el.getBoundingClientRect().bottom
  const rows = body ? formRows(body).filter((c) => c.getBoundingClientRect().top < bottom) : []
  const parts = [...(from ? [] : [el.querySelector('.msticky')]), ...rows, el.querySelector('.mfoot')].filter(Boolean)
  const step = stepFor(parts.length, ROW_STEP_MS, ROW_SPAN_MS)
  parts.forEach((part, i) => {
    part.animate([{ opacity: 0, transform: 'translateY(6px)' }, { opacity: 1, transform: 'none' }], {
      duration: 240,
      delay: 80 + i * step,
      easing: EASE_OUT,
      fill: 'backwards',
    })
  })
}

function growFrom(el, was) {
  if (reducedMotion()) return
  const d = el.offsetHeight - was
  if (d > 0) {
    el.animate([{ clipPath: 'inset(' + d / 2 + 'px 0 round 22px)' }, { clipPath: 'inset(0 round 22px)' }], {
      duration: 260,
      easing: EASE_OUT,
    })
  }
  cascadeIn(el, true)
}

export default function Modal({ icon, title, subtitle, footer, onClose, cls, bare, label, loading, closeLabel, protectDraft, children }) {
  const id = useId()
  const titleId = id + 't'
  const box = useRef(null)
  const body = useRef(null)
  const veil = useRef(null)
  const loadedFrom = useRef(0)
  const cascadeOnOpen = useRef(!bare && !loading)
  const closeRef = useRef(onClose)
  const edited = useRef(false)
  const confirming = useRef(false)
  const dismiss = async () => {
    if (confirming.current) return
    if (protectDraft && edited.current) {
      confirming.current = true
      const discard = await confirmBox('تغییرهای این فرم ذخیره نشده‌اند. فرم بسته شود؟', 'بستن بدون ذخیره')
      confirming.current = false
      if (!discard) return
    }
    onClose()
  }
  closeRef.current = dismiss

  useEffect(() => {
    const opener = document.activeElement
    if (!open.length) {
      bodyOverflow = document.body.style.overflow
      document.body.style.overflow = 'hidden'
    }
    open.push(id)
    const onKey = (e) => {
      if (open[open.length - 1] !== id || document.querySelector('.dlgov:not(.leaving)')) return
      if (e.key === 'Escape') {
        e.stopImmediatePropagation()
        closeRef.current()
        return
      }
      trapTab(e, box.current)
    }
    document.addEventListener('keydown', onKey)
    const field = !coarsePointer() && box.current && box.current.querySelector('input,select,textarea')
    if (field) field.focus()
    else if (box.current) box.current.focus()
    refitToasts()
    return () => {
      const i = open.indexOf(id)
      if (i >= 0) open.splice(i, 1)
      document.removeEventListener('keydown', onKey)
      if (!open.length) document.body.style.overflow = bodyOverflow
      restoreFocus(opener)
      refitToasts()
    }
  }, [id])

  useLayoutEffect(() => {
    if (coarsePointer()) return undefined
    const node = veil.current
    return () => leaveGhost(node)
  }, [])

  useLayoutEffect(() => {
    if (cascadeOnOpen.current && box.current) cascadeIn(box.current)
  }, [])

  useLayoutEffect(() => {
    const el = box.current
    if (!el) return
    if (loading) {
      loadedFrom.current = el.offsetHeight
      return
    }
    const was = loadedFrom.current
    if (!was) return
    loadedFrom.current = 0
    const field = !coarsePointer() && el.querySelector('input,select,textarea')
    if (field) field.focus()
    growFrom(el, was)
    refitToasts()
  }, [loading])

  return createPortal(
    <div
      ref={veil}
      className="modalov"
      onMouseDown={(e) => {
        if (e.target === e.currentTarget) dismiss()
      }}
    >
      <div
        className={'modal wide' + (cls ? ' ' + cls : '')}
        ref={box}
        role="dialog"
        aria-modal="true"
        aria-labelledby={bare ? undefined : titleId}
        aria-label={bare ? label : undefined}
        tabIndex={-1}
      >
        {bare ? (
          children
        ) : (
          <>
            <div className="msticky">
              {icon ? (
                <span className="medi" aria-hidden="true">
                  <Icon name={icon} />
                </span>
              ) : null}
              <div className="ttl">
                <h3 id={titleId}>{title}</h3>
                {subtitle ? <div className="sb">{subtitle}</div> : null}
              </div>
              <button type="button" className="mx" title={closeLabel} aria-label={closeLabel || T('close')} onClick={dismiss}>
                <Icon name="x" />
              </button>
            </div>
            <div className="mbody" ref={body}
              onChangeCapture={e => { if (!e.target.closest('.search-field')) edited.current = true }}
              onClickCapture={e => { if (e.target.closest('[role=radio],[role=switch],[role=checkbox],.stepper button')) edited.current = true }}>
              <SwapRoot value={body}>{children}</SwapRoot>
            </div>
            {footer ? <div className="mfoot" onClickCapture={e => {
              const button = e.target.closest('button.ghost')
              if (protectDraft && edited.current && button?.textContent.trim() === T('cancel')) {
                e.stopPropagation()
                dismiss()
              }
            }}>{footer}</div> : null}
          </>
        )}
      </div>
    </div>,
    document.body
  )
}
