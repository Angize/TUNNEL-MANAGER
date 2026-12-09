import { useCallback, useEffect, useLayoutEffect, useRef } from 'react'
import PageHead from './PageHead.jsx'
import { SkelBlocks } from './Skeleton.jsx'
import { T } from '../i18n/fa.js'
import { num } from '../lib/num.js'
import { useSummary } from '../state/SummaryContext.jsx'
import { reducedMotion } from '../lib/motion.js'
import './tabpager.css'

const SETTLE_MS = 120
const HAS_SCROLLEND = typeof window !== 'undefined' && 'onscrollend' in window

function slide(el, left, smooth) {
  if (smooth && !reducedMotion()) el.scrollTo({ left, behavior: 'smooth' })
  else el.scrollLeft = left
}

function pageTop(el) {
  let top = 0
  for (let node = el; node; node = node.offsetParent) top += node.offsetTop
  return top
}

function placePreview(el, top = pageTop(el)) {
  const depth = Math.max(0, Math.ceil(window.scrollY - top))
  const value = depth + 'px'
  if (el.style.getPropertyValue('--tab-depth') === value) return
  el.toggleAttribute('data-deep', depth > 0)
  el.style.setProperty('--tab-depth', value)
}

export default function TabPager({ titleKey, kinds, kind, onKind, snug, nested, active = true }) {
  const { counts } = useSummary()
  const index = Math.max(0, kinds.findIndex((k) => k.id === kind))
  const pager = useRef(null)
  const seg = useRef(null)
  const thumb = useRef(null)
  const dots = useRef(null)
  const sub = useRef(null)
  const panes = useRef([])
  const visited = useRef(new Set())
  if (active) visited.current.add(kind)
  const placed = useRef(false)
  const gesture = useRef(false)
  const lit = useRef(-1)
  const indexRef = useRef(index)

  indexRef.current = index

  const paint = useCallback((f) => {
    const box = seg.current
    const bar = thumb.current
    if (!box || !bar) return
    const buttons = box.querySelectorAll('button')
    const lo = Math.floor(f)
    const hi = Math.min(kinds.length - 1, lo + 1)
    const t = f - lo
    const a = buttons[lo]
    const b = buttons[hi]
    if (!a || !b) return
    const width = a.offsetWidth + (b.offsetWidth - a.offsetWidth) * t + 'px'
    bar.style.transform = 'translateX(' + (a.offsetLeft + (b.offsetLeft - a.offsetLeft) * t) + 'px)'
    if (bar.style.width !== width) bar.style.width = width
    const near = Math.round(f)
    if (near === lit.current) return
    lit.current = near
    buttons.forEach((el, i) => el.classList.toggle('on', i === near))
    if (dots.current) {
      dots.current.querySelectorAll('i').forEach((el, i) => el.classList.toggle('on', i === near))
    }
  }, [kinds])

  const position = useCallback(() => {
    const el = pager.current
    if (!el || !el.clientWidth) return 0
    return Math.min(kinds.length - 1, Math.max(0, Math.abs(el.scrollLeft) / el.clientWidth))
  }, [kinds])

  const target = useCallback((i, width = pager.current.clientWidth) => {
    const rtl = getComputedStyle(pager.current).direction === 'rtl'
    return (rtl ? -1 : 1) * i * width
  }, [])

  const fit = useCallback(() => {
    const el = pager.current
    const pane = panes.current[indexRef.current]
    if (!el || !pane) return
    const top = pageTop(el)
    placePreview(el, top)
    const height = pane.offsetHeight
    let floor = 0
    if (!nested) {
      const innerPager = pane.querySelector('.lpager.nested')
      const header = innerPager ? pageTop(innerPager) : top
      const viewport = window.innerHeight
      const lastAnchor = Math.max(header, top + height - viewport / 2)
      floor = Math.ceil(viewport + Math.min(window.scrollY, lastAnchor) - top)
    }
    const next = Math.max(height, floor) + 'px'
    if (el.style.height === next) return
    el.style.height = next
  }, [nested])

  useEffect(() => {
    const el = pager.current
    if (!el) return undefined
    const passive = { passive: true }
    let timer = 0
    let origin = null
    let endedDuringTouch = false
    const commit = () => {
      if (origin) {
        endedDuringTouch = true
        return
      }
      if (!gesture.current) {
        const goal = target(indexRef.current)
        if (Math.abs(el.scrollLeft - goal) >= 2) slide(el, goal, false)
        return
      }
      gesture.current = false
      const near = Math.round(position())
      if (near !== indexRef.current && kinds[near]) onKind(kinds[near].id)
      else if (Math.abs(el.scrollLeft - target(near)) >= 2) slide(el, target(near), true)
    }
    const later = () => {
      clearTimeout(timer)
      timer = setTimeout(commit, SETTLE_MS)
    }
    let frame = 0
    const scroll = () => {
      endedDuringTouch = false
      if (origin) gesture.current = true
      if (!frame) {
        frame = requestAnimationFrame(() => {
          frame = 0
          paint(position())
        })
      }
      if (!HAS_SCROLLEND) later()
    }
    const down = e => {
      placePreview(el)
      clearTimeout(timer)
      origin = e.touches[0]
      endedDuringTouch = false
      gesture.current = false
    }
    const wheel = e => {
      if (Math.abs(e.deltaX) <= Math.abs(e.deltaY) && !e.shiftKey) return
      if (!gesture.current) placePreview(el)
      gesture.current = true
    }
    const up = (e) => {
      if (e.touches.length) return
      const end = e.changedTouches[0]
      if (origin && end && Math.abs(end.clientX - origin.clientX) > Math.abs(end.clientY - origin.clientY)) {
        gesture.current = true
      }
      origin = null
      if (!HAS_SCROLLEND) later()
      else if (endedDuringTouch) commit()
    }
    el.addEventListener('scroll', scroll, passive)
    if (HAS_SCROLLEND) el.addEventListener('scrollend', commit, passive)
    el.addEventListener('touchstart', down, passive)
    el.addEventListener('wheel', wheel, passive)
    el.addEventListener('touchend', up, passive)
    el.addEventListener('touchcancel', up, passive)
    return () => {
      clearTimeout(timer)
      cancelAnimationFrame(frame)
      el.removeEventListener('scroll', scroll, passive)
      el.removeEventListener('scrollend', commit, passive)
      el.removeEventListener('wheel', wheel, passive)
      el.removeEventListener('touchstart', down, passive)
      el.removeEventListener('touchend', up, passive)
      el.removeEventListener('touchcancel', up, passive)
    }
  }, [kinds, onKind, paint, position, target])

  useLayoutEffect(() => {
    const el = pager.current
    if (!el) return
    gesture.current = false
    lit.current = index
    const goal = target(index)
    if (Math.abs(el.scrollLeft - goal) < 2) {
      paint(index)
    } else if (!placed.current || reducedMotion()) {
      el.scrollLeft = goal
      paint(index)
    } else {
      el.scrollTo({ left: goal, behavior: 'smooth' })
    }
    placed.current = true
  }, [index, paint, target])

  useLayoutEffect(() => {
    fit()
    const pane = panes.current[index]
    if (!pane || typeof ResizeObserver === 'undefined') return undefined
    const observer = new ResizeObserver(fit)
    observer.observe(pane)
    if (sub.current) observer.observe(sub.current)
    return () => observer.disconnect()
  }, [index, fit])

  useEffect(() => {
    const el = pager.current
    if (!el || typeof ResizeObserver === 'undefined') return undefined
    let width = el.clientWidth
    const observer = new ResizeObserver(() => {
      if (el.clientWidth !== width) {
        const resting = Math.abs(el.scrollLeft - target(indexRef.current, width)) < 2
        width = el.clientWidth
        slide(el, target(indexRef.current), !resting)
      }
      paint(position())
    })
    observer.observe(el)
    for (const button of seg.current.querySelectorAll('button')) observer.observe(button)
    return () => observer.disconnect()
  }, [paint, position, target])

  useEffect(() => {
    const onResize = () => {
      paint(position())
      fit()
    }
    window.addEventListener('resize', onResize)
    return () => window.removeEventListener('resize', onResize)
  }, [fit, paint, position])

  return (
    <>
      {nested ? null : <PageHead icon={kinds[index].icon} titleKey={titleKey} />}

      <div className={'lseg' + (snug ? ' snug' : '') + (nested ? ' nested' : '')} ref={seg}>
        <span className="lthumb" ref={thumb} />
        {kinds.map((k, i) => (
          <button
            key={k.id}
            type="button"
            className={i === index ? 'on' : ''}
            aria-pressed={i === index}
            onClick={() => onKind(k.id)}
          >
            {T(k.labelKey)}
            {k.count ? <i>{num(counts[k.count])}</i> : null}
          </button>
        ))}
      </div>

      {nested ? null : (
        <>
          <div className="ldots" ref={dots} aria-hidden="true">
            {kinds.map((k, i) => (
              <i key={k.id} className={i === index ? 'on' : ''} />
            ))}
          </div>

          <p className="sub lsub" ref={sub}>
            {T(kinds[index].subKey)}
          </p>
        </>
      )}

      <div className={'lpager' + (nested ? ' nested' : '')} ref={pager}>
        {kinds.map((k, i) => (
          <section
            key={k.id}
            className="lpane"
            ref={(el) => {
              panes.current[i] = el
            }}
            inert={i !== index}
          >
            {visited.current.has(k.id) ? <k.Page active={active && i === index} /> : <SkelBlocks rows={[2, 2]} />}
          </section>
        ))}
      </div>
    </>
  )
}
