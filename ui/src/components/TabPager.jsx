import { useCallback, useEffect, useLayoutEffect, useRef } from 'react'
import PageHead from './PageHead.jsx'
import { T } from '../i18n/fa.js'
import { num } from '../lib/num.js'
import { useSummary } from '../state/SummaryContext.jsx'
import { EASE_OUT, reducedMotion } from '../lib/motion.js'
import { CASCADE, onScreen, stepFor } from '../lib/riseIn.js'
import './tabpager.css'

const SETTLE_MS = 120
const TRAIL_PX = 30
const TRAIL_MS = 340
const TRAIL_STEP_MS = 40
const TRAIL_SPAN_MS = 280
const HAS_SCROLLEND = typeof window !== 'undefined' && 'onscrollend' in window

function trail(pane, dir) {
  if (!pane) return
  const cards = [...pane.querySelectorAll(CASCADE)].filter(onScreen)
  const step = stepFor(cards.length, TRAIL_STEP_MS, TRAIL_SPAN_MS)
  cards.forEach((el, i) => {
    el.animate([{ transform: 'translateX(' + TRAIL_PX * dir + 'px)' }, { transform: 'none' }], {
      duration: TRAIL_MS,
      delay: 80 + i * step,
      easing: EASE_OUT,
      fill: 'backwards',
    })
  })
}

function slide(el, left, smooth) {
  if (smooth && !reducedMotion()) el.scrollTo({ left, behavior: 'smooth' })
  else el.scrollLeft = left
}

function pageTop(el) {
  let top = 0
  for (let node = el; node; node = node.offsetParent) top += node.offsetTop
  return top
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
  const sized = useRef(false)
  const settle = useRef(0)
  const touching = useRef(false)
  const lit = useRef(-1)
  const indexRef = useRef(index)
  const shown = useRef(index)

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

  const fit = useCallback((glide) => {
    const el = pager.current
    const pane = panes.current[indexRef.current]
    if (!el || !pane) return
    const next = (nested ? pane.offsetHeight : Math.max(pane.offsetHeight, Math.floor(window.innerHeight - pageTop(el)))) + 'px'
    if (el.style.height === next) return
    el.classList.toggle('glide', glide === true)
    el.style.height = next
  }, [nested])

  useEffect(() => {
    const el = pager.current
    if (!el) return undefined
    const passive = { passive: true }
    let gesture = false
    let origin = null
    const commit = () => {
      if (touching.current) return
      if (!gesture) {
        const goal = target(indexRef.current)
        if (Math.abs(el.scrollLeft - goal) >= 2) slide(el, goal, false)
        return
      }
      gesture = false
      const near = Math.round(position())
      if (near !== indexRef.current && kinds[near]) onKind(kinds[near].id)
      else if (Math.abs(el.scrollLeft - target(near)) >= 2) slide(el, target(near), true)
    }
    const later = () => {
      clearTimeout(settle.current)
      settle.current = setTimeout(() => {
        if (!touching.current) commit()
      }, SETTLE_MS)
    }
    let frame = 0
    const scroll = () => {
      if (!frame) {
        frame = requestAnimationFrame(() => {
          frame = 0
          paint(position())
        })
      }
      if (!HAS_SCROLLEND) later()
    }
    const down = e => {
      if (e.target.closest('.lpager') !== el) return
      touching.current = true
      origin = e.touches[0]
      gesture = false
    }
    const move = e => {
      if (!origin || e.touches.length !== 1) return
      const dx = Math.abs(e.touches[0].clientX - origin.clientX)
      const dy = Math.abs(e.touches[0].clientY - origin.clientY)
      if (dx > 8 && dx > dy) gesture = true
    }
    const wheel = e => {
      if (e.target.closest('.lpager') === el && (Math.abs(e.deltaX) > Math.abs(e.deltaY) || e.shiftKey)) gesture = true
    }
    const up = (e) => {
      if (e.touches.length) return
      touching.current = false
      origin = null
      later()
    }
    el.addEventListener('scroll', scroll, passive)
    if (HAS_SCROLLEND) el.addEventListener('scrollend', commit, passive)
    el.addEventListener('touchstart', down, passive)
    el.addEventListener('touchmove', move, passive)
    el.addEventListener('wheel', wheel, passive)
    el.addEventListener('touchend', up, passive)
    el.addEventListener('touchcancel', up, passive)
    return () => {
      clearTimeout(settle.current)
      cancelAnimationFrame(frame)
      el.removeEventListener('scroll', scroll, passive)
      el.removeEventListener('scrollend', commit, passive)
      el.removeEventListener('touchmove', move, passive)
      el.removeEventListener('wheel', wheel, passive)
      el.removeEventListener('touchstart', down, passive)
      el.removeEventListener('touchend', up, passive)
      el.removeEventListener('touchcancel', up, passive)
    }
  }, [kinds, onKind, paint, position, target])

  useLayoutEffect(() => {
    const el = pager.current
    if (!el) return
    lit.current = index
    const goal = target(index)
    if (Math.abs(el.scrollLeft - goal) < 2) {
      paint(index)
    } else if (!placed.current || reducedMotion()) {
      el.scrollLeft = goal
      paint(index)
    } else {
      el.scrollTo({ left: goal, behavior: 'smooth' })
      const rtl = getComputedStyle(el).direction === 'rtl'
      trail(panes.current[index], (index > shown.current ? 1 : -1) * (rtl ? -1 : 1))
    }
    shown.current = index
    placed.current = true
  }, [index, paint, target])

  useLayoutEffect(() => {
    fit(sized.current)
    sized.current = true
    const pane = panes.current[index]
    if (!pane || typeof ResizeObserver === 'undefined') return undefined
    const observer = new ResizeObserver(() => fit(false))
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
            {visited.current.has(k.id) && <k.Page active={active && i === index} />}
          </section>
        ))}
      </div>
    </>
  )
}
