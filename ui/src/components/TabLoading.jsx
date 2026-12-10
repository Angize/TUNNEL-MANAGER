import { useEffect, useRef } from 'react'
import { T } from '../i18n/fa.js'
import './tabloading.css'

export default function TabLoading({ label = T('loading'), compact = false }) {
  const box = useRef(null)

  useEffect(() => {
    const el = box.current
    if (!window.IntersectionObserver) {
      el.toggleAttribute('data-visible', true)
      return
    }
    const observer = new IntersectionObserver(([entry]) => {
      el.toggleAttribute('data-visible', entry.intersectionRatio >= 0.01)
    }, { threshold: 0.01 })
    observer.observe(el)
    return () => observer.disconnect()
  }, [])

  return (
    <div ref={box} className={compact ? 'tab-loading compact' : 'tab-loading'} role="status">
      <span className="bspin ink" aria-hidden="true" />
      {label}
    </div>
  )
}
