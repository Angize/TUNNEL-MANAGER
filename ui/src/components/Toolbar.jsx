import { useEffect, useRef, useState, useSyncExternalStore } from 'react'
import { GripIcon } from './Grip.jsx'
import SearchField from './SearchField.jsx'
import { reorderMode, subscribeReorder, toggleReorder } from '../lib/reorder.js'
import { latinNumber } from '../lib/num.js'
import { T } from '../i18n/fa.js'

const DEBOUNCE = 280

export default function Toolbar({ value, placeholder, reorder, onSearch }) {
  const [text, setText] = useState(value || '')
  const timer = useRef(0)
  const lastValue = useRef(value)
  const sorting = useSyncExternalStore(subscribeReorder, reorderMode)

  if (lastValue.current !== value) {
    lastValue.current = value
    if ((value || '') !== text.trim()) setText(value || '')
  }

  useEffect(() => () => clearTimeout(timer.current), [])

  const change = (raw) => {
    const v = latinNumber(raw)
    setText(v)
    clearTimeout(timer.current)
    if (v) timer.current = setTimeout(() => onSearch(v.trim()), DEBOUNCE)
    else onSearch('')
  }

  return (
    <div className="toolbar">
      <SearchField placeholder={placeholder} value={text} onValueChange={change} />
      {reorder ? (
        <button
          className="reordbtn"
          title={T('reord_t')}
          aria-label={T('reord_t')}
          aria-pressed={sorting}
          onClick={toggleReorder}
        >
          <GripIcon />
        </button>
      ) : null}
    </div>
  )
}
