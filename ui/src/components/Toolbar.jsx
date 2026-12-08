import { useRef, useState, useSyncExternalStore } from 'react'
import { GripIcon } from './Grip.jsx'
import SearchField from './SearchField.jsx'
import { reorderMode, subscribeReorder, toggleReorder } from '../lib/reorder.js'
import { latinNumber } from '../lib/num.js'
import { T } from '../i18n/fa.js'

export default function Toolbar({ value, placeholder, reorder, onSearch }) {
  const [text, setText] = useState(value || '')
  const lastValue = useRef(value)
  const sorting = useSyncExternalStore(subscribeReorder, reorderMode)

  if (lastValue.current !== value) {
    lastValue.current = value
    if ((value || '') !== text.trim()) setText(value || '')
  }

  const change = (raw) => {
    const v = latinNumber(raw)
    setText(v)
    onSearch(v.trim())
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
