import { useRef } from 'react'
import Icon from './Icon.jsx'

export default function SearchField({ value, onValueChange, inputRef, className = 'search', placeholder, ...props }) {
  const local = useRef(null)
  const field = inputRef || local
  function clear() {
    onValueChange('')
    field.current?.focus({ preventScroll: true })
  }
  return <div className="search-field">
    <input ref={field} className={className} aria-label={placeholder} placeholder={placeholder} {...props}
      value={value} onChange={e => onValueChange(e.target.value)} />
    {value && <button type="button" className="search-clear" aria-label="پاک‌کردن جست‌وجو"
      onMouseDown={e => e.preventDefault()} onClick={clear}><Icon name="x" /></button>}
  </div>
}
