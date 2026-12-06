import Icon from './Icon.jsx'

export default function ActBtn({ cls, title, icon, busy, locked, expanded, style, onClick }) {
  return (
    <button
      type="button"
      className={'act' + (cls ? ' ' + cls : '')}
      title={title}
      aria-label={title}
      style={style}
      disabled={!!locked}
      aria-busy={!!busy}
      aria-expanded={expanded}
      onClick={onClick}
    >
      {busy ? <span className="bspin ink sm" /> : <Icon name={icon} />}
    </button>
  )
}
