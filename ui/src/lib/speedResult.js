import { T, TF } from '../i18n/fa.js'
import { fmtRate, num } from './num.js'

export default function speedResult(d, title = T('speed_done'), note = T('speed_note')) {
  const up = num(d.up_mbit)
  const down = num(d.down_mbit)
  return {
    cls: up > 0 && down > 0 ? 'ok' : 'err',
    speed: {
      title, note,
      how: TF('speed_how', { s: num(d.secs), u: num(d.up_streams), d: num(d.down_streams) }),
      down: fmtRate(down * 1e6),
      up: fmtRate(up * 1e6),
    },
  }
}
