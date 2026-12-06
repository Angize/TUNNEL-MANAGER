export const other = (path, node) => !path ? '' : path.a_node === node ? path.b_node : path.b_node === node ? path.a_node : ''
export const at = (data, id) => data.nodes.find(n => n.id === id)?.name || id

export function laneHeading(ingressName, towardIngress) {
  return towardIngress
    ? { label: 'آپلود به ' + ingressName, icon: 'upload' }
    : { label: 'دانلود از ' + ingressName, icon: 'download' }
}

export function carrier(path, from) {
  if (path.a_node === from) return path.a_carrier
  if (path.b_node === from) return path.b_carrier
  return ''
}

export function pathIP(path, node) {
  if (path.a_node === node) return path.a_ip
  if (path.b_node === node) return path.b_ip
  return ''
}
