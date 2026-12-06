export const other = (path, node) => !path ? '' : path.a_node === node ? path.b_node : path.b_node === node ? path.a_node : ''
export const at = (data, id) => data.nodes.find(n => n.id === id)?.name || id

export function carrier(path, from) {
  return path.a_node === from ? path.a_carrier : path.b_carrier
}

export function pathIP(path, node) {
  return path.a_node === node ? path.a_ip : path.b_ip
}
