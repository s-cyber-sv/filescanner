export const MAX_FILE_SIZE = 650 * 1024 * 1024 // 650 MB

const UNITS = ['B', 'KB', 'MB', 'GB', 'TB']

export function formatSize(bytes) {
  let value = bytes
  let unit = 0
  while (value >= 1024 && unit < UNITS.length - 1) {
    value /= 1024
    unit += 1
  }
  const number = value.toLocaleString('es-AR', {
    maximumFractionDigits: unit === 0 ? 0 : 1,
  })
  return `${number} ${UNITS[unit]}`
}

let nextId = 0

/** Convierte un File del navegador en un elemento de la lista. */
export function createFileItem(file, overrides) {
  nextId += 1
  return {
    id: nextId,
    file,
    status: 'pending', // clave de STATUS en components/StatusBadge.jsx
    scanId: null, // id en el backend, una vez enviado
    queued: false, // true desde "Escanear todo" hasta que se envía
    message: null, // detalle opcional: posición, detecciones o motivo del error
    ...overrides,
  }
}
