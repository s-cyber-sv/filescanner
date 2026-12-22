import { useEffect, useRef, useState } from 'react'
import { createScan, deleteScan, listScans } from '@/lib/api'
import { createFileItem, MAX_FILE_SIZE } from '@/lib/files'

const POLL_INTERVAL = 3000

// Estado del backend -> clave de STATUS en components/StatusBadge.jsx
const STATUS = {
  en_espera: 'pending',
  escaneando: 'scanning',
  limpio: 'clean',
  sospechoso: 'suspicious',
  malicioso: 'malicious',
  error: 'error',
}

function fromScan(scan) {
  let message = scan.error
  if (scan.posicion !== null) message = `Posición ${scan.posicion} en la fila`
  else if (scan.total !== null) message = `${scan.detectados}/${scan.total}`
  return { status: STATUS[scan.estado], message }
}

// Se puede enviar lo que el backend todavía no tiene y no supera el máximo.
const canSend = (item) =>
  !item.scanId && !item.queued && item.file.size <= MAX_FILE_SIZE

const isActive = (item) =>
  item.scanId && (item.status === 'pending' || item.status === 'scanning')

/** Lista de archivos de la pantalla, sincronizada con la fila del backend. */
export function useScanQueue() {
  const [items, setItems] = useState([])
  const [error, setError] = useState(null)
  const latest = useRef(items) // lista al día para el código asíncrono
  const isSending = useRef(false)

  function change(update) {
    latest.current = update(latest.current)
    setItems(latest.current)
  }

  function updateItem(id, changes) {
    change((current) =>
      current.map((item) => (item.id === id ? { ...item, ...changes } : item)),
    )
  }

  const shouldPoll = items.some(isActive)
  useEffect(() => {
    if (!shouldPoll) return
    let stopped = false
    let timer

    async function poll() {
      // Lo que se envíe durante la consulta puede no venir en la respuesta.
      const sent = new Set(latest.current.map((item) => item.scanId))
      try {
        const scans = new Map((await listScans()).map((scan) => [scan.id, scan]))
        if (stopped) return
        setError(null)
        change((current) =>
          current.map((item) => {
            if (!item.scanId || !sent.has(item.scanId)) return item
            const scan = scans.get(item.scanId)
            if (scan) return { ...item, ...fromScan(scan) }
            // La fila vive en memoria: sin scanId se puede volver a enviar.
            return {
              ...item,
              scanId: null,
              status: 'error',
              message: 'El backend se reinició y perdió este escaneo',
            }
          }),
        )
      } catch (failure) {
        if (stopped) return
        setError(failure.message)
      }
      timer = setTimeout(poll, POLL_INTERVAL)
    }

    poll()
    return () => {
      stopped = true
      clearTimeout(timer)
    }
  }, [shouldPoll])

  function addFiles(accepted, rejected) {
    const newItems = [
      ...accepted.map((file) => createFileItem(file)),
      // El tamaño es la única restricción de la zona de carga.
      ...rejected.map(({ file }) =>
        createFileItem(file, {
          status: 'error',
          message: 'Supera los 650 MB',
        }),
      ),
    ]
    change((current) => [...current, ...newItems])
  }

  async function scanAll() {
    setError(null)
    change((current) =>
      current.map((item) =>
        canSend(item)
          ? { ...item, queued: true, status: 'pending', message: null }
          : item,
      ),
    )

    // Un solo envío por vez: lo marcado recién lo toma el bucle en curso.
    if (isSending.current) return
    isSending.current = true
    let item
    while ((item = latest.current.find(({ queued }) => queued))) {
      const { id, file } = item
      updateItem(id, { message: 'Enviando…' })
      try {
        const scanId = await createScan(file)
        if (latest.current.some((other) => other.id === id)) {
          updateItem(id, { scanId, queued: false, message: null })
        } else {
          // Se quitó de la lista mientras se enviaba.
          await deleteScan(scanId).catch(() => {})
        }
      } catch (failure) {
        updateItem(id, {
          queued: false,
          status: 'error',
          message: failure.message,
        })
      }
    }
    isSending.current = false
  }

  async function removeItem({ id, scanId }) {
    if (scanId) {
      try {
        if (!(await deleteScan(scanId))) {
          updateItem(id, { status: 'scanning', message: null })
          return
        }
      } catch (failure) {
        setError(failure.message)
        return
      }
    }
    change((current) => current.filter((item) => item.id !== id))
  }

  function clear() {
    setError(null)
    latest.current
      .filter((item) => item.status !== 'scanning')
      .forEach(removeItem)
  }

  return {
    items,
    error,
    canScan: items.some(canSend),
    canClear: items.some((item) => item.status !== 'scanning'),
    addFiles,
    scanAll,
    removeItem,
    clear,
  }
}
