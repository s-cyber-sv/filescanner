import { useEffect, useState } from 'react'
import { Button } from '@/components/ui/button'
import { getDetail } from '@/lib/api'

const formatDate = (iso) =>
  new Date(iso).toLocaleString('es-AR', {
    dateStyle: 'medium',
    timeStyle: 'short',
  })

function Field({ label, children }) {
  return (
    <div className="space-y-0.5">
      <dt className="text-xs text-muted-foreground">{label}</dt>
      <dd className="wrap-anywhere">{children}</dd>
    </div>
  )
}

function CopyButton({ text }) {
  const [label, setLabel] = useState('Copiar')

  async function handleCopy() {
    try {
      await navigator.clipboard.writeText(text)
      setLabel('Copiado')
    } catch {
      setLabel('No se pudo copiar')
    }
  }

  return (
    <Button
      variant="outline"
      size="xs"
      aria-label={`${label} SHA-256`}
      onClick={handleCopy}
    >
      {label}
    </Button>
  )
}

function DetailContent({ detail }) {
  const { motores, amenaza, tipo_real, ultimo_analisis, sha256, enlace } = detail

  return (
    <>
      <dl className="space-y-3">
        {amenaza !== null && <Field label="Tipo de amenaza">{amenaza}</Field>}
        {tipo_real !== null && (
          <Field label="Tipo real de archivo">{tipo_real}</Field>
        )}
        {ultimo_analisis !== null && (
          <Field label="Último análisis">{formatDate(ultimo_analisis)}</Field>
        )}
        <Field label="SHA-256">
          <span className="mr-2 font-mono text-xs">{sha256}</span>
          <CopyButton text={sha256} />
        </Field>
        {motores !== null && (
          <Field label="Detecciones">
            {motores.length === 0 ? (
              'Ningún motor lo detectó'
            ) : (
              <ul className="space-y-1">
                {motores.map(({ motor, deteccion }) => (
                  <li key={motor}>
                    <span className="font-medium">{motor}</span>
                    {deteccion !== null && (
                      <span className="text-muted-foreground">
                        {' '}
                        · {deteccion}
                      </span>
                    )}
                  </li>
                ))}
              </ul>
            )}
          </Field>
        )}
      </dl>
      <Button asChild variant="outline">
        <a href={enlace} target="_blank" rel="noopener noreferrer">
          Ver informe completo
        </a>
      </Button>
    </>
  )
}

/** Pide el detalle al montarse, o sea, recién cuando se abre. */
export function FileDetail({ id, scanId }) {
  const [detail, setDetail] = useState(null)
  const [error, setError] = useState(null)

  useEffect(() => {
    let closed = false
    getDetail(scanId).then(
      (result) => !closed && setDetail(result),
      (failure) => !closed && setError(failure.message),
    )
    return () => {
      closed = true
    }
  }, [scanId])

  return (
    <div id={id} className="space-y-4 pr-4 pb-4 pl-13 text-sm">
      {error && (
        <p role="alert" className="text-red-400">
          {error}
        </p>
      )}
      {!error && !detail && (
        <p className="text-muted-foreground">Cargando detalle…</p>
      )}
      {detail && <DetailContent detail={detail} />}
    </div>
  )
}
