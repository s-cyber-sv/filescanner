import { useId, useState } from 'react'
import { X } from 'lucide-react'
import { FileDetail } from '@/components/FileDetail'
import { FileTypeIcon } from '@/components/FileTypeIcon'
import { StatusBadge } from '@/components/StatusBadge'
import { Button } from '@/components/ui/button'
import { Progress } from '@/components/ui/progress'
import { formatSize } from '@/lib/files'

const WITH_DETAIL = ['clean', 'suspicious', 'malicious']

export function FileRow({ item, onRemove }) {
  const { file, scanId, status, message } = item
  const [isOpen, setIsOpen] = useState(false)
  const detailId = useId()
  const hasDetail = WITH_DETAIL.includes(status)
  const showDetail = hasDetail && isOpen

  const summary = (
    <>
      <FileTypeIcon
        name={file.name}
        strokeWidth={1.5}
        className="size-6 shrink-0 text-muted-foreground"
      />
      <span className="block min-w-0 flex-1">
        <span className="block truncate font-medium" title={file.name}>
          {file.name}
        </span>
        <span className="block text-xs text-muted-foreground">
          {formatSize(file.size)}
          {message && ` · ${message}`}
        </span>
        {status === 'scanning' && (
          <Progress
            value={null} // indeterminado: VirusTotal no informa el avance
            aria-label={`Escaneando ${file.name}`}
            className="mt-2 *:data-[slot=progress-indicator]:transform-none! *:data-[slot=progress-indicator]:animate-pulse *:data-[slot=progress-indicator]:bg-blue-400"
          />
        )}
      </span>
      <StatusBadge status={status} />
    </>
  )
  const summaryClass = 'flex min-w-0 flex-1 items-center gap-3 py-3 pl-4'

  return (
    <li>
      <div className="flex items-center gap-3 pr-4 transition-colors hover:bg-muted/40">
        {hasDetail ? (
          <button
            type="button"
            aria-expanded={showDetail}
            aria-controls={showDetail ? detailId : undefined}
            className={`${summaryClass} cursor-pointer rounded-lg text-left outline-none focus-visible:ring-3 focus-visible:ring-ring/50 focus-visible:ring-inset`}
            onClick={() => setIsOpen(!isOpen)}
          >
            {summary}
          </button>
        ) : (
          <div className={summaryClass}>{summary}</div>
        )}
        <Button
          variant="ghost"
          size="icon-lg"
          className="text-muted-foreground"
          aria-label={`Quitar ${file.name}`}
          disabled={status === 'scanning'}
          onClick={() => onRemove(item)}
        >
          <X />
        </Button>
      </div>
      {showDetail && <FileDetail id={detailId} scanId={scanId} />}
    </li>
  )
}
