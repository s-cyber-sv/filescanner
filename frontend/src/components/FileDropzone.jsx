import { Upload } from 'lucide-react'
import { useDropzone } from 'react-dropzone'
import { cn } from '@/lib/utils'
import { MAX_FILE_SIZE } from '@/lib/files'

export function FileDropzone({ onDrop }) {
  const { getRootProps, getInputProps, isDragActive } = useDropzone({
    onDrop,
    multiple: true,
    maxSize: MAX_FILE_SIZE,
  })

  return (
    <div
      {...getRootProps({
        role: 'button',
        'aria-label': 'Elegir archivos para escanear',
        className: cn(
          'flex min-h-64 cursor-pointer flex-col items-center justify-center gap-4 rounded-2xl border border-dashed bg-card px-6 py-10 text-center transition-colors duration-200 outline-none sm:min-h-80',
          'hover:border-muted-foreground/60 focus-visible:border-ring focus-visible:ring-3 focus-visible:ring-ring/50',
          isDragActive && 'border-primary bg-primary/5 hover:border-primary',
        ),
      })}
    >
      <input {...getInputProps()} />
      <Upload
        aria-hidden="true"
        strokeWidth={1.5}
        className={cn(
          'size-10 text-muted-foreground transition-colors duration-200',
          isDragActive && 'text-primary',
        )}
      />
      <div className="space-y-1.5">
        <p className="text-base font-medium sm:text-lg">
          {isDragActive
            ? 'Soltá los archivos acá'
            : 'Arrastrá tus archivos o hacé clic para elegirlos'}
        </p>
        <p className="text-sm text-muted-foreground">
          Cualquier tipo de archivo, hasta 650 MB cada uno
        </p>
      </div>
    </div>
  )
}
