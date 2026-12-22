import { FileDropzone } from '@/components/FileDropzone'
import { FileRow } from '@/components/FileRow'
import { Button } from '@/components/ui/button'
import { Card } from '@/components/ui/card'
import { ScrollArea } from '@/components/ui/scroll-area'
import { useScanQueue } from '@/lib/useScanQueue'

function App() {
  const {
    items,
    error,
    canScan,
    canClear,
    addFiles,
    scanAll,
    removeItem,
    clear,
  } = useScanQueue()

  return (
    <main className="mx-auto flex w-full max-w-3xl flex-col gap-6 px-4 py-10 sm:px-6 sm:py-16">
      <header className="space-y-2 text-center">
        <h1 className="text-3xl font-semibold tracking-tight sm:text-4xl">
          File Scanner
        </h1>
        <p className="text-muted-foreground">
          Cargá tus archivos y revisá si son seguros.
        </p>
      </header>

      <FileDropzone onDrop={addFiles} />

      <section aria-label="Archivos cargados" className="space-y-4">
        <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
          <p className="text-sm text-muted-foreground" aria-live="polite">
            Total de archivos:{' '}
            <span className="font-medium text-foreground tabular-nums">
              {items.length}
            </span>
          </p>
          <div className="grid grid-cols-2 gap-2 sm:flex">
            <Button
              variant="outline"
              size="lg"
              className="px-4"
              disabled={!canClear}
              onClick={clear}
            >
              Limpiar lista
            </Button>
            <Button
              size="lg"
              className="px-4"
              disabled={!canScan}
              onClick={scanAll}
            >
              Escanear todo
            </Button>
          </div>
        </div>

        {error && (
          <p role="alert" className="text-sm text-red-400">
            {error}
          </p>
        )}

        {items.length > 0 && (
          <Card className="gap-0 py-0 ring-border">
            {/* El div interno de Radix usa display: table y rompe el truncado. */}
            <ScrollArea className="*:data-[slot=scroll-area-viewport]:max-h-112 [&_[data-slot=scroll-area-viewport]>div]:block!">
              <ul className="divide-y">
                {items.map((item) => (
                  <FileRow key={item.id} item={item} onRemove={removeItem} />
                ))}
              </ul>
            </ScrollArea>
          </Card>
        )}
      </section>
    </main>
  )
}

export default App
