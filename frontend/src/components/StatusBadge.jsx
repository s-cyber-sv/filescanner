import { Badge } from '@/components/ui/badge'

const STATUS = {
  pending: {
    label: 'En espera',
    className: 'border-zinc-400/20 bg-zinc-400/10 text-zinc-400',
  },
  scanning: {
    label: 'Escaneando',
    className: 'border-blue-400/20 bg-blue-400/10 text-blue-400',
  },
  clean: {
    label: 'Limpio',
    className: 'border-emerald-400/20 bg-emerald-400/10 text-emerald-400',
  },
  suspicious: {
    label: 'Sospechoso',
    className: 'border-amber-400/20 bg-amber-400/10 text-amber-400',
  },
  malicious: {
    label: 'Malicioso',
    className: 'border-red-400/20 bg-red-400/10 text-red-400',
  },
  error: {
    label: 'Error',
    className: 'border-violet-400/20 bg-violet-400/10 text-violet-400',
  },
}

export function StatusBadge({ status }) {
  const { label, className } = STATUS[status]

  return (
    <Badge variant="outline" className={className}>
      {label}
    </Badge>
  )
}
