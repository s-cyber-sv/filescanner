import { createElement } from 'react'
import {
  File,
  FileArchive,
  FileCode,
  FileCog,
  FileImage,
  FileMusic,
  FileSpreadsheet,
  FileText,
  FileVideoCamera,
  Presentation,
} from 'lucide-react'

const ICONS = [
  [FileText, 'pdf doc docx odt rtf txt md'],
  [FileSpreadsheet, 'csv tsv xls xlsx xlsm ods'],
  [Presentation, 'ppt pptx pptm odp'],
  [FileArchive, 'zip rar 7z tar gz tgz bz2 xz iso'],
  [FileImage, 'png jpg jpeg gif webp svg bmp ico tif tiff heic avif'],
  [FileVideoCamera, 'mp4 mkv mov avi webm wmv'],
  [FileMusic, 'mp3 wav ogg flac m4a aac'],
  [FileCode, 'js jsx ts tsx html css json xml yml yaml py java c cpp cs go rs php rb sql'],
  [FileCog, 'exe msi dll bat cmd ps1 sh vbs jar apk deb rpm dmg'],
]

const ICON_BY_EXTENSION = new Map(
  ICONS.flatMap(([icon, extensions]) =>
    extensions.split(' ').map((extension) => [extension, icon]),
  ),
)

export function FileTypeIcon({ name, ...props }) {
  const extension = name.split('.').pop().toLowerCase()
  const icon = ICON_BY_EXTENSION.get(extension) ?? File

  return createElement(icon, { 'aria-hidden': true, ...props })
}
