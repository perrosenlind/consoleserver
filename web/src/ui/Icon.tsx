// Minimal inline stroke icons (16px grid). No icon font, no extra requests.

const P: Record<string, string> = {
  grip: 'M6 4h.01M10 4h.01M6 8h.01M10 8h.01M6 12h.01M10 12h.01',
  gear: 'M8 10.2a2.2 2.2 0 1 0 0-4.4 2.2 2.2 0 0 0 0 4.4ZM13 8l1.3-.9-1.2-2.1-1.5.4-1.1-.7L10 3.2H7.6l-.5 1.5-1.1.7-1.5-.4L3.3 7.1 4.6 8l-1.3.9 1.2 2.1 1.5-.4 1.1.7.5 1.5h2.4l.5-1.5 1.1-.7 1.5.4 1.2-2.1L13 8Z',
  bolt: 'M9 1.5 3.5 9h4L7 14.5 12.5 7h-4L9 1.5Z',
  star: 'M8 1.8l1.9 3.9 4.3.6-3.1 3 .7 4.3L8 11.6l-3.8 2 .7-4.3-3.1-3 4.3-.6L8 1.8Z',
  search: 'M7 12A5 5 0 1 0 7 2a5 5 0 0 0 0 10Zm3.6-1.4L14 14',
  clock: 'M8 14.5A6.5 6.5 0 1 0 8 1.5a6.5 6.5 0 0 0 0 13ZM8 4.5V8l2.5 1.5',
  download: 'M8 2v8m0 0 3-3m-3 3L5 7M2.5 12.5v1h11v-1',
  expand: 'M2.5 6V2.5H6M10 2.5h3.5V6M13.5 10v3.5H10M6 13.5H2.5V10',
  popout: 'M9 2.5h4.5V7M13.5 2.5 7.5 8.5M12 9.5v4H2.5V4h4',
  more: 'M3.5 8h.01M8 8h.01M12.5 8h.01',
  x: 'M3.5 3.5l9 9m0-9-9 9',
  splitRow: 'M2.5 2.5h11v11h-11zM8 2.5v11',
  splitCol: 'M2.5 2.5h11v11h-11zM2.5 8h11',
  grid: 'M2.5 2.5h11v11h-11zM8 2.5v11M2.5 8h11',
  lock: 'M4 7.5h8v6H4zM5.5 7.5V5a2.5 2.5 0 0 1 5 0v2.5',
  unlock: 'M4 7.5h8v6H4zM5.5 7.5V5a2.5 2.5 0 0 1 4.8-1',
  broadcast: 'M8 9.2a1.2 1.2 0 1 0 0-2.4 1.2 1.2 0 0 0 0 2.4ZM5.2 5.2a4 4 0 0 0 0 5.6M10.8 5.2a4 4 0 0 1 0 5.6M3.1 3.1a7 7 0 0 0 0 9.8M12.9 3.1a7 7 0 0 1 0 9.8',
  rec: 'M8 12a4 4 0 1 0 0-8 4 4 0 0 0 0 8Z',
  plus: 'M8 3v10M3 8h10',
  terminal: 'M2.5 3h11v10h-11zM5 6.5l2 1.5-2 1.5M8.5 10h2.5',
  usb: 'M8 1.5v10M8 11.5a1.5 1.5 0 1 0 0 3 1.5 1.5 0 0 0 0-3ZM8 9 4.5 7V5M8 7.5 11.5 6V4M3.8 4h1.4v1.4H3.8zM11.5 2.6l.9 1.4h-1.8z',
  plug: 'M5.5 1.5v3M10.5 1.5v3M3.5 4.5h9V7a4.5 4.5 0 0 1-9 0V4.5ZM8 11.5v3',
  device: 'M1.5 5h13v6h-13zM4 8h.01M6.5 8h.01M9 8h3',
  layers: 'M8 2 1.5 5.5 8 9l6.5-3.5L8 2ZM1.5 8.5 8 12l6.5-3.5M1.5 11.5 8 15l6.5-3.5',
  list: 'M5.5 4h8M5.5 8h8M5.5 12h8M2.5 4h.01M2.5 8h.01M2.5 12h.01',
  pulse: 'M1.5 8.5h3l1.5-4 3 8 1.5-4h4',
  macro: 'M3 3.5h10v9H3zM5.5 6.5h5M5.5 9.5h3',
  flow: 'M3.5 2.5h3v3h-3zM9.5 10.5h3v3h-3zM5 5.5v3a2 2 0 0 0 2 2h2.5',
  network: 'M8 5.5a1.5 1.5 0 1 0 0-3 1.5 1.5 0 0 0 0 3ZM3 13.5a1.5 1.5 0 1 0 0-3 1.5 1.5 0 0 0 0 3ZM13 13.5a1.5 1.5 0 1 0 0-3 1.5 1.5 0 0 0 0 3ZM8 5.5V8M3 10.5 8 8l5 2.5',
  folder: 'M1.5 4h5l1.5 1.5h6.5v8h-13z',
  capture: 'M2.5 12.5 5.5 7l3 3 2-4 3 6.5M2.5 2.5v11h11',
  sliders: 'M3 2.5v11M8 2.5v11M13 2.5v11M1.5 10h3M6.5 5h3M11.5 9h3',
  sun: 'M8 11a3 3 0 1 0 0-6 3 3 0 0 0 0 6ZM8 1v1.5M8 13.5V15M1 8h1.5M13.5 8H15M3 3l1 1M12 12l1 1M3 13l1-1M12 4l1-1',
  moon: 'M13.5 9.5A5.5 5.5 0 0 1 6.5 2.5a5.5 5.5 0 1 0 7 7Z',
  auto: 'M8 14.5A6.5 6.5 0 1 0 8 1.5v13Z',
  refresh: 'M13.5 8A5.5 5.5 0 1 1 11.9 4M13.5 2v3h-3',
  edit: 'M10.5 2.5l3 3-8 8h-3v-3l8-8Z',
  trash: 'M2.5 4h11M6 4V2.5h4V4M4 4l.7 9.5h6.6L12 4',
  copy: 'M5.5 5.5h8v8h-8zM10.5 5.5v-3h-8v8h3',
  eraser: 'M9.5 2.5l4 4-6.5 6.5H4l-2-2 7.5-8.5ZM6 6.5l3.5 3.5M7 13h7',
  identify: 'M8 1.5v2M8 12.5v2M1.5 8h2M12.5 8h2M8 11a3 3 0 1 0 0-6 3 3 0 0 0 0 6Z',
  warn: 'M8 2 14.5 13.5h-13L8 2ZM8 6.5v3.5M8 12h.01',
  info: 'M8 14.5A6.5 6.5 0 1 0 8 1.5a6.5 6.5 0 0 0 0 13ZM8 7.5V11M8 5h.01',
  chevron: 'M6 3.5 10.5 8 6 12.5',
  keyboard: 'M1.5 4h13v8h-13zM4 6.5h.01M6.5 6.5h.01M9 6.5h.01M11.5 6.5h.01M4.5 9.5h7',
};

export type IconName = keyof typeof P;

export function Icon({ name, size = 14, title }: { name: IconName | string; size?: number; title?: string }) {
  const d = P[name] ?? P.info!;
  return (
    <svg class="icon" width={size} height={size} viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.4" stroke-linecap="round" stroke-linejoin="round" aria-hidden={title ? undefined : 'true'} role={title ? 'img' : undefined}>
      {title && <title>{title}</title>}
      <path d={d} />
    </svg>
  );
}
