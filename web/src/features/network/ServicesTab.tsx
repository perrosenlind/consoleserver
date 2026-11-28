import { useState } from 'preact/hooks';
import { DnsmasqCard } from './DnsmasqCard';
import { NatCard } from './NatCard';
import { NtpCard } from './NtpCard';
import { SyslogCard } from './SyslogCard';
import { WifiCard } from './WifiCard';

export const SERVICES = [
  { id: 'dhcp', label: 'DHCP & DNS', C: DnsmasqCard },
  { id: 'nat', label: 'NAT / routing', C: NatCard },
  { id: 'wifi', label: 'Wi-Fi AP', C: WifiCard },
  { id: 'ntp', label: 'NTP', C: NtpCard },
  { id: 'syslog', label: 'Syslog', C: SyslogCard },
] as const;

export function ServicesTab({ initial = 'dhcp' }: { initial?: string }) {
  const [id, setId] = useState(initial);
  const s = SERVICES.find((x) => x.id === id) ?? SERVICES[0];
  return (
    <div>
      <div class="seg" role="tablist" aria-label="Service">
        {SERVICES.map((x) => (
          <button role="tab" aria-selected={x.id === s.id} class={x.id === s.id ? 'on' : ''} onClick={() => setId(x.id)}>
            {x.label}
          </button>
        ))}
      </div>
      <s.C key={s.id} />
      <p class="muted small">Temporary services are removed on reboot; persistent ones are restored (§79). Management interfaces are refused or flagged per service.</p>
    </div>
  );
}
