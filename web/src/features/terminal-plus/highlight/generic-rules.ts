// Vendor-neutral highlight rules: a verbatim copy of `highlight.rules` in vendor-profiles/common.yaml
// (a vitest keeps the two identical). Used when the vendor is unknown or the lookup fails.
import type { HighlightRule } from '../api';

export const GENERIC_RULES: HighlightRule[] = [
  { class: 'prompt', pattern: "^([A-Za-z][\\w.@-]*(?:\\s?\\([^)]*\\))?\\s?[#>$])(?: |$)", group: 1 },
  { class: 'error', pattern: "\\b(?:login incorrect|login failed|authentication failed|access denied|permission denied|command fail(?:ed)?(?:\\. return code -?\\d+)?|unknown action \\d+|command parse error|value parse error|entry not found|invalid input|(?:incomplete|ambiguous|unknown|unrecognized|invalid) command|syntax error|error|failed|failure|fatal|panic|denied|refused|unreachable|invalid)\\b", flags: 'i' },
  { class: 'error', pattern: "^\\s*% ?(?:invalid|incomplete|ambiguous|unknown|unrecognized|bad|wrong|too many)\\b.*$", flags: 'i' },
  { class: 'warning', pattern: "\\b(?:warning|warn|deprecated|timeout|timed out|retrying|caution|attention)\\b", flags: 'i' },
  { class: 'comment', pattern: "^\\s*(?:[#!]|/\\*).*$" },
  { class: 'section', pattern: "^(?:[A-Za-z][\\w.@-]*(?:\\s?\\([^)]*\\))?\\s?[#>$] *)?\\s*config\\s+([a-z][\\w-]*(?:\\s+[\\w-]+)*)\\s*$", group: 1 },
  { class: 'keyword', pattern: "^(?:[A-Za-z][\\w.@-]*(?:\\s?\\([^)]*\\))?\\s?[#>$] *)?\\s*((?:no |default )?(?:configure terminal|conf t|configure|config|edit|set|unset|append|unappend|select|unselect|next|end|abort|show|get|diagnose|execute|exit|quit|commit|rollback|delete|deactivate|activate|enable|disable|shutdown|interface|router|copy|write|reload|ping|traceroute|clear|debug|undo|return))\\b", group: 1 },
  { class: 'key', pattern: "^(?:[A-Za-z][\\w.@-]*(?:\\s?\\([^)]*\\))?\\s?[#>$] *)?\\s*(?:set|unset|append|unappend)\\s+([A-Za-z][\\w-]*)", group: 1 },
  { class: 'key', pattern: "^\\s*([A-Za-z][A-Za-z0-9_-]*(?: [A-Za-z][A-Za-z0-9_-]*){0,3}) *:(?: |$)", group: 1 },
  { class: 'string', pattern: "\"[^\"\\n]*\"" },
  { class: 'mac', pattern: "\\b(?:[0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}\\b" },
  { class: 'mac', pattern: "\\b[0-9a-fA-F]{4}\\.[0-9a-fA-F]{4}\\.[0-9a-fA-F]{4}\\b" },
  { class: 'ipv6', pattern: "(?:^|[^\\w.])((?:(?:[0-9a-fA-F]{1,4}:){3,7}[0-9a-fA-F]{1,4}|(?:[0-9a-fA-F]{1,4}:){1,6}:(?:[0-9a-fA-F]{1,4}(?::[0-9a-fA-F]{1,4}){0,5})?|::[0-9a-fA-F]{1,4}(?::[0-9a-fA-F]{1,4}){0,5})(?:/\\d{1,3})?)(?:$|[^\\w:])", group: 1 },
  { class: 'cidr', pattern: "(?:^|[^\\w.])((?:25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)(?:\\.(?:25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)){3}/\\d{1,2})(?:$|[^\\w./]|\\.(?: |$))", group: 1 },
  { class: 'ip', pattern: "(?:^|[^\\w.])((?:25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)(?:\\.(?:25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)){3})(?:$|[^\\w./]|\\.(?: |$))", group: 1 },
  { class: 'interface', pattern: "\\b(?:(?:Ten|TwentyFive|Forty|Hundred)?Gigabit ?Ethernet|GigE|FastEthernet|Ethernet|Port-?channel|Vlan|Loopback|Tunnel|Management|Gi|Te|Fa|Eth|Et|Po|Lo|Vl|Tu|Fo|Hu|ge-|xe-|et-|fe-|ae|port|wan|lan|dmz|internal|mgmt|lag|trunk)\\d+(?:[/.:]\\d+)*\\b", flags: 'i' },
  { class: 'range', pattern: "(?:^|[^\\w.-])(\\d{1,5}(?:-\\d{1,5})?(?:,\\d{1,5}(?:-\\d{1,5})?)+|\\d{1,5}-\\d{1,5})(?:$|[^\\w.-])", group: 1 },
  { class: 'number', pattern: "(?:^|[^\\w.:/-])(\\d+(?:\\.\\d+)?)(?:$|[^\\w.:/-])", group: 1 },
  { class: 'enabled', pattern: "\\b(?:enable|enabled|up|active|established|connected|forwarding|online|ready|success|succeeded|ok|accept)\\b", flags: 'i' },
  { class: 'disabled', pattern: "\\b(?:disable|disabled|down|inactive|err-disabled|errdisabled|notconnect|blocked|shutdown|offline|deny|drop)\\b", flags: 'i' },
];
