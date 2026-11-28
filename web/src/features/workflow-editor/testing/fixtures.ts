// Fixtures shared by tests and the dev mock backend (never imported by app code).
// CATALOG mirrors workflow.Catalog() in internal/app/workflow/catalog.go.

import type { Definition, JSONSchema, Macro, NodeSpec, Schedule } from '../types';

type Obj = Record<string, JSONSchema>;
const str = (description: string): JSONSchema => ({ type: 'string', description });
const strEnum = (description: string, ...vals: string[]): JSONSchema => ({ type: 'string', description, enum: vals });
const dur = (d: string): JSONSchema => ({ type: ['string', 'number'], description: d + ' (Go duration like "30s" or seconds)' });
const bool = (description: string): JSONSchema => ({ type: ['boolean', 'string'], description });
const int = (description: string): JSONSchema => ({ type: ['integer', 'string'], description });
const map = (description: string): JSONSchema => ({ type: 'object', description });
const list = (description: string): JSONSchema => ({ type: 'array', items: { type: 'string' }, description });
const schema = (properties: Obj, ...required: string[]): JSONSchema => ({ type: 'object', properties, additionalProperties: false, ...(required.length ? { required } : {}) });
const target: Obj = {
  session_id: str('Broker session id'),
  device: str('Device id (resolved to a session)'),
  device_group: str('Device group id (runs on every member)'),
  parallelism: int('Max concurrent devices for groups (default 4)'),
};

const node = (type: string, title: string, category: string, description: string, params: JSONSchema, outputs: string[], extra: Partial<NodeSpec> = {}): NodeSpec => ({
  type,
  title,
  category,
  description,
  idempotent: false,
  terminal: false,
  params,
  outputs,
  ...extra,
});

export const CATALOG: NodeSpec[] = [
  node('approval', 'Approval', 'human', 'Pause until an operator approves in the approval queue; denial or expiry fails the step.', schema({ message: str('What is being approved'), device: str('Related device'), timeout: dur('Expiry (default 1h)'), context: map('Context shown to the approver') }, 'message'), ['approval_id', 'state'], { idempotent: true }),
  node('branch', 'Branch', 'flow', "Select the first branch whose 'when' is truthy (else 'default'); other branches' steps are skipped.", schema({ branches: { type: 'array', items: { type: 'object', required: ['name', 'when'], properties: { name: str('Branch name'), when: str('Expression'), steps: list('Step ids') } } }, default: list('Step ids of the default branch') }, 'branches'), ['branch'], { idempotent: true }),
  node('condition', 'Condition', 'flow', 'Evaluate an expression; steps listed in the non-selected of then/else are skipped.', schema({ expression: str('Expression, e.g. steps.ping.outputs.success == true'), then: list('Step ids run when true'), else: list('Step ids run when false') }, 'expression'), ['result', 'branch'], { idempotent: true }),
  node('config_capture', 'Capture config', 'terminal', 'Capture the running configuration with the vendor procedure and store it as a file.', schema({ device: str('Device id'), session_id: str('Session id'), method: str('Vendor capture procedure') }), ['path', 'size', 'sha256'], { terminal: true }),
  node('config_deploy', 'Deploy config', 'terminal', 'Apply a stored configuration (with mandatory pre-change backup, verification and rollback).', schema({ device: str('Device id'), session_id: str('Session id'), config_path: str('Config file in the store'), verify: list('Verification checks'), rollback: bool('Roll back on failed verification (default true)') }, 'config_path'), ['backup_path', 'applied', 'verified', 'rolled_back', 'commands'], { terminal: true }),
  node('delay', 'Delay', 'flow', 'Alias of wait.', schema({ duration: dur('Duration') }, 'duration'), ['waited'], { idempotent: true }),
  node('fail', 'Fail', 'flow', 'Fail the step (and the run, unless handled) with a message.', schema({ message: str('Failure message') }), [], { idempotent: true }),
  node('file_transfer', 'File transfer', 'service', 'TFTP/FTP/SFTP/SCP client transfer between the file store and a device.', schema({ protocol: strEnum('Protocol', 'tftp', 'ftp', 'sftp', 'scp'), direction: strEnum('get = device to store, put = store to device', 'get', 'put'), host: str('Remote host'), port: int('Remote port'), username: str('User'), password: str('Password (use a secret input)'), remote_path: str('Remote path'), local_path: str('Path in the file store'), interface: str('Source interface'), timeout: dur('Timeout') }, 'protocol', 'direction', 'host', 'remote_path', 'local_path'), ['bytes', 'local_path', 'sha256']),
  node('join', 'Join', 'flow', 'Wait for dependencies: all, any, or n_of_m.', schema({ mode: strEnum('Join mode', 'all', 'any', 'n_of_m'), n: int('Required successes for n_of_m') }), ['mode', 'succeeded'], { idempotent: true }),
  node('macro', 'Run macro', 'terminal', 'Run a stored or inline expect-like macro on a session, device or device group.', schema({ ...target, macro_id: str('Stored macro id'), macro: map('Inline macro definition'), vars: map('Macro variable overrides'), inputs: map('Values visible to macro templates as inputs.*') }), ['status', 'vars', 'output', 'session_id', 'device', 'results', 'succeeded', 'failed'], { terminal: true }),
  node('network_tool', 'Network tool', 'service', 'Run a network tool (ping, traceroute, dns, port_check, ...).', schema({ tool: str('Tool name'), target: str('Target host/IP'), interface: str('Source interface'), args: map('Tool arguments'), timeout: dur('Timeout') }, 'tool'), ['success', 'output', 'data']),
  node('notify', 'Notify', 'service', 'Send a webhook/ntfy notification.', schema({ channel: str('Notifier target id'), title: str('Title'), message: str('Message'), severity: strEnum('Severity', 'info', 'notice', 'warning', 'error', 'critical'), data: map('Extra data') }, 'message'), ['sent']),
  node('parallel', 'Parallel', 'flow', 'Fan-out marker: steps depending on it run in parallel (bounded by the run\'s concurrency).', schema({}), [], { idempotent: true }),
  node('script', 'Run script', 'service', 'Run a library shell/Python script; non-zero exit fails the step.', schema({ script_id: str('Script id'), args: map('Script parameters'), timeout: dur('Timeout') }, 'script_id'), ['exit_code', 'stdout', 'stderr', 'outputs']),
  node('send_expect', 'Send and expect', 'terminal', 'Send one line and optionally wait for a regex (or literal) in the output.', schema({ ...target, text: str('Text to send'), expect: str('Pattern to wait for'), regex: bool('Pattern is a regex (default true)'), timeout: dur('Wait timeout (default 30s)'), newline: bool('Append newline (default true)'), newline_sequence: str('Newline sequence (default \\r)'), secret: bool('Mask the sent text in transcripts') }, 'text'), ['status', 'output', 'match', 'session_id', 'device', 'results'], { terminal: true }),
  node('set_variable', 'Set variable', 'data', 'Set run variables (vars.*) from expressions.', schema({ vars: map('Variables to set'), name: str('Single variable name'), value: { description: 'Single variable value' } }), [], { idempotent: true }),
  node('sub_workflow', 'Sub-workflow', 'flow', 'Run another workflow inline and wait for it.', schema({ workflow_id: str('Workflow id'), inputs: map('Child inputs') }, 'workflow_id'), ['run_id', 'status', 'vars', 'steps']),
  node('wait', 'Wait', 'flow', 'Wait for a fixed duration.', schema({ duration: dur('Duration') }, 'duration'), ['waited'], { idempotent: true }),
];

export function sampleWorkflow(): Definition {
  return {
    id: 'fortigate-recover',
    name: 'FortiGate recover and verify',
    description: 'Reboot over console, wait for login, read the mgmt IP and ping it.',
    inputs: [
      { name: 'device', type: 'device', required: true, label: 'Device' },
      { name: 'admin_pass', type: 'secret', required: true },
      { name: 'mgmt_iface', type: 'interface', default: 'eth0' },
      { name: 'boot_timeout', type: 'timeout', default: '6m' },
      { name: 'verify_ping', type: 'boolean', default: true },
    ],
    vars: { attempts: 0 },
    steps: [
      { id: 'reboot', name: 'Reboot', type: 'send_expect', params: { device: '${inputs.device}', text: 'execute reboot', expect: '\\(y/n\\)' } },
      { id: 'confirm', type: 'send_expect', depends_on: ['reboot'], params: { device: '${inputs.device}', text: 'y', expect: 'login:', timeout: '${inputs.boot_timeout}' }, on_failure: 'goto', goto: 'notify_fail' },
      { id: 'read_ip', type: 'send_expect', depends_on: ['confirm'], params: { device: '${inputs.device}', text: 'show system interface mgmt', expect: 'set ip (\\d+\\.\\d+\\.\\d+\\.\\d+)' }, outputs: { mgmt_ip: "${capture(result.output, 'set ip (\\\\S+)')}" } },
      { id: 'check', type: 'condition', depends_on: ['read_ip'], params: { expression: 'inputs.verify_ping', then: ['ping'], else: ['skip_note'] } },
      { id: 'ping', type: 'network_tool', depends_on: ['check'], params: { tool: 'ping', target: '${steps.read_ip.outputs.mgmt_ip}', interface: '${inputs.mgmt_iface}' }, retry: { max: 3, backoff: '10s', factor: 2 } },
      { id: 'skip_note', type: 'set_variable', depends_on: ['check'], params: { name: 'skipped_ping', value: true } },
      { id: 'notify_ok', type: 'notify', depends_on: ['ping', 'skip_note'], condition: "steps.ping.status != 'failed'", params: { channel: 'lab-ntfy', message: 'recovered at ${steps.read_ip.outputs.mgmt_ip}' } },
      { id: 'notify_fail', type: 'notify', params: { channel: 'lab-ntfy', message: 'device did not return to login prompt', severity: 'error' } },
    ],
    ui: {},
  };
}

export function sampleMacro(): Macro {
  return {
    id: 'fortinet-login',
    name: 'FortiGate login',
    vendor: 'fortinet',
    default_timeout: '10s',
    vars: { user: 'admin' },
    steps: [
      { op: 'send', text: '' },
      { op: 'wait_for', pattern: 'login:', timeout: '10s' },
      { op: 'send', text: '${vars.user}' },
      { op: 'wait_for', pattern: 'Password:' },
      { op: 'send', text: '${inputs.password}', secret: true },
      {
        op: 'expect_any',
        cases: [
          { pattern: '[#$] $', regex: true },
          { pattern: 'Login incorrect', action: 'fail', message: 'bad credentials' },
          { pattern: '--More--', action: 'send', send: ' ' },
        ],
      },
    ],
  };
}

export function sampleSchedule(): Schedule {
  return { id: 'sch-1', name: 'Nightly backup', workflow_id: 'fortigate-recover', enabled: true, kind: 'cron', cron: '30 2 * * 1-5', timezone: 'UTC', inputs: { device: 'd-1' }, run_count: 3, missed_count: 0 };
}
