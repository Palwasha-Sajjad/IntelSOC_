export const primaryActions = {
  block_ip: 'Block IP', kill_process: 'Kill process', lock_user: 'Lock user',
  isolate_host: 'Isolate host', sinkhole_domain: 'Sinkhole domain', scan_endpoint: 'Scan endpoint',
} as const;
export const actionNames = {
  ...primaryActions, unblock_ip: 'Unblock IP', unlock_user: 'Unlock user',
  unisolate_host: 'Remove isolation', unsinkhole_domain: 'Remove sinkhole',
} as const;
export const states = {
  PENDING_APPROVAL: 'Pending approval', APPROVED: 'Authorized', QUEUED: 'Queued',
  DISPATCHED: 'Dispatched', EXECUTING: 'Executing', SUCCEEDED: 'Execution succeeded',
  FAILED: 'Execution failed', NO_OP: 'No action taken', REJECTED: 'Rejected',
  CANCELLED: 'Cancelled', EXPIRED: 'Expired', UNKNOWN: 'Outcome unknown',
} as const;

export type PrimaryAction = keyof typeof primaryActions;
export type ActionType = keyof typeof actionNames;
export type State = keyof typeof states;
export type Criticality = 'low' | 'medium' | 'high';
export type Decision = 'approve' | 'reject' | 'cancel';
export const attemptStates = {
  RESERVED: 'Reserved', ABANDONED: 'Abandoned before dispatch', DISPATCHED: 'Dispatched',
  EXECUTING: 'Executing', SUCCEEDED: 'Verified success', FAILED: 'Verified failure',
  NO_OP: 'Verified no action needed', UNKNOWN: 'Outcome unknown',
} as const;
export const historicalConclusions = {
  postcondition_verified: 'Postcondition verified', already_satisfied: 'Already satisfied',
  execution_failed: 'Execution failed',
} as const;
export const uncertaintyReasons = {
  inconclusive: 'Evidence was inconclusive', lease_expired: 'Execution lease expired without a verified outcome',
} as const;
export interface ResponseAction {
  action_id: string;
  device_id: string;
  incident_id: string | null;
  alert_id: string | null;
  action_type: ActionType;
  authorization_mode: 'manual' | 'approval_based' | 'automatic';
  execution_state: State;
  target_key: string;
  parameters: Record<string, string | number>;
  requested_by: string | null;
  is_recommendation: boolean;
  created_at: string;
  updated_at: string;
  execution_deadline: string;
  mitigation_duration_seconds: number | null;
}

export interface Device {
  device_id: string;
  hostname: string;
  platform: string;
  status: string;
  criticality: Criticality | null;
}

export interface CreateAction {
  device_id: string;
  action_type: PrimaryAction;
  parameters: Record<string, string | number>;
  reason: string;
  execution_deadline: string;
  incident_id?: string;
  alert_id?: string;
  mitigation_duration_seconds?: number;
  directly_authorized: boolean;
}

export const responseTabs = {actions: 'Actions', pending: 'Pending approvals', policies: 'Policy', audit: 'Audit'} as const;
export type ResponseTab = keyof typeof responseTabs;
export const responseHref = (tab: ResponseTab = 'actions') => '/?view=response' + (tab === 'actions' ? '' : '&tab=' + tab);
export const responseAccess = (role: string) => role === 'analyst' || role === 'administrator';
export const adminTab = (tab: ResponseTab) => tab === 'policies' || tab === 'audit';
export function getResponseTab(value: string | null): ResponseTab {
  return value && Object.hasOwn(responseTabs, value) ? value as ResponseTab : 'actions';
}

export const maxOffset = 100000;
export const pageSize = 25;
export const maxDuration = 2147483647;
export const profilePattern = '[a-z][a-z0-9_\\-]{0,63}';
export const uuidPattern = '(?:[0-9a-fA-F]{32}|[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12})';
export const validUuid = (value: string) => new RegExp('^' + uuidPattern + '$').test(value);
const validProfile = (value: string) => new RegExp('^' + profilePattern + '$').test(value);

export const timedActions: ReadonlySet<PrimaryAction> = new Set(['block_ip', 'lock_user', 'isolate_host', 'sinkhole_domain']);

type DraftValues = Record<string, string>;
export function isIP(value: string) {
  if (value.includes(':') && /^[a-fA-F0-9:.]+$/.test(value)) {
    try { return new URL('http://[' + value + ']/').hostname.startsWith('['); }
    catch { return false; }
  }
  const octets = value.split('.');
  return octets.length === 4 && octets.every(octet => /^(0|[1-9][0-9]{0,2})$/.test(octet) && Number(octet) <= 255);
}

export function isDomain(value: string) {
  const labels = value.replace(/\.$/, '').split('.');
  return labels.length >= 2 && labels.join('.').length <= 253 && !/^\d+$/.test(labels.at(-1)!)
    && labels.every(label => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i.test(label));
}

export function isAccount(value: string) {
  const uid = /^uid:([0-9]{1,10})$/i.exec(value);
  if (uid) return Number(uid[1]) < 2 ** 32 - 1;
  if (!/^s-1-[0-9]{1,15}(?:-[0-9]{1,10}){1,15}$/i.test(value)) return false;
  const [authority, ...parts] = value.slice(4).split('-').map(Number);
  return authority < 2 ** 48 && parts.every(part => part < 2 ** 32);
}

export function isExecutable(value: string) {
  if (value.length > 1024 || /[\u0000-\u001f]/.test(value)) return false;
  if (/^[a-z]:[\\/]/i.test(value)) {
    const segments = value.slice(3).split(/[\\/]+/).filter(segment => segment && segment !== '.');
    return segments.length > 0 && segments.every(segment => !/[ .]$|[<>:"|?*~]/.test(segment));
  }
  return value.startsWith('/') && !value.startsWith('//') && !value.includes('\\')
    && value.split('/').every(segment => segment !== '..')
    && value.split('/').some(segment => segment && segment !== '.');
}

export function reasonError(reason: string) {
  if (!reason.trim() || reason.length > 4000 || reason.includes('\0')) {
    return 'Enter a meaningful reason of up to 4,000 characters.';
  }
  return '';
}

function required(value: string | undefined, validate: (text: string) => boolean, message: string) {
  if (!value || !validate(value)) throw new Error(message);
  return value;
}

function parameters(action: PrimaryAction, values: DraftValues): CreateAction['parameters'] {
  const profile = () => required(values.profile, validProfile, 'Enter a valid policy profile name.');
  switch (action) {
    case 'block_ip': return {ip: required(values.ip, isIP, 'Enter a single IPv4 or IPv6 address.')};
    case 'lock_user': return {
      account_id: required(values.account_id, isAccount, 'Enter a Linux UID or Windows SID.'), restriction: profile(),
    };
    case 'sinkhole_domain': return {
      domain: required(values.domain, isDomain, 'Enter a fully qualified domain (ASCII or Punycode).'), profile: profile(),
    };
    case 'scan_endpoint':
    case 'isolate_host': return {profile: profile()};
    case 'kill_process': {
      const pid = Number(values.pid);
      if (!Number.isInteger(pid) || pid < 1 || pid > 2 ** 32 - 1) throw new Error('Enter a valid process ID.');
      const startedAt = new Date(values.started_at);
      if (!Number.isFinite(startedAt.getTime())) throw new Error('Enter the local process start time.');
      return {
        pid, started_at: startedAt.toISOString(),
        executable: required(values.executable, isExecutable, 'Enter an absolute local executable path.'),
      };
    }
  }
}

export function buildRequest(values: DraftValues, action: PrimaryAction, direct: boolean): CreateAction {
  const reason = values.reason ?? '';
  const error = reasonError(reason);
  if (error) throw new Error(error);
  const end = new Date(values.deadline);
  if (!Number.isFinite(end.getTime())) throw new Error('Enter an execution deadline.');
  const request: CreateAction = {
    device_id: required(values.device_id?.trim(), validUuid, 'Choose or enter a registered device UUID.'),
    action_type: action, parameters: parameters(action, values), reason,
    execution_deadline: end.toISOString(), directly_authorized: direct,
  };
  for (const key of ['incident_id', 'alert_id'] as const) {
    const value = values[key]?.trim();
    if (value) request[key] = required(value, validUuid, 'Enter a valid UUID for the ' + key.replace('_id', '') + '.');
  }
  if (timedActions.has(action)) {
    const duration = Number(values.duration);
    if (!Number.isInteger(duration) || duration < 1 || duration > maxDuration) {
      throw new Error('Enter a valid mitigation duration in seconds.');
    }
    request.mitigation_duration_seconds = duration;
  }
  return request;
}

export interface Attempt {
  key: string;
  serialized: string;
  body: CreateAction;
}

export function submission(previous: Attempt | null, body: CreateAction, makeKey: () => string): Attempt {
  const serialized = JSON.stringify(body);
  if (previous?.serialized === serialized) return previous;
  return {key: makeKey(), serialized, body};
}

export function decisions(
  role: string, userId: string, action: ResponseAction, device?: Device, now = Date.now(),
): Decision[] {
  if (!responseAccess(role) || Date.parse(action.execution_deadline) <= now) return [];
  const pending = action.execution_state === 'PENDING_APPROVAL';
  if (role === 'administrator') {
    if (pending) return device && device.status !== 'active' ? ['reject', 'cancel'] : ['approve', 'reject', 'cancel'];
    return ['APPROVED', 'QUEUED'].includes(action.execution_state) ? ['cancel'] : [];
  }
  if (!pending) return [];
  if (action.requested_by === userId) return ['cancel'];
  if (!action.requested_by || (device && (device.status !== 'active' || device.criticality === 'high'))) return [];
  if (action.action_type === 'scan_endpoint' || (
    action.action_type === 'block_ip' && action.incident_id && action.alert_id && action.mitigation_duration_seconds
  )) return ['approve', 'reject'];
  return [];
}

export function dateText(value: string) {
  return new Date(value).toLocaleString();
}
