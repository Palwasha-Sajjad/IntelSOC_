import {api, ApiError} from '../api/client';
import type {ActionType, Attempt, CreateAction, Criticality, Decision, Device, ResponseAction, State} from './model';

export type EndpointTargets = {networks: string[]; domains: string[]};
export type PolicySettings = {
  automatic_response_enabled: false;
  delegated_analyst_approval: boolean;
  analyst_allowed_actions: ('block_ip' | 'scan_endpoint')[];
  analyst_max_block_seconds: number;
  analyst_non_destructive_scan_profiles: string[];
  analyst_device_criticalities: ('low' | 'medium')[];
  analyst_unblock_ip_enabled: boolean;
  allowed_actions: ActionType[];
  allowed_device_criticalities: Criticality[];
  max_temporary_mitigation_seconds: number;
  protected_networks: string[];
  protected_management_endpoints: EndpointTargets;
  protected_recovery_endpoints: EndpointTargets;
  protected_device_ids: string[];
  protected_executables: string[];
  protected_accounts: string[];
  protected_domains: string[];
  future_automatic_response: {
    risk_threshold: number;
    block_duration_seconds: number;
    max_actions_per_minute: number | null;
    deduplication_seconds: number | null;
  };
};
export type Policy = {revision: number; recovery_required: boolean; settings: PolicySettings | null};
export type AuditScope = 'actions' | 'policies';
export type AuditEvent = {
  audit_id: string;
  event_type: string;
  actor_type: 'analyst' | 'administrator' | 'service' | 'agent_gateway' | 'reconciler';
  actor_user_id: string | null;
  action_id: string | null;
  from_state: State | null;
  to_state: State | null;
  policy_revision: number | null;
  previous_revision: number | null;
  created_at: string;
};
type Page = {limit: number; offset: number};
export type ActionFilters = {state?: State; device_id?: string; action_type?: ActionType};
type AuditPage = {scope: AuditScope; items: AuditEvent[]};

const base = '/response';
const actionPath = (id: string) => base + '/actions/' + encodeURIComponent(id);

function queryString(values: Record<string, string | number | undefined>) {
  return '?' + new URLSearchParams(Object.entries(values)
    .filter((entry): entry is [string, string | number] => entry[1] !== undefined)
    .map(([key, value]) => [key, String(value)])).toString();
}

export const responseApi = {
  actions: (params: Page & ActionFilters, signal?: AbortSignal) =>
    api<ResponseAction[]>(base + '/actions' + queryString(params), {signal}),
  action: (id: string, signal?: AbortSignal) => api<ResponseAction>(actionPath(id), {signal}),
  create: ({key, serialized}: Attempt) => api<ResponseAction>(base + '/actions', {
    method: 'POST', headers: {'Idempotency-Key': key}, body: serialized,
  }),
  decide: (id: string, decision: Decision, reason: CreateAction['reason']) =>
    api<ResponseAction>(actionPath(id) + '/' + decision, {method: 'POST', body: JSON.stringify({reason})}),
  policy: (signal?: AbortSignal) => api<Policy>(base + '/policies', {signal}),
  replacePolicy: (expected_revision: number, reason: string, settings: PolicySettings) =>
    api<Policy>(base + '/policies', {method: 'PATCH', body: JSON.stringify({expected_revision, reason, settings})}),
  audit: (params: Page & {scope: AuditScope; action_id?: string}, signal?: AbortSignal) =>
    api<AuditPage>(base + '/audit' + queryString(params), {signal}),
  devices: (params: Page & {status?: string}, signal?: AbortSignal) =>
    api<Device[]>('/devices' + queryString(params), {signal}),
  device: (id: string, signal?: AbortSignal) => api<Device>('/devices/' + encodeURIComponent(id), {signal}),
};

export function responseError(error: unknown) {
  if (!(error instanceof ApiError)) return error instanceof Error ? error.message : 'Request failed.';
  switch (error.status) {
    case 401: return 'Your session has ended. Sign in again.';
    case 403: return 'Request denied by the server. Check your permissions, action eligibility, or dashboard origin.';
    case 404: return 'This record is unavailable. Refresh the list.';
    case 409:
      if (error.code === 'idempotency_conflict') {
        return 'This request key already belongs to a different request. Review the action list before starting a new draft.';
      }
      if (error.code === 'policy_revision_conflict') {
        return 'Policy changed on the server. Reload the current revision before saving again.';
      }
      return 'The action state or deadline has changed. Refresh and review the record.';
    case 429: return error.retryAfter
      ? 'Response request limit reached. Retry after ' + error.retryAfter + ' seconds.'
      : 'Response request limit reached. Try again later.';
    default: return error.message;
  }
}
