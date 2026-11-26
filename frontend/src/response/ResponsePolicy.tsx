import {useRef, useState} from 'react';
import type {FormEvent} from 'react';
import {useMutation, useQuery, useQueryClient} from '@tanstack/react-query';
import {ApiError} from '../api/client';
import type {ResponseSession} from './session';
import {responseApi, responseError} from './api';
import type {Policy, PolicySettings} from './api';
import {
  actionNames, isAccount, isDomain, isExecutable, isIP, maxDuration, profilePattern, reasonError, validUuid,
} from './model';
import type {ActionType} from './model';
import {Feedback} from './ResponseUI';

const criticalities = ['low', 'medium', 'high'] as const;
const delegatedActions = ['block_ip', 'scan_endpoint'] as const;
const actionTypes = Object.keys(actionNames) as ActionType[];
const fieldNames = {
  analyst_non_destructive_scan_profiles: 'Allowlisted non-destructive scan profiles',
  protected_networks: 'Protected IP addresses and networks',
  protected_device_ids: 'Protected device UUIDs',
  protected_executables: 'Protected executable paths',
  protected_accounts: 'Protected accounts',
  protected_domains: 'Protected domains',
  management_networks: 'Management IP addresses and networks',
  management_domains: 'Management domains',
  recovery_networks: 'Recovery IP addresses and networks',
  recovery_domains: 'Recovery domains',
} as const;
type TextField = keyof typeof fieldNames;

function textFields(policy: PolicySettings | null): Partial<Record<TextField, string>> {
  if (!policy) return {};
  return {
    analyst_non_destructive_scan_profiles: policy.analyst_non_destructive_scan_profiles.join('\n'),
    protected_networks: policy.protected_networks.join('\n'),
    protected_device_ids: policy.protected_device_ids.join('\n'),
    protected_executables: policy.protected_executables.join('\n'),
    protected_accounts: policy.protected_accounts.join('\n'),
    protected_domains: policy.protected_domains.join('\n'),
    management_networks: policy.protected_management_endpoints.networks.join('\n'),
    management_domains: policy.protected_management_endpoints.domains.join('\n'),
    recovery_networks: policy.protected_recovery_endpoints.networks.join('\n'),
    recovery_domains: policy.protected_recovery_endpoints.domains.join('\n'),
  };
}

type Check = (value: unknown) => boolean;
const object = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value);
const checkObject = (value: unknown, fields: Record<string, Check>) =>
  object(value) && Object.keys(value).length === Object.keys(fields).length &&
  Object.entries(fields).every(([name, check]) => Object.hasOwn(value, name) && check(value[name]));
const bounded = (value: unknown, max = maxDuration, min = 1) =>
  typeof value === 'number' && Number.isInteger(value) && value >= min && value <= max;
const bool: Check = value => typeof value === 'boolean';
const list = (validate: (value: string) => boolean): Check => value =>
  Array.isArray(value) && value.every(item => typeof item === 'string' && !item.includes('\0') && validate(item));
const choice = (names: readonly string[]) => list(value => names.includes(value));

function network(value: string) {
  const [address, prefix, extra] = value.split('/');
  return isIP(address) && extra === undefined && (prefix === undefined ||
    (/^\d{1,3}$/.test(prefix) && Number(prefix) <= (address.includes(':') ? 128 : 32)));
}

const targets: Check = value => checkObject(value, {networks: list(network), domains: list(isDomain)});
const policyChecks: Record<keyof PolicySettings, Check> = {
  automatic_response_enabled: value => value === false,
  delegated_analyst_approval: bool,
  analyst_allowed_actions: choice(delegatedActions),
  analyst_max_block_seconds: bounded,
  analyst_non_destructive_scan_profiles: list(value => new RegExp('^' + profilePattern + '$').test(value)),
  analyst_device_criticalities: choice(criticalities.slice(0, 2)),
  analyst_unblock_ip_enabled: bool,
  allowed_actions: choice(actionTypes),
  allowed_device_criticalities: choice(criticalities),
  max_temporary_mitigation_seconds: bounded,
  protected_networks: list(network),
  protected_management_endpoints: targets,
  protected_recovery_endpoints: targets,
  protected_device_ids: list(validUuid),
  protected_executables: list(value => value.length > 0 && isExecutable(value)),
  protected_accounts: list(isAccount),
  protected_domains: list(isDomain),
  future_automatic_response: value => checkObject(value, {
    risk_threshold: value => bounded(value, 100, 0),
    block_duration_seconds: bounded,
    max_actions_per_minute: value => value === null || bounded(value),
    deduplication_seconds: value => value === null || bounded(value),
  }),
};

function validate(value: unknown): PolicySettings {
  if (!object(value) || Object.keys(value).length !== Object.keys(policyChecks).length ||
      Object.keys(value).some(name => !Object.hasOwn(policyChecks, name))) {
    throw new Error('Provide a complete policy document with exactly the supported settings.');
  }
  for (const [name, check] of Object.entries(policyChecks)) {
    if (!check(value[name])) throw new Error('Invalid policy field: ' + name + '.');
  }
  return value as PolicySettings;
}

function Choices<T extends string>({title, options, selected, change, display}: {
  title: string; options: readonly T[]; selected: readonly T[];
  change: (selected: T[]) => void; display: (value: T) => string;
}) {
  return <div role="group" aria-label={title}>
    <p>{title}</p>
    <div className="response-choice-grid">{options.map(value => <label className="response-check" key={value}>
      <input type="checkbox" checked={selected.includes(value)} onChange={event =>
        change(event.target.checked ? [...selected, value] : selected.filter(item => item !== value))}/>
      {display(value)}
    </label>)}</div>
  </div>;
}

function PolicyEditor({session, current, reloading, reload}: {
  session: ResponseSession; current: Policy; reloading: boolean; reload: () => Promise<boolean>;
}) {
  const [revision, setRevision] = useState(current.revision);
  const [settings, setSettings] = useState(current.settings);
  const [text, setText] = useState(() => textFields(current.settings));
  const [recoveryDocument, setRecoveryDocument] = useState('');
  const [reason, setReason] = useState('');
  const [error, setError] = useState('');
  const [note, setNote] = useState('');
  const [conflict, setConflict] = useState(false);
  const saving = useRef(false);
  const qc = useQueryClient();
  const scope = session.key;
  const mutation = useMutation({
    mutationKey: [...scope, 'replace-policy'], retry: false,
    mutationFn: (replacement: PolicySettings) => responseApi.replacePolicy(revision, reason, replacement),
  });
  const stale = conflict || current.revision !== revision || current.recovery_required !== (settings === null);
  const set = <K extends keyof PolicySettings>(key: K, value: PolicySettings[K]) =>
    setSettings(old => old && {...old, [key]: value});
  const lines = (name: TextField) => (text[name] ?? '').split(/\r?\n/)
    .map(line => name === 'protected_executables' ? line : line.trim()).filter(line => line.trim());

  async function save(event: FormEvent) {
    event.preventDefault();
    if (!session.active || saving.current || stale || reloading) return;
    setError('');
    setNote('');
    const validation = reasonError(reason);
    if (validation) { setError(validation); return; }
    let replacement: PolicySettings;
    try {
      if (settings) {
        replacement = validate({
          ...settings,
          analyst_non_destructive_scan_profiles: lines('analyst_non_destructive_scan_profiles'),
          protected_networks: lines('protected_networks'),
          protected_device_ids: lines('protected_device_ids'),
          protected_executables: lines('protected_executables'),
          protected_accounts: lines('protected_accounts'),
          protected_domains: lines('protected_domains'),
          protected_management_endpoints: {networks: lines('management_networks'), domains: lines('management_domains')},
          protected_recovery_endpoints: {networks: lines('recovery_networks'), domains: lines('recovery_domains')},
        });
      } else {
        try { replacement = validate(JSON.parse(recoveryDocument)); }
        catch (failure) {
          if (failure instanceof SyntaxError) throw new Error('Enter a complete, valid JSON policy document.');
          throw failure;
        }
      }
    } catch (failure) { setError(responseError(failure)); return; }
    if (!window.confirm((settings ? 'Replace' : 'Recover') + ' response policy revision ' + revision + ' with these settings?')) return;
    saving.current = true;
    try {
      const updated = await mutation.mutateAsync(replacement);
      if (!session.active) return;
      setRevision(updated.revision);
      setSettings(updated.settings);
      setText(textFields(updated.settings));
      setRecoveryDocument('');
      setReason('');
      setNote('Policy revision ' + updated.revision + ' saved.');
      await qc.invalidateQueries({queryKey: scope});
    } catch (failure) {
      if (!session.active) return;
      setError(responseError(failure));
      if (failure instanceof ApiError && failure.status === 409) setConflict(true);
    } finally {
      saving.current = false;
    }
  }

  return <section className="panel response-policy">
    <div className="page-heading"><div><h2>Response policy</h2><p className="muted">Editing revision {revision}</p></div>
      <button type="button" disabled={mutation.isPending || reloading} onClick={() => {
        if (window.confirm('Reload policy and discard unsaved edits?')) void reload();
      }}>Reload policy</button>
    </div>
    {stale && <p role="alert" className="error">The policy changed. Reload the current revision before saving.</p>}
    {!settings && <p role="alert" className="error">Stored policy is invalid. Authorizations remain unavailable until revision {revision} is replaced. Paste a complete policy from a trusted backup or approved configuration, including all intended protections.</p>}
    {error && <p role="alert" className="error">{error}</p>}
    {note && <p role="status" className="notice">{note}</p>}
    <p className="muted">Automatic response is disabled. Rollback settings and future automation fields are inactive.</p>
    <form onSubmit={event => void save(event)}>
      <fieldset disabled={mutation.isPending || reloading || stale}>
        <legend>{settings ? 'Authorization rules' : 'Policy recovery'}</legend>
        {settings ? <>
          <label className="response-check"><input type="checkbox" checked={settings.delegated_analyst_approval}
            onChange={event => set('delegated_analyst_approval', event.target.checked)}/> Enable delegated analyst approval</label>
          <Choices title="Delegated analyst actions" options={delegatedActions} selected={settings.analyst_allowed_actions}
            change={value => set('analyst_allowed_actions', value)} display={value => actionNames[value]}/>
          <Choices title="Delegated analyst device criticality" options={['low', 'medium'] as const}
            selected={settings.analyst_device_criticalities} change={value => set('analyst_device_criticalities', value)}
            display={value => value}/>
          <label>Maximum analyst IP block duration (seconds)<input required type="number" min={1} max={maxDuration}
            value={settings.analyst_max_block_seconds || ''} onChange={event => set('analyst_max_block_seconds', Number(event.target.value))}/></label>
          <Choices title="Allowed actions (rollback entries are inactive)" options={actionTypes}
            selected={settings.allowed_actions} change={value => set('allowed_actions', value)} display={value => actionNames[value]}/>
          <Choices title="Allowed device criticality" options={criticalities} selected={settings.allowed_device_criticalities}
            change={value => set('allowed_device_criticalities', value)} display={value => value}/>
          <label>Maximum temporary mitigation duration (seconds)<input required type="number" min={1} max={maxDuration}
            value={settings.max_temporary_mitigation_seconds || ''} onChange={event => set('max_temporary_mitigation_seconds', Number(event.target.value))}/></label>
        </> : <>
          <label>Complete replacement policy (JSON)<textarea className="response-json" rows={12} required maxLength={16384}
            value={recoveryDocument} onChange={event => setRecoveryDocument(event.target.value)}/></label>
          <details><summary>Required top-level fields</summary><p className="response-json">{Object.keys(policyChecks).join(', ')}</p>
            <p>Management and recovery endpoints each require networks and domains. Future automation requires risk_threshold, block_duration_seconds, max_actions_per_minute, and deduplication_seconds.</p>
          </details>
        </>}
      </fieldset>
      {settings && <fieldset disabled={mutation.isPending || reloading || stale}>
        <legend>Profiles and protected targets</legend>
        <p className="muted">Enter one value per line. Allowlisting a scan profile does not grant trusted deployment capabilities.</p>
        <div className="response-form-grid">{(Object.entries(fieldNames) as [TextField, string][]).map(([id, title]) =>
          <label key={id}>{title}<textarea rows={3} value={text[id] ?? ''}
            onChange={event => setText(old => ({...old, [id]: event.target.value}))}/></label>)}</div>
      </fieldset>}
      <label>Reason<textarea rows={3} required maxLength={4000} disabled={mutation.isPending || reloading || stale}
        value={reason} onChange={event => setReason(event.target.value)}/></label>
      <div><button className="primary" disabled={mutation.isPending || reloading || stale}>
        {mutation.isPending ? 'Saving...' : settings ? 'Save replacement' : 'Recover policy'}
      </button></div>
    </form>
  </section>;
}

export function ResponsePolicy({session}: {session: ResponseSession}) {
  const [editor, setEditor] = useState(0);
  const policy = useQuery({
    queryKey: [...session.key, 'policy'], queryFn: ({signal}) => responseApi.policy(signal),
  });
  async function reload() {
    const result = await policy.refetch();
    if (session.active && result.isSuccess) setEditor(key => key + 1);
    return result.isSuccess;
  }
  if (policy.isError || !policy.data) return <section className="panel">
    <h2>Response policy</h2>
    <Feedback error={policy.error} pending={policy.isPending}>{null}</Feedback>
    {policy.isError && <button disabled={policy.isFetching} onClick={() => {void reload();}}>Retry</button>}
  </section>;
  return <PolicyEditor key={editor} session={session} current={policy.data} reloading={policy.isFetching} reload={reload}/>;
}
