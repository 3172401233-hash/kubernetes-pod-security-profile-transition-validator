import {
  evaluateCapacityReport,
  evaluateContainerSecurity,
  evaluateSchedulingReport,
  isEnforcingEffectiveProfile,
  profileFingerprint as computeProfileFingerprint,
} from './migration-policy.js';

export const SECURITY_KINDS = Object.freeze({
  SECCOMP: 'seccomp',
  APP_ARMOR: 'appArmor',
});

export const PROFILE_TYPE = Object.freeze({
  RUNTIME_DEFAULT: 'RuntimeDefault',
  LOCALHOST: 'Localhost',
  UNCONFINED: 'Unconfined',
  EMPTY: 'Empty',
  UNAVAILABLE: 'Unavailable',
});

export const EVENT_TYPE = Object.freeze({
  PROFILE_SYNCED: 'profile-synced',
  PROFILE_REMOVED: 'profile-removed',
  CAPABILITIES_CHANGED: 'node-capabilities-changed',
  POD_RESTART: 'pod-restart',
  ROLLBACK: 'rollback',
  CAPACITY_SAMPLE: 'capacity-sample',
  SCHEDULING_SAMPLE: 'scheduling-sample',
});

export const RESULT_STATUS = Object.freeze({
  APPLIED: 'applied',
  NOT_APPLIED: 'not-applied',
  PARTIAL_ROLLBACK_REQUIRED: 'partial-rollback-required',
  ROLLBACK_PENDING: 'rollback-pending',
  ROLLED_BACK: 'rolled-back',
});

export const FINDING_CODE = Object.freeze({
  PROFILE_MISSING: 'PROFILE_MISSING',
  PROFILE_PENDING_SYNC: 'PROFILE_PENDING_SYNC',
  PROFILE_EMPTY: 'PROFILE_EMPTY',
  PROFILE_INVALID: 'PROFILE_INVALID',
  CAPABILITY_UNSUPPORTED: 'CAPABILITY_UNSUPPORTED',
  EMPTY_PROFILE_UNSAFE: 'EMPTY_PROFILE_UNSAFE',
  PARTIAL_CONTAINER_SWITCH: 'PARTIAL_CONTAINER_SWITCH',
  ROLLBACK_REQUIRED: 'ROLLBACK_REQUIRED',
  ROLLBACK_COMPLETED: 'ROLLBACK_COMPLETED',
  PROFILE_STALE: 'PROFILE_STALE',
  SECURITY_DOWNGRADE: 'SECURITY_DOWNGRADE',
  WEAK_SECURITY_PROFILE: 'WEAK_SECURITY_PROFILE',
  CAPACITY_DROP_EXCEEDED: 'CAPACITY_DROP_EXCEEDED',
  SCHEDULING_LATENCY_BASELINE_EXCEEDED: 'SCHEDULING_LATENCY_BASELINE_EXCEEDED',
});

const DANGEROUS_SYSCALLS = new Set([
  'accept',
  'add_key',
  'bpf',
  'chroot',
  'clone',
  'clone3',
  'create_module',
  'delete_module',
  'execve',
  'execveat',
  'finit_module',
  'fanotify_init',
  'fsmount',
  'fsopen',
  'fspick',
  'get_kernel_syms',
  'init_module',
  'ioperm',
  'iopl',
  'keyctl',
  'kexec_file_load',
  'kexec_load',
  'landlock_create_ruleset',
  'lookup_dcookie',
  'mount',
  'move_mount',
  'open_by_handle_at',
  'open_tree',
  'perf_event_open',
  'pivot_root',
  'process_vm_readv',
  'process_vm_writev',
  'ptrace',
  'query_module',
  'reboot',
  'request_key',
  'setdomainname',
  'sethostname',
  'setns',
  'settimeofday',
  'swapoff',
  'swapon',
  'unshare',
  'userfaultfd',
]);

const EVENT_ALIASES = new Map([
  ['sync', EVENT_TYPE.PROFILE_SYNCED],
  ['profile-sync', EVENT_TYPE.PROFILE_SYNCED],
  ['profile-synced', EVENT_TYPE.PROFILE_SYNCED],
  ['profile-ready', EVENT_TYPE.PROFILE_SYNCED],
  ['profile-removed', EVENT_TYPE.PROFILE_REMOVED],
  ['capabilities-changed', EVENT_TYPE.CAPABILITIES_CHANGED],
  ['node-capabilities-changed', EVENT_TYPE.CAPABILITIES_CHANGED],
  ['restart', EVENT_TYPE.POD_RESTART],
  ['pod-restart', EVENT_TYPE.POD_RESTART],
  ['container-restart', EVENT_TYPE.POD_RESTART],
  ['capacity', EVENT_TYPE.CAPACITY_SAMPLE],
  ['capacity-sample', EVENT_TYPE.CAPACITY_SAMPLE],
  ['capacity-update', EVENT_TYPE.CAPACITY_SAMPLE],
  ['capacity-metric', EVENT_TYPE.CAPACITY_SAMPLE],
  ['capacity-drop', EVENT_TYPE.CAPACITY_SAMPLE],
  ['scheduling', EVENT_TYPE.SCHEDULING_SAMPLE],
  ['scheduling-sample', EVENT_TYPE.SCHEDULING_SAMPLE],
  ['scheduling-latency', EVENT_TYPE.SCHEDULING_SAMPLE],
  ['scheduling-update', EVENT_TYPE.SCHEDULING_SAMPLE],
  ['schedule-latency', EVENT_TYPE.SCHEDULING_SAMPLE],
  ['scheduler-latency', EVENT_TYPE.SCHEDULING_SAMPLE],
  ['rollback', EVENT_TYPE.ROLLBACK],
  ['rollback-complete', EVENT_TYPE.ROLLBACK],
  ['rollback-completed', EVENT_TYPE.ROLLBACK],
]);

export class TransitionValidationError extends Error {
  constructor(message, details) {
    super(message);
    this.name = 'TransitionValidationError';
    if (details !== undefined) {
      this.details = details;
    }
  }
}

function isPlainObject(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function requirePlainObject(value, field) {
  if (!isPlainObject(value)) {
    throw new TransitionValidationError(`${field} must be an object`);
  }
  return value;
}

function toEpochMs(value, field) {
  if (value === undefined || value === null) {
    return null;
  }
  if (typeof value === 'number' && Number.isFinite(value)) {
    return value;
  }
  if (typeof value === 'string') {
    const parsed = Date.parse(value);
    if (!Number.isNaN(parsed)) {
      return parsed;
    }
  }
  throw new TransitionValidationError(`Invalid timestamp for ${field}: ${String(value)}`);
}

function asStringArray(value) {
  if (value === undefined || value === null) {
    return [];
  }
  if (Array.isArray(value)) {
    return value.filter((item) => item !== undefined && item !== null).map(String);
  }
  return [String(value)];
}

function normalizeCapability(input) {
  if (input === undefined || input === null) {
    return {
      enabled: true,
      available: true,
      supportsRuntimeDefault: true,
      supportsLocalhost: true,
      loadedProfiles: [],
    };
  }
  if (typeof input === 'boolean') {
    return {
      enabled: input,
      available: input,
      supportsRuntimeDefault: input,
      supportsLocalhost: input,
      loadedProfiles: [],
    };
  }
  if (typeof input === 'string') {
    const enabled = !['disabled', 'off', 'unsupported', 'false', '0'].includes(input.toLowerCase());
    return {
      enabled,
      available: enabled,
      supportsRuntimeDefault: enabled,
      supportsLocalhost: enabled,
      loadedProfiles: [],
    };
  }
  if (!isPlainObject(input)) {
    throw new TransitionValidationError('Node runtime capability must be an object, boolean, or string');
  }
  const enabled = input.enabled ?? input.available ?? input.supported ?? true;
  const loadedProfiles = Array.isArray(input.loadedProfiles)
    ? input.loadedProfiles
    : Array.isArray(input.profiles)
      ? input.profiles
      : [];
  return {
    enabled: Boolean(enabled),
    available: Boolean(input.available ?? enabled),
    supportsRuntimeDefault: Boolean(input.supportsRuntimeDefault ?? input.runtimeDefault ?? enabled),
    supportsLocalhost: Boolean(input.supportsLocalhost ?? input.localhost ?? input.localhostProfile ?? enabled),
    loadedProfiles: loadedProfiles.map(String),
  };
}

function inferProfileKind(file) {
  if (file.kind === SECURITY_KINDS.SECCOMP || file.kind === SECURITY_KINDS.APP_ARMOR) {
    return file.kind;
  }
  if (isPlainObject(file.content) && (file.content.defaultAction || Array.isArray(file.content.syscalls))) {
    return SECURITY_KINDS.SECCOMP;
  }
  if (typeof file.content === 'string' && /(^|\n)\s*profile\s+/.test(file.content)) {
    return SECURITY_KINDS.APP_ARMOR;
  }
  const candidate = `${file.path ?? ''} ${file.reference ?? file.name ?? ''}`.toLowerCase();
  if (candidate.includes('apparmor') || candidate.endsWith('.apparmor')) {
    return SECURITY_KINDS.APP_ARMOR;
  }
  return SECURITY_KINDS.SECCOMP;
}

function inferAppArmorMode(content, explicitMode) {
  if (explicitMode) {
    return String(explicitMode).toLowerCase();
  }
  if (isPlainObject(content) && content.mode) {
    return String(content.mode).toLowerCase();
  }
  if (typeof content === 'string') {
    if (/flags\s*=\s*\([^)]*\bcomplain\b/i.test(content) || /(^|\s)complain(\s|$)/i.test(content)) {
      return 'complain';
    }
    if (/flags\s*=\s*\([^)]*\benforce\b/i.test(content) || /(^|\s)enforce(\s|$)/i.test(content)) {
      return 'enforce';
    }
  }
  return 'enforce';
}

function normalizeProfileFile(input) {
  requirePlainObject(input, 'node.profileFiles[]');
  const kind = inferProfileKind(input);
  const reference = input.reference ?? input.profile ?? input.profileReference ?? input.name ?? null;
  const path = input.path ?? input.filePath ?? input.file ?? null;
  const content = input.content ?? null;
  const exists = input.exists ?? true;
  const synced = input.synced ?? input.isSynced ?? exists;
  const loaded = input.loaded ?? input.isLoaded ?? synced;
  return {
    id: String(input.id ?? `${kind}:${reference ?? path ?? Math.random().toString(36).slice(2)}`),
    kind,
    reference: reference === null || reference === undefined ? null : String(reference),
    path: path === null || path === undefined ? null : String(path),
    content,
    exists: Boolean(exists),
    synced: Boolean(synced),
    loaded: Boolean(loaded),
    mode: kind === SECURITY_KINDS.APP_ARMOR ? inferAppArmorMode(content, input.mode) : null,
    syncedAt: input.syncedAt ?? null,
    version: normalizeLabel(input.version ?? input.profileVersion ?? input.profileGeneration),
    revision: normalizeLabel(input.revision ?? input.revisionNumber ?? input.contentRevision ?? input.revisionId),
    contentHash: input.contentHash ?? input.hash ?? input.checksum ?? input.sha256 ?? null,
    fingerprint: resolveProfileFingerprint(input, content, kind),
  };
}

function normalizeLabel(value) {
  if (value === undefined || value === null || value === '') {
    return null;
  }
  return String(value);
}

function compareLabelValues(current, bound) {
  if (current === null || bound === null || current === undefined || bound === undefined) {
    return false;
  }
  const currentNumber = Number(current);
  const boundNumber = Number(bound);
  if (Number.isFinite(currentNumber) && Number.isFinite(boundNumber)) {
    return currentNumber > boundNumber;
  }
  return String(current).localeCompare(String(bound), undefined, { numeric: true }) > 0;
}

function resolveProfileFingerprint(input, content, kind) {
  if (typeof input.fingerprint === 'string' && input.fingerprint !== '') {
    return input.fingerprint;
  }
  if (typeof input.contentFingerprint === 'string' && input.contentFingerprint !== '') {
    return input.contentFingerprint;
  }
  const explicitHash = input.contentHash ?? input.hash ?? input.checksum ?? input.sha256;
  if (explicitHash !== null && explicitHash !== undefined && explicitHash !== '') {
    return String(explicitHash);
  }
  const mode = kind === SECURITY_KINDS.APP_ARMOR ? inferAppArmorMode(content, input.mode) : null;
  return computeProfileFingerprint(content, kind, mode);
}

function normalizeProfileSpec(spec, kind) {
  if (spec === undefined || spec === null) {
    return { type: PROFILE_TYPE.RUNTIME_DEFAULT, localhostProfile: null };
  }
  if (typeof spec === 'string') {
    return parseLegacyProfileValue(spec, kind);
  }
  requirePlainObject(spec, `${kind} profile`);
  const type = spec.type ?? (spec.localhostProfile !== undefined || spec.localhost !== undefined
    ? PROFILE_TYPE.LOCALHOST
    : PROFILE_TYPE.RUNTIME_DEFAULT);
  const localhostProfile = spec.localhostProfile ?? spec.localhost ?? spec.profile ?? null;
  return {
    type: String(type),
    localhostProfile: localhostProfile === null || localhostProfile === undefined ? null : String(localhostProfile),
  };
}

function parseLegacyProfileValue(value, kind) {
  const normalized = String(value);
  if (normalized === 'runtime/default') {
    return { type: PROFILE_TYPE.RUNTIME_DEFAULT, localhostProfile: null };
  }
  if (normalized === 'unconfined') {
    return { type: PROFILE_TYPE.UNCONFINED, localhostProfile: null };
  }
  if (normalized.startsWith('localhost/')) {
    const reference = normalized.slice('localhost/'.length);
    return {
      type: PROFILE_TYPE.LOCALHOST,
      localhostProfile: kind === SECURITY_KINDS.SECCOMP ? reference : normalized,
    };
  }
  return { type: PROFILE_TYPE.LOCALHOST, localhostProfile: normalized };
}

function normalizeContainer(input, kind) {
  requirePlainObject(input, `${kind}[]`);
  if (!input.name || typeof input.name !== 'string') {
    throw new TransitionValidationError(`${kind} must have a string name`);
  }
  return {
    ...structuredClone(input),
    name: input.name,
    kind,
    securityContext: isPlainObject(input.securityContext) ? structuredClone(input.securityContext) : {},
  };
}

function normalizePod(input) {
  if (input === undefined || input === null) {
    return { name: 'unnamed-pod', namespace: 'default', securityContext: {}, metadata: {}, containers: [], initContainers: [] };
  }
  requirePlainObject(input, 'pod');
  const containers = Array.isArray(input.containers)
    ? input.containers.map((container) => normalizeContainer(container, 'container'))
    : [];
  const initContainers = Array.isArray(input.initContainers)
    ? input.initContainers.map((container) => normalizeContainer(container, 'initContainer'))
    : [];
  return {
    ...structuredClone(input),
    name: String(input.name ?? 'unnamed-pod'),
    namespace: input.namespace ?? 'default',
    metadata: isPlainObject(input.metadata) ? structuredClone(input.metadata) : {},
    securityContext: isPlainObject(input.securityContext) ? structuredClone(input.securityContext) : {},
    containers,
    initContainers,
  };
}

function normalizeNode(input) {
  if (input === undefined || input === null) {
    return { name: 'local-node', capabilities: {}, profileFiles: [] };
  }
  requirePlainObject(input, 'node');
  const runtime = isPlainObject(input.runtime) ? input.runtime : {};
  const capabilitiesInput = isPlainObject(input.capabilities) ? input.capabilities : {};
  const seccompInput = runtime.seccomp ?? capabilitiesInput.seccomp ?? input.seccomp;
  const appArmorInput = runtime.appArmor ?? capabilitiesInput.appArmor ?? input.appArmor;
  const profileFilesInput = input.profileFiles ?? input.profiles ?? input.profileFilesList ?? [];
  return {
    ...structuredClone(input),
    name: String(input.name ?? 'local-node'),
    runtime: structuredClone(runtime),
    capabilities: {
      seccomp: normalizeCapability(seccompInput),
      appArmor: normalizeCapability(appArmorInput),
    },
    profileFiles: Array.isArray(profileFilesInput) ? profileFilesInput.map(normalizeProfileFile) : [],
  };
}

function normalizeEvent(input, index) {
  requirePlainObject(input, `events[${index}]`);
  const rawType = input.type ?? input.event ?? input.kind;
  if (!rawType) {
    throw new TransitionValidationError(`events[${index}] is missing type`);
  }
  const type = EVENT_ALIASES.get(String(rawType).toLowerCase()) ?? String(rawType);
  if (!Object.values(EVENT_TYPE).includes(type)) {
    throw new TransitionValidationError(`Unknown event type at events[${index}]: ${String(rawType)}`);
  }
  return {
    ...structuredClone(input),
    type,
    at: input.at ?? input.timestamp ?? input.time ?? null,
    atMs: toEpochMs(input.at ?? input.timestamp ?? input.time, `events[${index}].at`),
    containers: asStringArray(input.containers ?? input.containerNames),
  };
}

export function normalizeScenario(input) {
  requirePlainObject(input, 'scenario');
  const pod = normalizePod(input.pod);
  const node = normalizeNode(input.node);
  const events = Array.isArray(input.events) ? input.events.map(normalizeEvent) : [];
  const policyInput = isPlainObject(input.policy) ? input.policy : {};
  return {
    ...structuredClone(input),
    pod,
    node,
    events,
    policy: {
      atomicRollback: policyInput.atomicRollback ?? input.atomicRollback ?? true,
      fallbackBehavior: policyInput.fallbackBehavior ?? input.fallbackBehavior ?? 'empty-profile',
      rollbackTarget: policyInput.rollbackTarget ?? input.rollbackTarget ?? PROFILE_TYPE.RUNTIME_DEFAULT,
      includeInitContainers: policyInput.includeInitContainers ?? input.includeInitContainers ?? true,
      eventOrder: policyInput.eventOrder ?? input.eventOrder ?? 'auto',
      capacityDropLimit: policyInput.capacityDropLimit ?? policyInput.maxCapacityDropRatio ?? input.capacityDropLimit ?? 0.2,
      schedulingToleranceRatio: policyInput.schedulingToleranceRatio ?? policyInput.schedulingBaselineTolerance ?? input.schedulingToleranceRatio ?? 0,
    },
  };
}

function orderEvents(events, policy) {
  const mode = policy?.eventOrder ?? 'auto';
  if (mode === 'input') {
    return events;
  }
  if (mode === 'timestamp' || events.every((event) => event.atMs !== null)) {
    return events
      .map((event, index) => ({ event, index }))
      .sort((left, right) => {
        const leftTime = left.event.atMs ?? Number.MAX_SAFE_INTEGER;
        const rightTime = right.event.atMs ?? Number.MAX_SAFE_INTEGER;
        return leftTime - rightTime || left.index - right.index;
      })
      .map((entry) => entry.event);
  }
  return events;
}

export function listContainers(pod, { includeInitContainers = true } = {}) {
  const entries = pod.containers.map((container) => ({ ...container, kind: 'container' }));
  if (includeInitContainers) {
    entries.push(...pod.initContainers.map((container) => ({ ...container, kind: 'initContainer' })));
  }
  return entries.map((container) => ({
    ...container,
    key: `${container.kind}:${container.name}`,
  }));
}

function annotationValue(pod, containerName, kind) {
  const annotations = pod.metadata?.annotations ?? pod.annotations ?? {};
  const keys = kind === SECURITY_KINDS.SECCOMP
    ? [
        `container.seccomp.security.alpha.kubernetes.io/${containerName}`,
        'seccomp.security.alpha.kubernetes.io/pod',
      ]
    : [
        `container.apparmor.security.beta.kubernetes.io/${containerName}`,
        'apparmor.security.beta.kubernetes.io/pod',
      ];
  for (const key of keys) {
    if (annotations[key] !== undefined && annotations[key] !== null) {
      return annotations[key];
    }
  }
  return undefined;
}

export function resolveRequestedProfile(pod, container, kind) {
  const profileKey = kind === SECURITY_KINDS.SECCOMP ? 'seccompProfile' : 'appArmorProfile';
  const containerProfile = container.securityContext?.[profileKey];
  const podProfile = pod.securityContext?.[profileKey];
  if (containerProfile !== undefined) {
    return { kind, source: 'container', ...normalizeProfileSpec(containerProfile, kind) };
  }
  if (podProfile !== undefined) {
    return { kind, source: 'pod', ...normalizeProfileSpec(podProfile, kind) };
  }
  const annotation = annotationValue(pod, container.name, kind);
  if (annotation !== undefined) {
    return { kind, source: 'annotation', ...normalizeProfileSpec(annotation, kind) };
  }
  return { kind, source: 'default', ...normalizeProfileSpec(null, kind) };
}

function normalizeToken(value) {
  return String(value).replaceAll('\\', '/').replace(/^\/+/, '').replace(/\/+$/, '');
}

function referenceVariants(reference) {
  const raw = String(reference);
  const variants = new Set([raw, normalizeToken(raw)]);
  if (raw.startsWith('localhost/')) {
    variants.add(normalizeToken(raw.slice('localhost/'.length)));
  }
  variants.add(normalizeToken(raw).split('/').pop());
  return [...variants].filter(Boolean);
}

function fileMatchTokens(file) {
  const values = [file.reference, file.path, file.id];
  const tokens = new Set();
  for (const value of values) {
    if (value === null || value === undefined) {
      continue;
    }
    const raw = String(value);
    tokens.add(raw);
    tokens.add(normalizeToken(raw));
    tokens.add(normalizeToken(raw).split('/').pop());
  }
  if (file.path) {
    const normalizedPath = normalizeToken(file.path);
    tokens.add(normalizedPath);
    if (normalizedPath.includes('/')) {
      tokens.add(normalizedPath.split('/').slice(-2).join('/'));
    }
  }
  return [...tokens].filter(Boolean);
}

function findProfileFile(nodeState, resolved) {
  if (!resolved.localhostProfile) {
    return { status: 'missing', reason: 'Localhost profile reference is empty', file: null };
  }
  const wanted = referenceVariants(resolved.localhostProfile);
  const candidates = nodeState.files.filter((file) => file.kind === resolved.kind);
  const exact = candidates.find((file) => fileMatchTokens(file).some((token) => wanted.includes(token)));
  if (exact) {
    return { status: 'found', reason: null, file: exact };
  }
  const targetPath = normalizeToken(resolved.localhostProfile);
  const suffixMatch = candidates.find((file) => {
    if (!file.path) {
      return false;
    }
    const filePath = normalizeToken(file.path);
    return filePath === targetPath || filePath.endsWith(`/${targetPath}`) || targetPath.endsWith(`/${filePath}`);
  });
  if (suffixMatch) {
    return { status: 'found', reason: null, file: suffixMatch };
  }
  return { status: 'missing', reason: `No ${resolved.kind} profile file matches ${resolved.localhostProfile}`, file: null };
}

export function normalizeSeccompAction(action) {
  return action === undefined || action === null ? null : String(action).toUpperCase();
}

function seccompActionAllows(action) {
  return action === 'SCMP_ACT_ALLOW' || action === 'SCMP_ACT_LOG';
}

function seccompActionBlocks(action) {
  return action === 'SCMP_ACT_ERRNO'
    || action === 'SCMP_ACT_KILL'
    || action === 'SCMP_ACT_KILL_PROCESS'
    || action === 'SCMP_ACT_KILL_THREAD'
    || action === 'SCMP_ACT_TRAP'
    || action === 'SCMP_ACT_TRACE';
}

export function parseSeccompProfile(content) {
  if (content === null || content === undefined) {
    return { valid: false, empty: true, errors: ['Seccomp profile content is empty'], profile: null };
  }
  let profile = content;
  if (typeof content === 'string') {
    const trimmed = content.trim();
    if (!trimmed) {
      return { valid: false, empty: true, errors: ['Seccomp profile content is empty'], profile: null };
    }
    try {
      profile = JSON.parse(trimmed);
    } catch (error) {
      return { valid: false, empty: false, errors: [`Invalid seccomp JSON: ${error.message}`], profile: null };
    }
  }
  if (!isPlainObject(profile) || Array.isArray(profile)) {
    return { valid: false, empty: false, errors: ['Seccomp profile must be a JSON object'], profile: null };
  }
  const rules = Array.isArray(profile.syscalls) ? profile.syscalls : [];
  const defaultAction = normalizeSeccompAction(profile.defaultAction);
  if (profile.defaultAction !== undefined && !defaultAction) {
    return { valid: false, empty: false, errors: ['Seccomp defaultAction is invalid'], profile };
  }
  const empty = !defaultAction && rules.length === 0;
  return { valid: true, empty, errors: [], profile };
}

export function seccompAllowsSyscall(analysisOrEffective, syscall) {
  const analysis = analysisOrEffective?.analysis ?? analysisOrEffective;
  if (!analysis || analysis.type === PROFILE_TYPE.EMPTY || analysis.type === PROFILE_TYPE.UNCONFINED) {
    return true;
  }
  if (analysis.type === PROFILE_TYPE.RUNTIME_DEFAULT || analysis.enforcement === 'runtime-default') {
    return null;
  }
  const rules = Array.isArray(analysis.rules) ? analysis.rules : [];
  const matching = rules.filter((rule) => Array.isArray(rule.names) && rule.names.includes(syscall));
  if (matching.length > 0) {
    const rule = matching[matching.length - 1];
    return seccompActionAllows(normalizeSeccompAction(rule.action));
  }
  if (!analysis.defaultAction) {
    return true;
  }
  return seccompActionAllows(analysis.defaultAction);
}

function analyzeSeccompProfile(file, parsed) {
  const profile = parsed.profile;
  const rules = (Array.isArray(profile.syscalls) ? profile.syscalls : []).map((rule) => ({
    names: Array.isArray(rule?.names) ? rule.names.map(String) : [],
    action: normalizeSeccompAction(rule?.action),
  }));
  const defaultAction = normalizeSeccompAction(profile.defaultAction);
  const defaultAllows = defaultAction ? seccompActionAllows(defaultAction) : true;
  const analysis = {
    type: PROFILE_TYPE.LOCALHOST,
    kind: SECURITY_KINDS.SECCOMP,
    defaultAction,
    defaultEnforcement: !defaultAction ? 'none' : defaultAllows ? 'allow' : 'deny',
    ruleCount: rules.length,
    rules,
    unrestricted: !defaultAction || defaultAllows,
    allowedSyscalls: defaultAllows ? '*' : [],
    deniedSyscalls: [],
    dangerousSyscallsAllowed: [],
  };
  for (const rule of rules) {
    for (const name of rule.names) {
      if (seccompActionAllows(rule.action)) {
        if (!defaultAllows && !analysis.allowedSyscalls.includes(name)) {
          analysis.allowedSyscalls.push(name);
        }
      } else if (seccompActionBlocks(rule.action) && !analysis.deniedSyscalls.includes(name)) {
        analysis.deniedSyscalls.push(name);
      }
    }
  }
  analysis.dangerousSyscallsAllowed = [...DANGEROUS_SYSCALLS].filter((name) => seccompAllowsSyscall(analysis, name) === true);
  return analysis;
}

function emptySeccompAnalysis() {
  return {
    type: PROFILE_TYPE.EMPTY,
    kind: SECURITY_KINDS.SECCOMP,
    defaultAction: null,
    defaultEnforcement: 'none',
    ruleCount: 0,
    rules: [],
    unrestricted: true,
    allowedSyscalls: '*',
    deniedSyscalls: [],
    dangerousSyscallsAllowed: [...DANGEROUS_SYSCALLS],
  };
}

function analyzeAppArmorProfile(file) {
  const content = typeof file.content === 'string'
    ? file.content
    : isPlainObject(file.content)
      ? String(file.content.profile ?? file.content.text ?? '')
      : '';
  const profileNameMatch = content.match(/^\s*profile\s+([^\s{]+)/m);
  return {
    type: PROFILE_TYPE.LOCALHOST,
    kind: SECURITY_KINDS.APP_ARMOR,
    mode: file.mode,
    enforced: file.mode === 'enforce',
    complain: file.mode === 'complain',
    profileName: profileNameMatch?.[1] ?? file.reference,
    contentBytes: content.length,
  };
}

function emptyAppArmorAnalysis() {
  return {
    type: PROFILE_TYPE.EMPTY,
    kind: SECURITY_KINDS.APP_ARMOR,
    mode: 'unconfined',
    enforced: false,
    complain: false,
    profileName: null,
    contentBytes: 0,
    unrestricted: true,
  };
}

export function inspectProfile(profile, capability, files) {
  if (profile.type === PROFILE_TYPE.RUNTIME_DEFAULT) {
    const ready = capability.enabled && capability.supportsRuntimeDefault;
    return {
      status: ready ? 'ready' : FINDING_CODE.CAPABILITY_UNSUPPORTED.toLowerCase().replace('capability_', 'capability-'),
      ready,
      reason: ready ? null : 'Node runtime does not support the RuntimeDefault profile',
      reference: null,
      file: null,
      analysis: null,
    };
  }
  if (profile.type === PROFILE_TYPE.UNCONFINED) {
    return { status: 'ready', ready: true, reason: null, reference: null, file: null, analysis: null };
  }
  if (profile.type !== PROFILE_TYPE.LOCALHOST) {
    return { status: 'unsupported-type', ready: false, reason: `Unsupported profile type ${profile.type}`, reference: profile.localhostProfile, file: null, analysis: null };
  }
  if (!capability.enabled || !capability.supportsLocalhost) {
    return {
      status: 'capability-unsupported',
      ready: false,
      reason: `Node runtime does not support Localhost ${profile.kind ?? ''} profiles`,
      reference: profile.localhostProfile,
      file: null,
      analysis: null,
    };
  }
  const match = findProfileFile({ files }, profile);
  if (match.status === 'missing') {
    return { status: 'missing', ready: false, reason: match.reason, reference: profile.localhostProfile, file: null, analysis: null };
  }
  const file = match.file;
  if (!file.exists || !file.synced || (profile.kind === SECURITY_KINDS.APP_ARMOR && !file.loaded)) {
    return {
      status: 'pending-sync',
      ready: false,
      reason: `Profile ${file.reference ?? file.path} is present in inventory but not synchronized or loaded`,
      reference: profile.localhostProfile,
      file: publicProfileFile(file),
      analysis: null,
    };
  }
  if (profile.kind === SECURITY_KINDS.SECCOMP) {
    const parsed = parseSeccompProfile(file.content);
    if (!parsed.valid) {
      return {
        status: 'invalid',
        ready: false,
        reason: parsed.errors.join('; '),
        reference: profile.localhostProfile,
        file: publicProfileFile(file),
        analysis: null,
        errors: parsed.errors,
      };
    }
    if (parsed.empty) {
      return {
        status: 'empty',
        ready: false,
        reason: 'Seccomp profile exists but contains no default action or syscall rules',
        reference: profile.localhostProfile,
        file: publicProfileFile(file),
        analysis: emptySeccompAnalysis(),
      };
    }
    return {
      status: 'ready',
      ready: true,
      reason: null,
      reference: profile.localhostProfile,
      file: publicProfileFile(file),
      analysis: analyzeSeccompProfile(file, parsed),
    };
  }
  if (file.content === null || file.content === undefined || file.content === '') {
    return {
      status: 'empty',
      ready: false,
      reason: 'AppArmor profile content is empty',
      reference: profile.localhostProfile,
      file: publicProfileFile(file),
      analysis: emptyAppArmorAnalysis(),
    };
  }
  return {
    status: 'ready',
    ready: true,
    reason: null,
    reference: profile.localhostProfile,
    file: publicProfileFile(file),
    analysis: analyzeAppArmorProfile(file),
  };
}

function publicProfileFile(file) {
  return {
    id: file.id,
    kind: file.kind,
    reference: file.reference,
    path: file.path,
    synced: file.synced,
    loaded: file.loaded,
    mode: file.mode,
    syncedAt: file.syncedAt,
    version: file.version ?? null,
    revision: file.revision ?? null,
    contentHash: file.contentHash ?? null,
    fingerprint: file.fingerprint ?? null,
  };
}

function publicProfile(profile) {
  return {
    kind: profile.kind,
    type: profile.type,
    localhostProfile: profile.localhostProfile,
    source: profile.source ?? null,
  };
}

function buildEffectiveProfile(profile, inspection, fallbackBehavior) {
  if (profile.type === PROFILE_TYPE.RUNTIME_DEFAULT) {
    return inspection.ready
      ? { type: PROFILE_TYPE.RUNTIME_DEFAULT, enforcement: 'runtime-default', ready: true, reference: null, analysis: null }
      : { type: PROFILE_TYPE.UNAVAILABLE, enforcement: 'none', ready: false, reference: null, analysis: null };
  }
  if (profile.type === PROFILE_TYPE.UNCONFINED) {
    return { type: PROFILE_TYPE.UNCONFINED, enforcement: 'none', ready: true, reference: null, analysis: null };
  }
  if (inspection.ready) {
    if (profile.kind === SECURITY_KINDS.SECCOMP) {
      return {
        type: PROFILE_TYPE.LOCALHOST,
        enforcement: 'seccomp-filter',
        ready: true,
        reference: inspection.reference,
        path: inspection.file?.path ?? null,
        analysis: inspection.analysis,
      };
    }
    return {
      type: PROFILE_TYPE.LOCALHOST,
      enforcement: `apparmor-${inspection.analysis.mode}`,
      ready: true,
      reference: inspection.reference,
      path: inspection.file?.path ?? null,
      mode: inspection.analysis.mode,
      analysis: inspection.analysis,
    };
  }
  if (inspection.status === 'empty') {
    return profile.kind === SECURITY_KINDS.SECCOMP
      ? { type: PROFILE_TYPE.EMPTY, enforcement: 'none', ready: false, reference: profile.localhostProfile, analysis: emptySeccompAnalysis() }
      : { type: PROFILE_TYPE.EMPTY, enforcement: 'none', ready: false, reference: profile.localhostProfile, analysis: emptyAppArmorAnalysis() };
  }
  if (fallbackBehavior === 'fail-closed' || inspection.status === 'capability-unsupported' || inspection.status === 'invalid') {
    return {
      type: PROFILE_TYPE.UNAVAILABLE,
      enforcement: 'none',
      ready: false,
      reference: profile.localhostProfile,
      reason: inspection.reason,
      analysis: null,
    };
  }
  return profile.kind === SECURITY_KINDS.SECCOMP
    ? { type: PROFILE_TYPE.EMPTY, enforcement: 'none', ready: false, reference: profile.localhostProfile, analysis: emptySeccompAnalysis() }
    : { type: PROFILE_TYPE.EMPTY, enforcement: 'none', ready: false, reference: profile.localhostProfile, analysis: emptyAppArmorAnalysis() };
}

function addFinding(findings, finding) {
  const duplicate = findings.some((existing) => existing.code === finding.code
    && existing.container === finding.container
    && existing.kind === finding.kind
    && existing.message === finding.message);
  if (!duplicate) {
    findings.push(finding);
  }
}

function findingsForProfile({ container, kind, requested, inspection, effective }) {
  const findings = [];
  const base = { scope: 'container', container: container.name, kind };
  if (inspection.status === 'missing') {
    addFinding(findings, {
      ...base,
      code: FINDING_CODE.PROFILE_MISSING,
      severity: 'critical',
      message: `${container.name} ${kind} Localhost profile is missing: ${requested.localhostProfile}`,
      details: { reference: requested.localhostProfile },
    });
  } else if (inspection.status === 'pending-sync') {
    addFinding(findings, {
      ...base,
      code: FINDING_CODE.PROFILE_PENDING_SYNC,
      severity: 'critical',
      message: `${container.name} ${kind} profile has not finished synchronizing or loading: ${requested.localhostProfile}`,
      details: { reference: requested.localhostProfile },
    });
  } else if (inspection.status === 'empty') {
    addFinding(findings, {
      ...base,
      code: FINDING_CODE.PROFILE_EMPTY,
      severity: 'critical',
      message: `${container.name} ${kind} Localhost profile is empty: ${requested.localhostProfile}`,
      details: { reference: requested.localhostProfile },
    });
  } else if (inspection.status === 'invalid') {
    addFinding(findings, {
      ...base,
      code: FINDING_CODE.PROFILE_INVALID,
      severity: 'critical',
      message: `${container.name} ${kind} profile is invalid: ${inspection.reason}`,
      details: { reference: requested.localhostProfile, errors: inspection.errors ?? [] },
    });
  } else if (inspection.status === 'capability-unsupported') {
    addFinding(findings, {
      ...base,
      code: FINDING_CODE.CAPABILITY_UNSUPPORTED,
      severity: 'critical',
      message: `${container.name} cannot use Localhost ${kind}: ${inspection.reason}`,
      details: { reference: requested.localhostProfile },
    });
  }
  if (effective.type === PROFILE_TYPE.EMPTY) {
    const dangerous = effective.analysis?.dangerousSyscallsAllowed ?? [];
    addFinding(findings, {
      ...base,
      code: FINDING_CODE.EMPTY_PROFILE_UNSAFE,
      severity: 'critical',
      message: `${container.name} ${kind} is executing with an empty profile and no enforcement`,
      details: {
        reference: effective.reference,
        unrestricted: true,
        dangerousSyscallsAllowed: dangerous.slice(0, 20),
      },
    });
  }
  if (effective.type === PROFILE_TYPE.UNAVAILABLE) {
    addFinding(findings, {
      ...base,
      code: FINDING_CODE.CAPABILITY_UNSUPPORTED,
      severity: 'critical',
      message: `${container.name} ${kind} has no enforceable profile at restart: ${effective.reason ?? 'profile unavailable'}`,
    });
  }
  if (kind === SECURITY_KINDS.APP_ARMOR && effective.type === PROFILE_TYPE.LOCALHOST && effective.mode === 'complain') {
    addFinding(findings, {
      ...base,
      code: 'APPARMOR_COMPLAIN_MODE',
      severity: 'warning',
      message: `${container.name} AppArmor profile ${effective.reference} is in complain mode and does not block access`,
    });
  }
  return findings;
}

function containerStatus(effectiveByKind, afterRollback) {
  const values = [effectiveByKind.seccomp, effectiveByKind.appArmor];
  if (afterRollback && values.every((profile) => profile.type === PROFILE_TYPE.RUNTIME_DEFAULT)) {
    return RESULT_STATUS.ROLLED_BACK;
  }
  if (values.some((profile) => profile.type === PROFILE_TYPE.EMPTY)) {
    return 'unsafe-empty-profile';
  }
  if (values.some((profile) => profile.type === PROFILE_TYPE.UNAVAILABLE)) {
    return 'blocked';
  }
  if (
    isEnforcingEffectiveProfile(SECURITY_KINDS.SECCOMP, effectiveByKind.seccomp)
    && isEnforcingEffectiveProfile(SECURITY_KINDS.APP_ARMOR, effectiveByKind.appArmor)
  ) {
    return 'localhost-enforced';
  }
  if (values.some((profile) => profile.type === PROFILE_TYPE.LOCALHOST && profile.ready)) {
    return 'weak-security-profile';
  }
  if (values.every((profile) => profile.type === PROFILE_TYPE.RUNTIME_DEFAULT)) {
    return 'runtime-default';
  }
  return 'partial-security-configuration';
}

function evaluateContainerRestart({ pod, container, nodeState, rollbackState, event, policy }) {
  const requestedSeccomp = resolveRequestedProfile(pod, container, SECURITY_KINDS.SECCOMP);
  const requestedAppArmor = resolveRequestedProfile(pod, container, SECURITY_KINDS.APP_ARMOR);
  const activeSeccomp = rollbackState.active
    ? { ...requestedSeccomp, type: rollbackState.target, localhostProfile: null, source: 'rollback' }
    : requestedSeccomp;
  const activeAppArmor = rollbackState.active
    ? { ...requestedAppArmor, type: rollbackState.target, localhostProfile: null, source: 'rollback' }
    : requestedAppArmor;
  const seccompInspection = inspectProfile(activeSeccomp, nodeState.capabilities.seccomp, nodeState.files);
  const appArmorInspection = inspectProfile(activeAppArmor, nodeState.capabilities.appArmor, nodeState.files);
  const effectiveSeccomp = buildEffectiveProfile(activeSeccomp, seccompInspection, policy.fallbackBehavior);
  const effectiveAppArmor = buildEffectiveProfile(activeAppArmor, appArmorInspection, policy.fallbackBehavior);
  const effective = { seccomp: effectiveSeccomp, appArmor: effectiveAppArmor };
  const findings = [
    ...findingsForProfile({ container, kind: SECURITY_KINDS.SECCOMP, requested: activeSeccomp, inspection: seccompInspection, effective: effectiveSeccomp }),
    ...findingsForProfile({ container, kind: SECURITY_KINDS.APP_ARMOR, requested: activeAppArmor, inspection: appArmorInspection, effective: effectiveAppArmor }),
  ];
  const security = evaluateContainerSecurity({
    seccomp: { requested: activeSeccomp, effective: effectiveSeccomp },
    appArmor: { requested: activeAppArmor, effective: effectiveAppArmor },
  });
  if (security.downgraded) {
    addFinding(findings, {
      scope: 'container',
      container: container.name,
      code: FINDING_CODE.SECURITY_DOWNGRADE,
      severity: 'critical',
      message: `${container.name} has an effective security level below the active requested profile`,
      details: security,
    });
  }
  for (const kind of [SECURITY_KINDS.SECCOMP, SECURITY_KINDS.APP_ARMOR]) {
    const level = security.levels[kind];
    const effective = kind === SECURITY_KINDS.SECCOMP ? effectiveSeccomp : effectiveAppArmor;
    if (level.downgraded && effective.type === PROFILE_TYPE.LOCALHOST) {
      addFinding(findings, {
        scope: 'container',
        container: container.name,
        kind,
        code: FINDING_CODE.WEAK_SECURITY_PROFILE,
        severity: 'critical',
        message: `${container.name} ${kind} Localhost profile is present but not enforcing the requested security level`,
        details: { levels: level, mode: effective.mode ?? null, unrestricted: effective.analysis?.unrestricted ?? null },
      });
    }
  }
  const profileBinding = {
    seccomp: buildProfileBinding(activeSeccomp, seccompInspection, event),
    appArmor: buildProfileBinding(activeAppArmor, appArmorInspection, event),
  };
  return {
    key: container.key,
    name: container.name,
    kind: container.kind,
    restart: {
      at: event?.at ?? null,
      atMs: event?.atMs ?? null,
      sequence: event?.sequence ?? null,
      reason: event?.reason ?? null,
      observed: event?.type === EVENT_TYPE.POD_RESTART,
      afterRollback: Boolean(rollbackState.active),
    },
    requested: {
      seccomp: publicProfile(requestedSeccomp),
      appArmor: publicProfile(requestedAppArmor),
    },
    active: {
      seccomp: publicProfile(activeSeccomp),
      appArmor: publicProfile(activeAppArmor),
    },
    node: {
      seccomp: inspectionSummary(seccompInspection, nodeState.capabilities.seccomp),
      appArmor: inspectionSummary(appArmorInspection, nodeState.capabilities.appArmor),
    },
    effective,
    security,
    profileBinding,
    stale: null,
    status: containerStatus(effective, rollbackState.active),
    findings,
  };
}

function buildProfileBinding(profile, inspection, event) {
  const file = inspection.file ?? null;
  return {
    kind: profile.kind,
    type: profile.type,
    reference: profile.localhostProfile ?? null,
    status: inspection.status,
    ready: inspection.ready,
    version: file?.version ?? null,
    revision: file?.revision ?? null,
    contentHash: file?.contentHash ?? null,
    fingerprint: file?.fingerprint ?? null,
    boundAt: event?.at ?? null,
    boundAtMs: event?.atMs ?? null,
    boundSequence: event?.sequence ?? null,
  };
}

function inspectionSummary(inspection, capability) {
  return {
    status: inspection.status,
    ready: inspection.ready,
    reason: inspection.reason,
    reference: inspection.reference,
    capability: {
      enabled: capability.enabled,
      supportsRuntimeDefault: capability.supportsRuntimeDefault,
      supportsLocalhost: capability.supportsLocalhost,
      loadedProfiles: capability.loadedProfiles,
    },
    profileFile: inspection.file ?? null,
  };
}

function createNodeState(node) {
  return {
    name: node.name,
    capabilities: structuredClone(node.capabilities),
    files: node.profileFiles.map((file) => structuredClone(file)),
  };
}

function profileMatchesReference(file, reference, kind) {
  if (file.kind !== kind || !reference) {
    return false;
  }
  const wanted = referenceVariants(reference);
  return fileMatchTokens(file).some((token) => wanted.includes(token));
}

function applyProfileSyncedEvent(nodeState, event) {
  const references = asStringArray(event.profileReferences ?? event.references);
  if (event.profile || event.reference || event.profileReference) {
    references.push(...asStringArray(event.profile ?? event.reference ?? event.profileReference));
  }
  for (const reference of references) {
    const kind = event.kind ?? event.profileKind ?? inferProfileKind({ kind: event.kind, reference, path: reference });
    const existing = nodeState.files.find((file) => profileMatchesReference(file, reference, kind));
    if (existing) {
      existing.synced = true;
      existing.exists = true;
      existing.loaded = event.loaded ?? true;
      if (event.mode) {
        existing.mode = event.mode;
      }
      if (event.content !== undefined) {
        existing.content = event.content;
      }
      if (event.version !== undefined || event.profileVersion !== undefined) {
        existing.version = normalizeLabel(event.version ?? event.profileVersion);
      }
      if (event.revision !== undefined || event.revisionNumber !== undefined || event.contentRevision !== undefined) {
        existing.revision = normalizeLabel(event.revision ?? event.revisionNumber ?? event.contentRevision);
      }
      const eventHash = event.contentHash ?? event.hash ?? event.checksum ?? event.sha256;
      if (eventHash !== undefined) {
        existing.contentHash = String(eventHash);
      }
      existing.fingerprint = resolveProfileFingerprint(event, existing.content, existing.kind);
      if (event.at !== undefined) {
        existing.syncedAt = event.at;
      }
    } else {
      nodeState.files.push(normalizeProfileFile({
        kind,
        reference,
        path: event.path ?? null,
        content: event.content ?? null,
        synced: true,
        loaded: event.loaded ?? true,
        mode: event.mode ?? null,
        syncedAt: event.at ?? null,
      }));
    }
  }
  const inlineFiles = event.profileFiles ?? event.files ?? [];
  for (const file of inlineFiles) {
    const normalized = normalizeProfileFile(file);
    const existingIndex = nodeState.files.findIndex((existing) => existing.id === normalized.id
      || profileMatchesReference(existing, normalized.reference ?? normalized.path, normalized.kind));
    if (existingIndex >= 0) {
      nodeState.files[existingIndex] = normalized;
    } else {
      nodeState.files.push(normalized);
    }
  }
}

function applyNodeEvent(nodeState, event) {
  if (event.type === EVENT_TYPE.PROFILE_SYNCED) {
    applyProfileSyncedEvent(nodeState, event);
    return;
  }
  if (event.type === EVENT_TYPE.PROFILE_REMOVED) {
    const references = asStringArray(event.profile ?? event.reference ?? event.profileReference);
    for (const reference of references) {
      for (const file of nodeState.files) {
        if (profileMatchesReference(file, reference, event.kind ?? file.kind)) {
          file.synced = false;
          file.loaded = false;
          file.exists = false;
        }
      }
    }
    return;
  }
  if (event.type === EVENT_TYPE.CAPABILITIES_CHANGED) {
    const capabilities = event.capabilities ?? event.runtime ?? {};
    if (capabilities.seccomp !== undefined) {
      nodeState.capabilities.seccomp = normalizeCapability(capabilities.seccomp);
    }
    if (capabilities.appArmor !== undefined) {
      nodeState.capabilities.appArmor = normalizeCapability(capabilities.appArmor);
    }
  }
}

function restartScopeKeys(event, entries) {
  if (event.containers.length === 0) {
    return entries.map((entry) => entry.key);
  }
  return event.containers.map((name) => {
    const match = entries.find((entry) => entry.name === name);
    if (!match) {
      throw new TransitionValidationError(`Restart event references unknown container ${name}`, { container: name });
    }
    return match.key;
  });
}

function publicTimelineRecord(record) {
  return {
    sequence: record.sequence,
    type: record.type,
    at: record.at,
    atMs: record.atMs,
    scope: record.scope,
    reason: record.reason ?? null,
    containers: record.containers.map((container) => ({
      key: container.key,
      name: container.name,
      kind: container.kind,
      status: container.status,
      effective: container.effective,
      node: container.node,
      findings: container.findings,
      restart: container.restart,
    })),
  };
}

export function buildRollbackPlan(entries, reason, target = PROFILE_TYPE.RUNTIME_DEFAULT) {
  return {
    required: true,
    scope: 'pod',
    target,
    reason,
    atomic: true,
    containers: entries.map((entry) => ({
      key: entry.key,
      name: entry.name,
      kind: entry.kind,
      seccomp: { type: target, localhostProfile: null },
      appArmor: { type: target, localhostProfile: null },
    })),
    requiredEvents: [
      { type: EVENT_TYPE.ROLLBACK, scope: 'pod', target },
      { type: EVENT_TYPE.POD_RESTART, scope: 'pod', reason: 'Apply atomic rollback to every container' },
    ],
  };
}

function hasUnsafeEffective(container) {
  return [container.effective.seccomp, container.effective.appArmor].some((profile) => (
    profile.type === PROFILE_TYPE.EMPTY || profile.type === PROFILE_TYPE.UNAVAILABLE
  ));
}

function hasLocalhostEffective(container) {
  return isEnforcingEffectiveProfile(SECURITY_KINDS.SECCOMP, container.effective.seccomp)
    && isEnforcingEffectiveProfile(SECURITY_KINDS.APP_ARMOR, container.effective.appArmor);
}

function detectPartialSwitch(restartRecords) {
  for (const record of restartRecords) {
    const activeLocalhost = record.containers.filter((container) => (
      container.active.seccomp.type === PROFILE_TYPE.LOCALHOST
      || container.active.appArmor.type === PROFILE_TYPE.LOCALHOST
    ));
    if (activeLocalhost.length === 0) {
      continue;
    }
    const enforced = record.containers.filter(hasLocalhostEffective);
    const unsafe = record.containers.filter(hasUnsafeEffective);
    const mixedKinds = record.containers.some((container) => {
      const types = [container.effective.seccomp.type, container.effective.appArmor.type];
      return types.includes(PROFILE_TYPE.LOCALHOST) && types.some((type) => type !== PROFILE_TYPE.LOCALHOST && type !== PROFILE_TYPE.RUNTIME_DEFAULT);
    });
    if (enforced.length > 0 && (unsafe.length > 0 || enforced.length < activeLocalhost.length || mixedKinds)) {
      return {
        detected: true,
        atSequence: record.sequence,
        at: record.at,
        enforcedContainers: enforced.map((container) => container.name),
        unsafeContainers: unsafe.map((container) => container.name),
      };
    }
  }
  return { detected: false };
}

function bindingGenerationChanged(currentFile, binding) {
  if (!currentFile) {
    return ['PROFILE_REMOVED_OR_MISSING'];
  }
  const reasons = [];
  if (!currentFile.exists || !currentFile.synced || (currentFile.kind === SECURITY_KINDS.APP_ARMOR && !currentFile.loaded)) {
    reasons.push('PROFILE_NOT_SYNCHRONIZED');
  }
  if (binding.fingerprint && currentFile.fingerprint && binding.fingerprint !== currentFile.fingerprint) {
    reasons.push('PROFILE_CONTENT_FINGERPRINT_CHANGED');
  }
  if (currentFile.version && (binding.version === null || compareLabelValues(currentFile.version, binding.version))) {
    reasons.push('PROFILE_VERSION_ADVANCED');
  }
  if (currentFile.revision && (binding.revision === null || compareLabelValues(currentFile.revision, binding.revision))) {
    reasons.push('PROFILE_REVISION_ADVANCED');
  }
  if (binding.contentHash && currentFile.contentHash && binding.contentHash !== currentFile.contentHash) {
    reasons.push('PROFILE_CONTENT_HASH_CHANGED');
  }
  return reasons;
}

function detectStaleProfileBindings({ latest, nodeState, event, staleIncidents }) {
  for (const snapshot of latest.values()) {
    for (const kind of [SECURITY_KINDS.SECCOMP, SECURITY_KINDS.APP_ARMOR]) {
      const binding = snapshot.profileBinding?.[kind];
      if (!binding || binding.type !== PROFILE_TYPE.LOCALHOST || binding.status !== 'ready' || !binding.fingerprint) {
        continue;
      }
      const match = findProfileFile(nodeState, { kind, localhostProfile: binding.reference });
      const currentFile = match.status === 'found' ? match.file : null;
      const reasons = bindingGenerationChanged(currentFile, binding);
      if (reasons.length === 0) {
        continue;
      }
      const incident = {
        code: FINDING_CODE.PROFILE_STALE,
        severity: 'critical',
        scope: 'container',
        container: snapshot.name,
        kind,
        atSequence: event.sequence,
        at: event.at,
        reference: binding.reference,
        reasons,
        bound: {
          version: binding.version,
          revision: binding.revision,
          contentHash: binding.contentHash,
          fingerprint: binding.fingerprint,
          boundSequence: binding.boundSequence,
        },
        current: currentFile ? publicProfileFile(currentFile) : null,
        message: `${snapshot.name} ${kind} continues using a stale ${binding.reference} binding after node profile state changed`,
      };
      staleIncidents.push(incident);
      snapshot.stale = {
        detected: true,
        incidents: [...(snapshot.stale?.incidents ?? []), incident],
      };
    }
  }
}

export function evaluateTransition(input) {
  const scenario = normalizeScenario(input);
  const entries = listContainers(scenario.pod, scenario.policy);
  if (entries.length === 0) {
    throw new TransitionValidationError('Pod must contain at least one container or initContainer');
  }

  const nodeState = createNodeState(scenario.node);
  const rollbackState = {
    active: false,
    eventSequences: [],
    at: null,
    atMs: null,
    target: scenario.policy.rollbackTarget,
    reason: null,
  };
  const latest = new Map();
  const restartRecords = [];
  const timeline = [];
  const staleIncidents = [];
  const orderedEvents = orderEvents(scenario.events, scenario.policy)
    .map((event, sequence) => ({ ...event, sequence }));

  orderedEvents.forEach((event, sequence) => {
    if (event.type === EVENT_TYPE.PROFILE_SYNCED
      || event.type === EVENT_TYPE.PROFILE_REMOVED
      || event.type === EVENT_TYPE.CAPABILITIES_CHANGED) {
      applyNodeEvent(nodeState, event);
      timeline.push({
        sequence,
        type: event.type,
        at: event.at,
        atMs: event.atMs,
        summary: event.type === EVENT_TYPE.PROFILE_SYNCED ? 'Node profile state updated' : 'Node capability state updated',
      });
      if (event.type === EVENT_TYPE.PROFILE_SYNCED || event.type === EVENT_TYPE.PROFILE_REMOVED) {
        detectStaleProfileBindings({ latest, nodeState, event, staleIncidents });
      }
      return;
    }

    if (event.type === EVENT_TYPE.CAPACITY_SAMPLE || event.type === EVENT_TYPE.SCHEDULING_SAMPLE) {
      timeline.push({
        sequence: event.sequence,
        type: event.type,
        at: event.at,
        atMs: event.atMs,
        summary: event.type === EVENT_TYPE.CAPACITY_SAMPLE ? 'Capacity observation recorded' : 'Scheduling latency observation recorded',
      });
      return;
    }

    if (event.type === EVENT_TYPE.ROLLBACK) {
      rollbackState.active = true;
      rollbackState.eventSequences.push(sequence);
      rollbackState.at = event.at;
      rollbackState.atMs = event.atMs;
      rollbackState.target = event.target ?? scenario.policy.rollbackTarget;
      rollbackState.reason = event.reason ?? 'Atomic rollback requested';
      timeline.push({
        sequence,
        type: event.type,
        at: event.at,
        atMs: event.atMs,
        scope: event.scope ?? 'pod',
        target: rollbackState.target,
        reason: rollbackState.reason,
      });
      if (event.restart === true || event.restarted === true) {
        const restartEvent = { ...event, type: EVENT_TYPE.POD_RESTART, reason: event.restartReason ?? 'Rollback applied and Pod restarted', sequence: event.sequence };
        const snapshots = restartScopeKeys(restartEvent, entries).map((key) => {
          const entry = entries.find((candidate) => candidate.key === key);
          return evaluateContainerRestart({ pod: scenario.pod, container: entry, nodeState, rollbackState, event: restartEvent, policy: scenario.policy });
        });
        snapshots.forEach((snapshot) => latest.set(snapshot.key, snapshot));
        const record = { sequence, type: EVENT_TYPE.POD_RESTART, at: event.at, atMs: event.atMs, scope: 'pod', reason: restartEvent.reason, containers: snapshots };
        restartRecords.push(record);
        timeline.push(publicTimelineRecord(record));
      }
      return;
    }

    if (event.type === EVENT_TYPE.POD_RESTART) {
      const restartEvent = { ...event, sequence };
      const keys = restartScopeKeys(restartEvent, entries);
      const snapshots = keys.map((key) => {
        const entry = entries.find((candidate) => candidate.key === key);
        return evaluateContainerRestart({ pod: scenario.pod, container: entry, nodeState, rollbackState, event: restartEvent, policy: scenario.policy });
      });
      snapshots.forEach((snapshot) => latest.set(snapshot.key, snapshot));
      const record = {
        sequence,
        type: EVENT_TYPE.POD_RESTART,
        at: event.at,
        atMs: event.atMs,
        scope: event.scope ?? 'pod',
        reason: event.reason ?? null,
        containers: snapshots,
      };
      restartRecords.push(record);
      timeline.push(publicTimelineRecord(record));
    }
  });

  for (const entry of entries) {
    if (!latest.has(entry.key)) {
      const snapshot = evaluateContainerRestart({
        pod: scenario.pod,
        container: entry,
        nodeState,
        rollbackState,
        event: { type: null, at: scenario.evaluatedAt ?? null, atMs: toEpochMs(scenario.evaluatedAt, 'evaluatedAt'), sequence: null },
        policy: scenario.policy,
      });
      latest.set(entry.key, snapshot);
    }
  }

  const containers = entries.map((entry) => latest.get(entry.key));
  const partial = detectPartialSwitch(restartRecords);
  const currentUnsafe = containers.filter(hasUnsafeEffective);
  const currentLocalhost = containers.filter(hasLocalhostEffective);
  const capacityReport = evaluateCapacityReport(scenario, orderedEvents, scenario.policy);
  const schedulingReport = evaluateSchedulingReport(scenario, orderedEvents, scenario.policy);
  const migrationSloPassed = capacityReport.passed && schedulingReport.passed;
  const downgradeContainers = new Set();
  for (const record of restartRecords) {
    for (const container of record.containers) {
      if (container.security?.downgraded) {
        downgradeContainers.add(container.name);
      }
    }
  }
  for (const container of containers) {
    if (container.security?.downgraded) {
      downgradeContainers.add(container.name);
    }
  }
  const securityDowngradeDetected = downgradeContainers.size > 0;
  const staleDetected = staleIncidents.length > 0 || containers.some((container) => container.stale?.detected);
  const capabilityIssues = [];
  for (const kind of [SECURITY_KINDS.SECCOMP, SECURITY_KINDS.APP_ARMOR]) {
    const capability = nodeState.capabilities[kind];
    if (!capability.enabled || !capability.supportsLocalhost) {
      capabilityIssues.push({
        code: FINDING_CODE.CAPABILITY_UNSUPPORTED,
        severity: 'critical',
        scope: 'node',
        kind,
        message: `Node ${nodeState.name} lacks ${kind} Localhost runtime capability`,
        details: capability,
      });
    }
  }

  const requestedProfileChecks = entries.map((entry) => {
    const seccompRequested = resolveRequestedProfile(scenario.pod, entry, SECURITY_KINDS.SECCOMP);
    const appArmorRequested = resolveRequestedProfile(scenario.pod, entry, SECURITY_KINDS.APP_ARMOR);
    const seccompInspection = inspectProfile(
      seccompRequested,
      nodeState.capabilities.seccomp,
      nodeState.files,
    );
    const appArmorInspection = inspectProfile(
      appArmorRequested,
      nodeState.capabilities.appArmor,
      nodeState.files,
    );
    return {
      name: entry.name,
      kind: entry.kind,
      seccomp: inspectionSummary(seccompInspection, nodeState.capabilities.seccomp),
      appArmor: inspectionSummary(appArmorInspection, nodeState.capabilities.appArmor),
    };
  });
  const requestedProfilesReady = requestedProfileChecks.every(
    (check) => check.seccomp.ready && check.appArmor.ready,
  );
  const nodeReady = capabilityIssues.length === 0 && requestedProfilesReady;

  const rollbackEventSequence = rollbackState.eventSequences.at(-1) ?? null;
  const restartAfterRollback = restartRecords.some((record) => rollbackEventSequence !== null && record.sequence >= rollbackEventSequence && record.containers.every((container) => container.restart.afterRollback));
  const allRolledBack = rollbackState.active
    && containers.every((container) => [container.effective.seccomp, container.effective.appArmor].every((profile) => profile.type === rollbackState.target));
  const rollbackCompleted = rollbackState.active && restartAfterRollback && allRolledBack;

  const podRequestsLocalhost = [
    scenario.pod.securityContext?.seccompProfile?.type === PROFILE_TYPE.LOCALHOST,
    scenario.pod.securityContext?.appArmorProfile?.type === PROFILE_TYPE.LOCALHOST,
    ...scenario.pod.containers.flatMap((container) => [
      container.securityContext?.seccompProfile?.type === PROFILE_TYPE.LOCALHOST,
      container.securityContext?.appArmorProfile?.type === PROFILE_TYPE.LOCALHOST,
    ]),
  ].some(Boolean);

  const rollbackRequired = scenario.policy.atomicRollback
    && (partial.detected
      || currentUnsafe.length > 0
      || capabilityIssues.length > 0
      || Boolean(rollbackState.active)
      || securityDowngradeDetected
      || staleDetected
      || !capacityReport.passed
      || !schedulingReport.passed
      || (podRequestsLocalhost && currentLocalhost.length < entries.length));

  let rollbackStatus = 'not-required';
  if (rollbackRequired) {
    if (!rollbackState.active) {
      rollbackStatus = 'required';
    } else if (!rollbackCompleted) {
      rollbackStatus = 'pending-restart';
    } else {
      rollbackStatus = 'completed';
    }
  } else if (rollbackState.active) {
    rollbackStatus = rollbackCompleted ? 'completed' : 'pending-restart';
  }

  const staleContainerNames = [...new Set(staleIncidents.map((incident) => incident.container))];
  const rollbackReason = partial.detected
    ? `Partial Localhost switch detected at event ${partial.atSequence}: ${partial.enforcedContainers.join(', ')} were enforced while ${partial.unsafeContainers.join(', ')} used an empty/unavailable profile`
    : staleDetected
      ? `Stale profile binding detected for ${staleContainerNames.join(', ')}; every container must return to RuntimeDefault`
      : securityDowngradeDetected
        ? `Security level downgrade detected for ${[...downgradeContainers].join(', ')}; every container must return to RuntimeDefault`
        : !capacityReport.passed
          ? capacityReport.violations[0]?.message ?? 'Migration capacity drop exceeds the allowed limit'
          : !schedulingReport.passed
            ? schedulingReport.violations[0]?.message ?? 'Recovered scheduling latency exceeds the baseline bound'
            : currentUnsafe.length > 0
              ? `Unsafe or unavailable profile execution detected for ${currentUnsafe.map((container) => container.name).join(', ')}`
              : capabilityIssues.length > 0
                ? 'Node runtime does not satisfy Localhost capability requirements'
                : rollbackState.reason ?? 'Atomic Pod-wide rollback is required by the migration safety contract';
  const rollbackPlan = rollbackRequired || rollbackState.active
    ? buildRollbackPlan(entries, rollbackReason, rollbackState.target || scenario.policy.rollbackTarget)
    : null;
  if (rollbackPlan && rollbackState.active) {
    rollbackPlan.requestedByEvent = true;
    rollbackPlan.at = rollbackState.at;
  }
  if (rollbackCompleted) {
    rollbackPlan.completed = true;
    rollbackPlan.status = 'completed';
  } else if (rollbackState.active) {
    rollbackPlan.completed = false;
    rollbackPlan.status = 'pending-restart';
  }

  const atomicTransitionBlocked = partial.detected
    || currentUnsafe.length > 0
    || capabilityIssues.length > 0
    || rollbackState.active
    || securityDowngradeDetected
    || staleDetected
    || !migrationSloPassed;
  const applied = currentLocalhost.length === entries.length
    && currentUnsafe.length === 0
    && capabilityIssues.length === 0
    && migrationSloPassed
    && !securityDowngradeDetected
    && !staleDetected
    && !atomicTransitionBlocked;

  let status = RESULT_STATUS.NOT_APPLIED;
  if (rollbackCompleted) {
    status = RESULT_STATUS.ROLLED_BACK;
  } else if (applied) {
    status = RESULT_STATUS.APPLIED;
  } else if (partial.detected && !rollbackState.active) {
    status = RESULT_STATUS.PARTIAL_ROLLBACK_REQUIRED;
  } else if (rollbackStatus === 'pending-restart') {
    status = RESULT_STATUS.ROLLBACK_PENDING;
  } else if (rollbackRequired) {
    status = RESULT_STATUS.PARTIAL_ROLLBACK_REQUIRED;
  }

  const findings = [];
  for (const container of containers) {
    for (const finding of container.findings) {
      addFinding(findings, finding);
    }
  }
  for (const issue of capabilityIssues) {
    addFinding(findings, issue);
  }
  for (const record of restartRecords) {
    for (const container of record.containers) {
      if (container.security?.downgraded) {
        addFinding(findings, {
          scope: 'container',
          container: container.name,
          code: FINDING_CODE.SECURITY_DOWNGRADE,
          severity: 'critical',
          atSequence: record.sequence,
          message: `${container.name} restart at sequence ${record.sequence} ran below the active requested security level`,
          details: container.security,
        });
      }
    }
  }
  for (const incident of staleIncidents) {
    addFinding(findings, incident);
  }
  for (const report of [capacityReport, schedulingReport]) {
    for (const violation of report.violations) {
      addFinding(findings, violation);
    }
  }
  if (partial.detected) {
    addFinding(findings, {
      code: FINDING_CODE.PARTIAL_CONTAINER_SWITCH,
      severity: 'critical',
      scope: 'pod',
      message: 'Only part of the Pod reached Localhost enforcement; the entire Pod must roll back to RuntimeDefault',
      details: partial,
    });
  }
  if (rollbackRequired && !rollbackState.active) {
    addFinding(findings, {
      code: FINDING_CODE.ROLLBACK_REQUIRED,
      severity: 'critical',
      scope: 'pod',
      message: 'Atomic Pod-wide rollback to RuntimeDefault is required',
      details: { plan: rollbackPlan },
    });
  }
  if (rollbackCompleted) {
    addFinding(findings, {
      code: FINDING_CODE.ROLLBACK_COMPLETED,
      severity: 'info',
      scope: 'pod',
      message: 'Every container is executing RuntimeDefault after the rollback restart',
      details: { at: rollbackState.at },
    });
  }

  const requestedProfileSummary = entries.map((entry) => {
    const snapshot = latest.get(entry.key);
    return {
      name: entry.name,
      kind: entry.kind,
      seccomp: snapshot.requested.seccomp,
      appArmor: snapshot.requested.appArmor,
    };
  });

  return {
    schemaVersion: '1.0.0',
    mode: 'local-simulation',
    kubernetesConnected: false,
    pod: {
      name: scenario.pod.name,
      namespace: scenario.pod.namespace,
      containerCount: entries.length,
      containers: requestedProfileSummary,
    },
    node: {
      name: nodeState.name,
      ready: nodeReady,
      capabilities: nodeState.capabilities,
      profileCount: nodeState.files.length,
      profiles: nodeState.files.map(publicProfileFile),
      requestedProfiles: requestedProfileChecks,
    },
    transition: {
      from: scenario.transition?.from ?? PROFILE_TYPE.RUNTIME_DEFAULT,
      to: scenario.transition?.to ?? PROFILE_TYPE.LOCALHOST,
      scope: scenario.transition?.scope ?? 'pod-all-containers',
      atomic: scenario.policy.atomicRollback,
    },
    applied,
    status,
    rollback: rollbackPlan ? {
      required: rollbackPlan.required,
      status: rollbackStatus,
      scope: rollbackPlan.scope,
      target: rollbackPlan.target,
      reason: rollbackPlan.reason,
      completed: Boolean(rollbackPlan.completed),
      containers: rollbackPlan.containers,
      requiredEvents: rollbackPlan.requiredEvents,
    } : {
      required: false,
      status: 'not-required',
      scope: null,
      target: null,
      reason: null,
      completed: false,
      containers: [],
      requiredEvents: [],
    },
    partialSwitch: partial,
    security: {
      downgradeDetected: securityDowngradeDetected,
      downgradedContainers: [...downgradeContainers],
      containers: containers.map((container) => ({
        name: container.name,
        kind: container.kind,
        status: container.status,
        security: container.security,
        profileBinding: container.profileBinding,
        stale: container.stale,
      })),
    },
    staleProfiles: {
      detected: staleDetected,
      count: staleIncidents.length,
      incidents: staleIncidents,
    },
    capacity: capacityReport,
    scheduling: schedulingReport,
    migrationSlo: {
      passed: migrationSloPassed,
      capacityPassed: capacityReport.passed,
      schedulingPassed: schedulingReport.passed,
    },
    containers,
    timeline,
    findings,
    summary: {
      totalContainers: entries.length,
      localhostEnforcedContainers: currentLocalhost.map((container) => container.name),
      unsafeContainers: currentUnsafe.map((container) => container.name),
      criticalFindingCount: findings.filter((finding) => finding.severity === 'critical').length,
      restartCount: restartRecords.length,
      rollbackEventCount: rollbackState.eventSequences.length,
      securityDowngradeCount: downgradeContainers.size,
      staleProfileCount: staleIncidents.length,
      capacityDropRatio: capacityReport.observedDropRatio,
      capacityLimitRatio: capacityReport.limitDropRatio,
      schedulingRecoveredMaxDelayMs: schedulingReport.recoveredMaxDelayMs,
      schedulingBaselineDelayMs: schedulingReport.baselineDelayMs,
      migrationSloPassed: migrationSloPassed,
    },
  };
}

export const computeActualConfigurations = evaluateTransition;
export { computeProfileFingerprint as profileFingerprint };
export { evaluateCapacityReport, evaluateSchedulingReport, SECURITY_LEVEL } from './migration-policy.js';

export default {
  evaluateTransition,
  computeActualConfigurations,
  normalizeScenario,
  resolveRequestedProfile,
  inspectProfile,
  parseSeccompProfile,
  seccompAllowsSyscall,
  buildRollbackPlan,
  profileFingerprint: computeProfileFingerprint,
  evaluateCapacityReport,
  evaluateSchedulingReport,
  PROFILE_TYPE,
  EVENT_TYPE,
  RESULT_STATUS,
  FINDING_CODE,
  TransitionValidationError,
};
