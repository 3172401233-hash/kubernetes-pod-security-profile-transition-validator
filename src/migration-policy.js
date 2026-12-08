export const SECURITY_LEVEL = Object.freeze({
  NONE: 0,
  PERMISSIVE_LOCALHOST: 2,
  RUNTIME_DEFAULT: 3,
  ENFORCED_LOCALHOST: 4,
});

export const DEFAULT_CAPACITY_DROP_LIMIT = 0.2;

export function isPlainObject(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

export function stableStringify(value) {
  if (value === undefined || value === null) {
    return 'null';
  }
  if (typeof value !== 'object') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => stableStringify(item)).join(',')}]`;
  }
  const keys = Object.keys(value).sort();
  return `{${keys.map((key) => `${JSON.stringify(key)}:${stableStringify(value[key])}`).join(',')}}`;
}

export function fnv1a32Hex(value) {
  const text = typeof value === 'string' ? value : stableStringify(value);
  let hash = 0x811c9dc5;
  for (let index = 0; index < text.length; index += 1) {
    hash ^= text.charCodeAt(index);
    hash = Math.imul(hash, 0x01000193) >>> 0;
  }
  return hash.toString(16).padStart(8, '0');
}

export function profileFingerprint(content, kind = 'seccomp', mode = null) {
  const normalized = typeof content === 'string' ? content.trim() : stableStringify(content ?? null);
  return `fnv1a-${fnv1a32Hex(`${kind}:${mode ?? ''}:${normalized}`)}`;
}

function numericValue(...values) {
  for (const value of values) {
    if (typeof value === 'number' && Number.isFinite(value)) {
      return value;
    }
    if (typeof value === 'string' && value.trim() !== '') {
      const parsed = Number(value.replace('%', '').trim());
      if (Number.isFinite(parsed)) {
        return parsed;
      }
    }
  }
  return null;
}

function parseTimeMs(value) {
  if (value === undefined || value === null) {
    return null;
  }
  if (typeof value === 'number' && Number.isFinite(value)) {
    return value;
  }
  if (typeof value === 'string') {
    const numeric = Number(value);
    if (value.trim() !== '' && Number.isFinite(numeric) && /^-?\d+(?:\.\d+)?$/.test(value.trim())) {
      return numeric;
    }
    const parsed = Date.parse(value);
    return Number.isNaN(parsed) ? null : parsed;
  }
  return null;
}

export function normalizeRatioLimit(value, fallback) {
  if (value === undefined || value === null || value === '') {
    return fallback;
  }
  if (typeof value === 'string' && value.trim().endsWith('%')) {
    const parsed = Number(value.trim().slice(0, -1));
    return Number.isFinite(parsed) ? parsed / 100 : fallback;
  }
  const parsed = typeof value === 'number' ? value : Number(value);
  if (!Number.isFinite(parsed)) {
    return fallback;
  }
  if (parsed > 1 && parsed <= 100) {
    return parsed / 100;
  }
  return parsed;
}

export function effectiveSecurityLevel(kind, profile) {
  if (!profile || typeof profile !== 'object') {
    return SECURITY_LEVEL.NONE;
  }
  if (profile.type === 'RuntimeDefault' && profile.ready !== false) {
    return SECURITY_LEVEL.RUNTIME_DEFAULT;
  }
  if (profile.type !== 'Localhost' || profile.ready === false) {
    return SECURITY_LEVEL.NONE;
  }
  if (kind === 'appArmor' || String(profile.enforcement ?? '').startsWith('apparmor-')) {
    return profile.mode === 'enforce' || profile.enforcement === 'apparmor-enforce'
      ? SECURITY_LEVEL.ENFORCED_LOCALHOST
      : SECURITY_LEVEL.PERMISSIVE_LOCALHOST;
  }
  if (kind === 'seccomp' || profile.enforcement === 'seccomp-filter' || profile.analysis?.kind === 'seccomp') {
    return profile.analysis?.unrestricted === false
      ? SECURITY_LEVEL.ENFORCED_LOCALHOST
      : SECURITY_LEVEL.PERMISSIVE_LOCALHOST;
  }
  return SECURITY_LEVEL.ENFORCED_LOCALHOST;
}

export function isEnforcingEffectiveProfile(kind, profile) {
  return effectiveSecurityLevel(kind, profile) === SECURITY_LEVEL.ENFORCED_LOCALHOST;
}

function requestedSecurityLevel(spec) {
  if (!spec) {
    return SECURITY_LEVEL.RUNTIME_DEFAULT;
  }
  if (spec.type === 'Localhost') {
    return SECURITY_LEVEL.ENFORCED_LOCALHOST;
  }
  if (spec.type === 'RuntimeDefault') {
    return SECURITY_LEVEL.RUNTIME_DEFAULT;
  }
  return SECURITY_LEVEL.NONE;
}

export function evaluateContainerSecurity({ seccomp, appArmor }) {
  const kinds = {
    seccomp: { spec: seccomp?.requested ?? seccomp?.spec, effective: seccomp?.effective },
    appArmor: { spec: appArmor?.requested ?? appArmor?.spec, effective: appArmor?.effective },
  };
  const perKind = {};
  let downgraded = false;
  const reasons = [];

  for (const [kind, entry] of Object.entries(kinds)) {
    const requested = requestedSecurityLevel(entry.spec);
    const effective = effectiveSecurityLevel(kind, entry.effective);
    const kindDowngraded = effective < requested;
    perKind[kind] = { requested, effective, downgraded: kindDowngraded };
    if (kindDowngraded) {
      downgraded = true;
      if (entry.effective?.type === 'Empty') {
        reasons.push(`${kind}:empty-profile-no-enforcement`);
      } else if (entry.effective?.type === 'Unavailable') {
        reasons.push(`${kind}:profile-unavailable`);
      } else if (effective === SECURITY_LEVEL.PERMISSIVE_LOCALHOST) {
        reasons.push(`${kind}:permissive-localhost-profile`);
      } else {
        reasons.push(`${kind}:security-level-below-requested`);
      }
    }
  }

  return {
    downgraded,
    reasons,
    levels: perKind,
    overallRequested: Math.min(perKind.seccomp.requested, perKind.appArmor.requested),
    overallEffective: Math.min(perKind.seccomp.effective, perKind.appArmor.effective),
  };
}

function collectMetricConfigs(scenario, events, key, eventType) {
  const configs = [];
  if (isPlainObject(scenario?.[key])) {
    configs.push(scenario[key]);
  }
  for (const event of events ?? []) {
    let payload;
    if (event?.type === eventType) {
      payload = isPlainObject(event[key]) ? event[key] : event;
    } else {
      payload = event?.[key] ?? event?.metrics?.[key];
    }
    if (isPlainObject(payload)) {
      configs.push(payload);
    } else if (typeof payload === 'number') {
      configs.push({ samples: [{ value: payload, at: event.at, atMs: event.atMs, sequence: event.sequence }] });
    }
  }
  return configs;
}

function sampleTime(raw) {
  const at = raw.at ?? raw.timestamp ?? raw.time ?? raw.recordedAt ?? null;
  return { at, atMs: raw.atMs ?? parseTimeMs(at) };
}

function phaseOf(raw) {
  return String(raw.phase ?? raw.stage ?? raw.window ?? raw.condition ?? '').toLowerCase();
}

function isMigrationPhase(phase) {
  return !phase || /migrat|rollout|rolling|window|incident|transition|draining/i.test(phase);
}

function capacitySample(raw) {
  const time = sampleTime(raw);
  let capacity = numericValue(
    raw.capacity,
    raw.capacityValue,
    raw.currentCapacity,
    raw.availableCapacity,
    raw.value,
    raw.capacityPercent,
    raw.available,
    raw.availableReplicas,
    raw.readyReplicas,
    raw.readyPods,
    raw.ready,
  );
  const total = numericValue(
    raw.total,
    raw.totalReplicas,
    raw.desiredReplicas,
    raw.replicas,
    raw.podReplicas,
    raw.podCount,
  );
  if (capacity === null && total !== null) {
    capacity = numericValue(raw.readyReplicas, raw.availableReplicas, raw.readyPods, raw.ready, raw.available);
  }
  if (capacity !== null && capacity <= 1 && total !== null && total > 1
    && raw.capacityRatio === undefined && raw.ratio === undefined) {
    capacity *= total;
  }
  const ratio = numericValue(raw.capacityRatio, raw.ratio);
  if (capacity === null && ratio !== null) {
    capacity = ratio;
  }
  let dropRatio = numericValue(raw.dropRatio, raw.capacityDropRatio, raw.drop);
  if (raw.dropPercent !== undefined) {
    dropRatio = normalizeRatioLimit(raw.dropPercent, dropRatio ?? 0);
  } else if (dropRatio !== null && dropRatio > 1 && dropRatio <= 100) {
    dropRatio /= 100;
  }
  return {
    ...time,
    phase: phaseOf(raw),
    capacity,
    total,
    dropRatio,
    sourceSequence: raw.sequence ?? raw.sourceSequence ?? null,
  };
}

function samplesFromCapacityConfig(config) {
  const collections = [
    Array.isArray(config.samples) ? config.samples : null,
    Array.isArray(config.observations) ? config.observations : null,
    Array.isArray(config.measurements) ? config.measurements : null,
    Array.isArray(config.values) ? config.values : null,
    Array.isArray(config.series) ? config.series : null,
  ].filter(Array.isArray);
  const samples = [];
  for (const collection of collections) {
    for (const item of collection) {
      if (typeof item === 'number') {
        samples.push(capacitySample({ capacity: item }));
      } else if (isPlainObject(item)) {
        samples.push(capacitySample(item));
      }
    }
  }
  if (samples.length === 0 && (
    config.capacity !== undefined
    || config.available !== undefined
    || config.readyReplicas !== undefined
    || config.dropRatio !== undefined
    || config.capacityDropRatio !== undefined
  )) {
    samples.push(capacitySample(config));
  }
  return samples;
}

function capacityBaseline(configs) {
  for (const config of configs) {
    if (isPlainObject(config.baseline)) {
      const value = numericValue(
        config.baseline.capacity,
        config.baseline.value,
        config.baseline.available,
        config.baseline.readyReplicas,
        config.baseline.replicas,
        config.baseline.total,
      );
      if (value !== null) {
        return value;
      }
    }
    const value = numericValue(
      config.baseline,
      config.baselineCapacity,
      config.initialCapacity,
      config.baselineValue,
      config.initialCapacityValue,
    );
    if (value !== null) {
      return value;
    }
  }
  return null;
}

export function evaluateCapacityReport(scenario, events = [], policy = {}) {
  const configs = collectMetricConfigs(scenario, events, 'capacity', 'capacity-sample');
  const samples = configs.flatMap(samplesFromCapacityConfig);
  const configured = configs.length > 0 || samples.length > 0;
  const baseline = capacityBaseline(configs);
  const configuredLimit = configs.map((config) => numericValue(
    config.maxDropRatio,
    config.dropLimit,
    config.limitDropRatio,
    config.maxDropPercent,
    config.dropLimitPercent,
  )).find((value) => value !== null);
  const limit = normalizeRatioLimit(
    configuredLimit ?? policy.capacityDropLimit ?? policy.maxCapacityDropRatio,
    DEFAULT_CAPACITY_DROP_LIMIT,
  );

  const gateSamples = samples.filter((sample) => isMigrationPhase(sample.phase));
  const numericSamples = gateSamples.filter((sample) => sample.capacity !== null);
  const minCapacity = numericSamples.reduce((minimum, sample) => (
    minimum === null ? sample.capacity : Math.min(minimum, sample.capacity)
  ), null);

  let observedDropRatio = 0;
  if (baseline !== null && minCapacity !== null && baseline > 0) {
    observedDropRatio = Math.max(0, (baseline - minCapacity) / baseline);
  }
  for (const sample of gateSamples) {
    if (sample.dropRatio !== null) {
      observedDropRatio = Math.max(observedDropRatio, sample.dropRatio);
    }
  }

  const offendingSamples = gateSamples.filter((sample) => {
    const sampleDrop = sample.dropRatio ?? (
      baseline !== null && sample.capacity !== null && baseline > 0
        ? Math.max(0, (baseline - sample.capacity) / baseline)
        : null
    );
    return sampleDrop !== null && sampleDrop > limit + 1e-9;
  });
  const passed = !configured || observedDropRatio <= limit + 1e-9;
  const violations = passed ? [] : [{
    code: 'CAPACITY_DROP_EXCEEDED',
    severity: 'critical',
    scope: 'migration',
    message: `Migration capacity drop ${(observedDropRatio * 100).toFixed(1)}% exceeds limit ${(limit * 100).toFixed(0)}%`,
    details: {
      baseline,
      minCapacity,
      observedDropRatio,
      limitDropRatio: limit,
      offendingSamples,
    },
  }];

  return {
    configured,
    metric: 'service-capacity',
    baseline,
    minCapacity,
    observedDropRatio,
    observedDropPercent: Number((observedDropRatio * 100).toFixed(3)),
    limitDropRatio: limit,
    limitDropPercent: Number((limit * 100).toFixed(3)),
    passed,
    samples: samples.map(({ at, atMs, phase, capacity, total, dropRatio, sourceSequence }) => ({
      at, atMs, phase, capacity, total, dropRatio, sequence: sourceSequence,
    })),
    gateSamples: gateSamples.map(({ at, atMs, phase, capacity, dropRatio, sourceSequence }) => ({
      at, atMs, phase, capacity, dropRatio, sequence: sourceSequence,
    })),
    violations,
  };
}

function schedulingSample(raw, recovered = false) {
  const time = sampleTime(raw);
  const delayMs = numericValue(
    raw.delayMs,
    raw.latencyMs,
    raw.schedulingLatencyMs,
    raw.scheduleDelayMs,
    raw.schedulerLatencyMs,
    raw.schedulingDelayMs,
    raw.durationMs,
    raw.p95Ms,
    raw.p99Ms,
    raw.value,
  );
  return {
    ...time,
    phase: phaseOf(raw),
    delayMs,
    recovered: recovered || /recover|after|post|restored|stable|baseline/i.test(phaseOf(raw)),
    sourceSequence: raw.sequence ?? raw.sourceSequence ?? null,
  };
}

function samplesFromSchedulingConfig(config) {
  const samples = [];
  for (const key of ['samples', 'observations', 'measurements']) {
    if (Array.isArray(config[key])) {
      for (const item of config[key]) {
        if (typeof item === 'number') {
          samples.push(schedulingSample({ delayMs: item }));
        } else if (isPlainObject(item)) {
          samples.push(schedulingSample(item));
        }
      }
    }
  }
  for (const key of ['recoveredSamples', 'recovered']) {
    if (Array.isArray(config[key])) {
      for (const item of config[key]) {
        if (typeof item === 'number') {
          samples.push(schedulingSample({ delayMs: item }, true));
        } else if (isPlainObject(item)) {
          samples.push(schedulingSample(item, true));
        }
      }
    }
  }
  if (samples.length === 0 && (
    config.delayMs !== undefined
    || config.latencyMs !== undefined
    || config.schedulingLatencyMs !== undefined
    || config.p95Ms !== undefined
    || config.p99Ms !== undefined
  )) {
    samples.push(schedulingSample(config));
  }
  return samples;
}

function schedulingBaseline(configs) {
  for (const config of configs) {
    if (isPlainObject(config.baseline)) {
      const value = numericValue(
        config.baseline.delayMs,
        config.baseline.latencyMs,
        config.baseline.schedulingLatencyMs,
        config.baseline.p95Ms,
        config.baseline.p99Ms,
        config.baseline.value,
      );
      if (value !== null) {
        return value;
      }
    }
    const value = numericValue(
      config.baselineDelayMs,
      config.baselineMs,
      config.baselineLatencyMs,
      config.baselineSchedulingDelayMs,
      config.baselineP95Ms,
      config.baselineP99Ms,
      config.baseline,
    );
    if (value !== null) {
      return value;
    }
  }
  return null;
}

function schedulingUpperBound(configs, baseline, policy) {
  for (const config of configs) {
    if (isPlainObject(config.baseline)) {
      const value = numericValue(
        config.baseline.maxDelayMs,
        config.baseline.maxMs,
        config.baseline.upperBoundMs,
        config.baseline.p99Ms,
      );
      if (value !== null) {
        return value;
      }
      if (Array.isArray(config.baseline.rangeMs) && config.baseline.rangeMs[1] !== undefined) {
        return numericValue(config.baseline.rangeMs[1]);
      }
    }
    const value = numericValue(
      config.maxDelayMs,
      config.upperBoundMs,
      config.limitMs,
      config.maxLatencyMs,
      config.baselineMaxDelayMs,
      config.baselineMaxMs,
    );
    if (value !== null) {
      return value;
    }
    if (Array.isArray(config.baselineRangeMs) && config.baselineRangeMs[1] !== undefined) {
      return numericValue(config.baselineRangeMs[1]);
    }
  }
  return baseline;
}

export function evaluateSchedulingReport(scenario, events = [], policy = {}) {
  const configs = collectMetricConfigs(scenario, events, 'scheduling', 'scheduling-sample');
  const samples = configs.flatMap(samplesFromSchedulingConfig);
  const configured = configs.length > 0 || samples.length > 0;
  const baseline = schedulingBaseline(configs);
  const rawUpperBound = schedulingUpperBound(configs, baseline, policy);
  const tolerance = normalizeRatioLimit(
    configs.map((config) => numericValue(config.toleranceRatio, config.allowedIncreaseRatio, config.increaseTolerance)).find((value) => value !== null)
      ?? policy.schedulingToleranceRatio
      ?? policy.schedulingBaselineTolerance,
    0,
  );
  const upperBound = rawUpperBound === null ? null : rawUpperBound * (1 + tolerance);

  let gateSamples = samples.filter((sample) => sample.recovered);
  if (gateSamples.length === 0) {
    const recoveryAt = configs.map((config) => parseTimeMs(config.recoveryAt ?? config.recoveredAt)).find((value) => value !== null);
    if (recoveryAt !== null) {
      gateSamples = samples.filter((sample) => sample.atMs !== null && sample.atMs >= recoveryAt);
    }
  }
  if (gateSamples.length === 0) {
    gateSamples = samples;
  }

  const numericSamples = gateSamples.filter((sample) => sample.delayMs !== null);
  const recoveredMaxDelayMs = numericSamples.reduce((maximum, sample) => (
    maximum === null ? sample.delayMs : Math.max(maximum, sample.delayMs)
  ), null);
  const observedIncreaseRatio = baseline !== null && recoveredMaxDelayMs !== null && baseline > 0
    ? Math.max(0, (recoveredMaxDelayMs - baseline) / baseline)
    : null;

  const offendingSamples = upperBound === null ? [] : numericSamples.filter((sample) => sample.delayMs > upperBound + 1e-9);
  const passed = !configured || upperBound === null || recoveredMaxDelayMs === null || recoveredMaxDelayMs <= upperBound + 1e-9;
  const violations = passed ? [] : [{
    code: 'SCHEDULING_LATENCY_BASELINE_EXCEEDED',
    severity: 'critical',
    scope: 'scheduler',
    message: `Recovered scheduling delay ${recoveredMaxDelayMs}ms exceeds baseline bound ${upperBound}ms`,
    details: {
      baselineDelayMs: baseline,
      upperBoundMs: upperBound,
      toleranceRatio: tolerance,
      recoveredMaxDelayMs,
      observedIncreaseRatio,
      offendingSamples,
    },
  }];

  return {
    configured,
    metric: 'scheduling-latency',
    baselineDelayMs: baseline,
    upperBoundMs: upperBound,
    toleranceRatio: tolerance,
    recoveredMaxDelayMs,
    observedIncreaseRatio,
    observedIncreasePercent: observedIncreaseRatio === null ? null : Number((observedIncreaseRatio * 100).toFixed(3)),
    passed,
    samples: samples.map(({ at, atMs, phase, delayMs, recovered, sourceSequence }) => ({
      at, atMs, phase, delayMs, recovered, sequence: sourceSequence,
    })),
    gateSamples: gateSamples.map(({ at, atMs, phase, delayMs, recovered, sourceSequence }) => ({
      at, atMs, phase, delayMs, recovered, sequence: sourceSequence,
    })),
    violations,
  };
}
