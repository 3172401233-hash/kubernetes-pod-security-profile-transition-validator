export const allowedSeccompNames = [
  'read', 'write', 'openat', 'close', 'fstat', 'newfstatat', 'mmap', 'mprotect',
  'munmap', 'brk', 'rt_sigaction', 'rt_sigprocmask', 'ioctl', 'pread64', 'pwrite64',
  'readv', 'writev', 'access', 'pipe2', 'socket', 'connect', 'sendto', 'recvfrom',
  'sendmsg', 'recvmsg', 'bind', 'listen', 'accept4', 'getsockname', 'getpeername',
  'setsockopt', 'getsockopt', 'clone', 'execve', 'exit', 'wait4', 'kill', 'uname',
  'fcntl', 'flock', 'fsync', 'getdents64', 'getcwd', 'chdir', 'fchdir', 'rename',
  'mkdir', 'rmdir', 'unlink', 'link', 'symlink', 'readlink', 'chmod', 'fchmod',
  'umask', 'gettimeofday', 'getuid', 'getgid', 'geteuid', 'getegid', 'getpid',
  'gettid', 'socketpair',
];

export const deniedSeccompNames = [
  'ptrace', 'mount', 'umount2', 'bpf', 'reboot', 'init_module', 'finit_module',
  'delete_module', 'unshare', 'setns', 'clone3', 'perf_event_open', 'userfaultfd',
];

export function seccompProfile(extraRules = []) {
  return {
    defaultAction: 'SCMP_ACT_ERRNO',
    defaultErrnoRet: 1,
    architectures: ['SCMP_ARCH_X86_64'],
    syscalls: [
      { names: allowedSeccompNames, action: 'SCMP_ACT_ALLOW' },
      { names: deniedSeccompNames, action: 'SCMP_ACT_ERRNO' },
      ...extraRules,
    ],
  };
}

export function appArmorProfile(name) {
  return `profile ${name} {
  # Basic local application policy.
  /usr/bin/${name} r,
  /tmp/** rw,
  network inet stream,
}`;
}

export function localhostContainer(name, seccompReference, appArmorReference) {
  return {
    name,
    image: `registry.example/${name}:1`,
    securityContext: {
      seccompProfile: { type: 'Localhost', localhostProfile: seccompReference },
      appArmorProfile: { type: 'Localhost', localhostProfile: appArmorReference },
    },
  };
}

export function twoContainerScenario(overrides = {}) {
  const scenario = {
    transition: {
      from: 'RuntimeDefault',
      to: 'Localhost',
      scope: 'pod-all-containers',
    },
    pod: {
      name: 'checkout',
      namespace: 'production',
      securityContext: {},
      containers: [
        localhostContainer('api', 'seccomp/api.json', 'localhost/api'),
        localhostContainer('worker', 'seccomp/worker.json', 'localhost/worker'),
      ],
    },
    node: {
      name: 'node-7',
      runtime: {
        seccomp: { enabled: true, supportsLocalhost: true },
        appArmor: {
          enabled: true,
          supportsLocalhost: true,
          loadedProfiles: ['localhost/api', 'localhost/worker'],
        },
      },
      profileFiles: [
        {
          kind: 'seccomp',
          reference: 'seccomp/api.json',
          path: '/var/lib/kubelet/seccomp/seccomp/api.json',
          content: seccompProfile(),
        },
        {
          kind: 'seccomp',
          reference: 'seccomp/worker.json',
          path: '/var/lib/kubelet/seccomp/seccomp/worker.json',
          content: seccompProfile(),
        },
        {
          kind: 'appArmor',
          reference: 'localhost/api',
          path: '/etc/apparmor.d/localhost/api',
          mode: 'enforce',
          content: appArmorProfile('localhost/api'),
        },
        {
          kind: 'appArmor',
          reference: 'localhost/worker',
          path: '/etc/apparmor.d/localhost/worker',
          mode: 'enforce',
          content: appArmorProfile('localhost/worker'),
        },
      ],
    },
    events: [],
  };
  return { ...scenario, ...overrides };
}

export function restartEvent(at, reason = 'Pod recreated after security context update') {
  return { type: 'pod-restart', at, reason };
}

export function rollbackEvent(at, reason = 'Atomic rollback after partial profile switch') {
  return { type: 'rollback', at, reason, target: 'RuntimeDefault' };
}

export function profileSyncedEvent(at, kind, profile, extra = {}) {
  return {
    type: 'profile-synced',
    at,
    kind,
    profile,
    ...extra,
  };
}

export function capacityEvent(at, availablePercent, extra = {}) {
  return { type: 'capacity-sample', at, availablePercent, ...extra };
}

export function schedulingEvent(at, p99Ms, extra = {}) {
  return { type: 'scheduling-sample', at, p99Ms, ...extra };
}

export function withProfileVersions(scenario, versions) {
  for (const file of scenario.node.profileFiles) {
    if (versions[file.reference]) {
      Object.assign(file, versions[file.reference]);
    }
  }
  return scenario;
}
