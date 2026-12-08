# Kubernetes Pod Security Profile Transition Validator

本地、确定性的 Pod seccomp/AppArmor 过渡校验器。它根据输入的 Pod security context、节点运行时能力、profile 文件版本与指纹、容量/调度采样以及重启/同步/回滚事件，回放过渡过程并计算每个容器在最近一次重启后的实际执行配置。除识别缺失或空 profile 外，还检测旧 Pod 继续绑定过期 profile、宽松 profile 造成的安全级别降级、超过 20% 的容量下降和恢复后调度延迟越界；任一硬约束失败都会生成覆盖全部容器的原子 RuntimeDefault 回退计划。

## 边界

- 本项目**不连接 Kubernetes API、kubelet、容器运行时或任何远程节点**。
- 不调用 `kubectl`，不安装第三方依赖，也不会读取集群中的实时对象。
- 所有结论都来自调用方提供的场景 JSON；profile 内容可直接放在 `node.profileFiles[].content` 中。
- 该工具用于复现和验证“RuntimeDefault → Localhost”过渡中的缺失 profile、节点同步延迟、空/宽松 profile 放行、过期 profile 绑定、容量与调度 SLO 和原子回滚逻辑，不替代 Kubernetes admission、节点审计或真实运行时检查。

## 环境与运行

要求 Node.js `24.16.0` 或兼容的 Node 24 环境。

运行全部测试：

```bash
node --test
```

当前共 29 个测试：原有 14 个契约测试无回归，`test/migration-contract.test.js` 新增 15 个迁移门禁用例。

运行内置示例：

```bash
node bin/validate-scenario.js examples/transition-scenario.json
```

需要在过渡未完全应用时返回非零退出码：

```bash
node bin/validate-scenario.js examples/transition-scenario.json --strict
```

也可以使用 npm 脚本：

```bash
npm test
npm run validate:example
npm run validate:recovery
```

`examples/node-recovery-scenario.json` 演示节点恢复后 api 仍绑定 `v1` profile、同步到 `v2` 后触发 `PROFILE_STALE`，同时容量下降 10%、恢复后调度延迟 320ms（上限 400ms）均在门禁内，最终经原子回滚和重启回到 RuntimeDefault。

## 场景输入

`evaluateTransition(scenario)` 接受一个普通对象，主要字段如下：

```jsonc
{
  "transition": { "from": "RuntimeDefault", "to": "Localhost" },
  "pod": {
    "name": "checkout",
    "namespace": "production",
    "securityContext": {
      "seccompProfile": { "type": "RuntimeDefault" }
    },
    "containers": [
      {
        "name": "api",
        "securityContext": {
          "seccompProfile": {
            "type": "Localhost",
            "localhostProfile": "seccomp/api.json"
          },
          "appArmorProfile": {
            "type": "Localhost",
            "localhostProfile": "localhost/api"
          }
        }
      }
    ],
    "initContainers": []
  },
  "node": {
    "name": "node-7",
    "runtime": {
      "seccomp": { "enabled": true, "supportsLocalhost": true },
      "appArmor": {
        "enabled": true,
        "supportsLocalhost": true,
        "loadedProfiles": ["localhost/api"]
      }
    },
    "profileFiles": [
      {
        "kind": "seccomp",
        "reference": "seccomp/api.json",
        "path": "/var/lib/kubelet/seccomp/seccomp/api.json",
        "content": {
          "defaultAction": "SCMP_ACT_ERRNO",
          "syscalls": [
            { "names": ["read", "write"], "action": "SCMP_ACT_ALLOW" },
            { "names": ["ptrace", "mount"], "action": "SCMP_ACT_ERRNO" }
          ]
        }
      },
      {
        "kind": "appArmor",
        "reference": "localhost/api",
        "mode": "enforce",
        "content": "profile localhost/api { ... }"
      }
    ]
  },
  "events": [
    { "type": "pod-restart", "at": "2026-12-07T01:00:10.000Z" },
    {
      "type": "profile-synced",
      "at": "2026-12-07T01:01:20.000Z",
      "kind": "seccomp",
      "profile": "seccomp/worker.json",
      "content": { "defaultAction": "SCMP_ACT_ERRNO", "syscalls": [] }
    },
    { "type": "rollback", "at": "2026-12-07T01:02:00.000Z", "target": "RuntimeDefault" },
    { "type": "pod-restart", "at": "2026-12-07T01:02:30.000Z" }
  ]
}
```

支持的事件：

- `pod-restart`：在事件发生时按当前节点状态重新计算指定容器；省略 `containers` 时覆盖全部普通容器和 init 容器。
- `profile-synced`：标记 profile 已同步/加载，也可内联提交 profile 内容。
- `profile-removed`：将 profile 标记为不存在或未加载。
- `node-capabilities-changed`：更新节点 seccomp/AppArmor 能力。
- `rollback`：把 Pod 级活动目标切换为 `RuntimeDefault`；其后的 `pod-restart` 会生成回滚后的实际配置。
- `capacity-sample` / `capacity-update`：记录迁移窗口容量采样，也可把 `capacity` 对象挂在任意事件上。
- `scheduling-sample` / `scheduling-latency`：记录调度延迟采样，也可把 `scheduling` 对象挂在任意事件上。

所有带时间戳的事件默认按 `at` 升序稳定回放；时间戳全部缺失时严格保持输入数组顺序。可通过 `policy.eventOrder: "input" | "timestamp" | "auto"` 覆盖该行为。验收打乱带时间戳的重启/同步顺序时，回放结果以事件时间为准。

`node.profileFiles[]` 与 `profile-synced` 事件支持 `version`、`revision`、`contentHash`/`hash`/`checksum` 和显式 `fingerprint`。未提供指纹时，校验器用稳定 FNV-1a 对规范化内容计算 `fnv1a-<hex>`。每次重启快照会保存当时实际绑定的 `container.profileBinding`；后续 profile 版本/修订号前进或内容指纹变化而旧容器未重启重绑时，记录 `PROFILE_STALE` 并纳入原子回退条件。

容量门禁读取 `capacity.baseline`、`capacity.limitDropRatio`（默认 `0.20`）和 `samples[]`，支持 `capacity`、`availableReplicas`、`readyReplicas`、`totalReplicas`、`dropRatio` 等别名。调度门禁读取 `scheduling.baselineDelayMs`、`upperBoundMs`/`maxDelayMs` 和 `recovered[]`/`samples[]`；只有标记为 recovered/after 或位于 `recoveryAt` 之后的采样会用于“恢复后延迟”判定。

容器级 `securityContext` 优先于 Pod 级 `securityContext`；同时兼容旧式 seccomp/AppArmor annotation。

## 计算规则

每个容器的结果包含：

- `requested`：Pod spec 期望的 seccomp/AppArmor profile 及来源。
- `node`：最近一次重启时点的能力、文件匹配和 profile 校验状态。
- `effective`：最近一次重启后的实际执行配置。
- `status`：`localhost-enforced`、`weak-security-profile`、`unsafe-empty-profile`、`blocked`、`runtime-default`、`partial-security-configuration` 或 `rolled-back`。
- `security`：每个容器 seccomp/AppArmor 的请求级别、实际级别和 `SECURITY_DOWNGRADE` 判定。
- `profileBinding`：最近一次重启时绑定的 profile 引用、版本、修订号和指纹。
- `staleProfiles`：旧 Pod 在后续 profile 代次变化后继续引用过期绑定的事件列表。
- `capacity` / `scheduling` / `migrationSlo`：容量下降、恢复后调度延迟和综合门禁结果。
- `findings`：缺失、延迟同步、空/宽松 profile、非法 profile、能力不足、部分切换、过期绑定、安全降级和 SLO 越界等问题。

关键策略：

- 节点不满足 Localhost seccomp/AppArmor 能力时，`applied` 必须为 `false`。
- Localhost profile 缺失、尚未同步、内容为空或非法时，事故模型会得到 `Empty`/`Unavailable` 实际配置，并产生 critical finding；空 seccomp 过滤器会被判定为无强制约束，`ptrace`、`mount`、`bpf` 等危险系统调用默认放行。
- 只要出现“部分容器已进入 Localhost 强制、部分容器使用空/不可用 profile”，就记录 `PARTIAL_CONTAINER_SWITCH`，并生成覆盖**全部容器**的 Pod 级 `RuntimeDefault` 回滚计划，而不是只修复失败容器。
- 回滚事件后必须再有 Pod 重启（或回滚事件显式设置 `restart: true`），结果才会标记 `rollback.status = "completed"`，所有容器的 `effective` 才变为 `RuntimeDefault`。
- 即使延迟同步后的第二次重启让所有容器临时恢复 Localhost，只要历史重启中发生过部分切换，整个过渡仍不能标记为 `applied`，必须执行原子回滚。
- 只有 restrictive seccomp（默认拒绝且分析结果非 unrestricted）和 `mode: "enforce"` 的 AppArmor 才算 `localhost-enforced`；`SCMP_ACT_ALLOW` 默认放行、空过滤器或 AppArmor `complain` 会被判为弱配置/安全降级，不能把该容器报告为完成。
- 任一容器在非受控回退状态下的实际安全级别低于其活动请求级别时，记录 `SECURITY_DOWNGRADE` 并触发 Pod 级回退；显式原子回退到 `RuntimeDefault` 是合规恢复动作，回退重启后以 `RuntimeDefault` 为活动目标重新比较。
- 容量下降超过 `20%`、恢复后调度延迟超过给定基线/上限、出现 `PROFILE_STALE` 或安全降级时，`applied` 均为 `false`，并生成覆盖普通容器与 init 容器的整体回退计划；若场景随后包含 `rollback` 和 Pod 重启且全部容器回到 `RuntimeDefault`，最终状态为 `rolled-back`、`rollback.status = "completed"`。

## 编程接口

```js
import {
  evaluateTransition,
  seccompAllowsSyscall,
  profileFingerprint,
} from './src/index.js';

const result = evaluateTransition(scenario);

console.log(result.applied);
console.log(result.status);
console.log(result.rollback.status);
console.log(result.staleProfiles.detected);
console.log(result.capacity.passed, result.scheduling.passed);
console.log(profileFingerprint(scenario.node.profileFiles[0].content));

const workerSeccomp = result.containers.find((c) => c.name === 'worker').effective.seccomp;
console.log(seccompAllowsSyscall(workerSeccomp, 'ptrace'));
```

CLI 对任何 `result.applied === false` 的场景在 `--strict` 下返回退出码 1；不带 `--strict` 时仍打印完整 JSON，便于评审和脚本采集。

`evaluateTransition` 是同步纯函数：不读取网络、不访问 Kubernetes，也不修改输入对象。CLI 只是读取本地 JSON 并打印同一份结果。

## 测试覆盖

- `test/profile-missing.test.js`：profile 文件缺失、空 profile 放行危险系统调用、原子回滚计划和回滚后重启。
- `test/node-delay.test.js`：节点同步延迟期间的早期重启、延迟同步后的时间线变化，以及部分切换后的整体回滚。
- `test/pod-restart.test.js`：同步完成后的 Pod 重启、回滚后的重启、无时间戳事件顺序。
- `test/node-capabilities.test.js`：seccomp/AppArmor 节点能力不足时禁止标记已应用。
- `test/cli.test.js`：本地 CLI、JSON 输出、严格退出码和帮助信息。
- `test/migration-contract.test.js`：FNV 指纹、版本/内容漂移、AppArmor 过期、宽松 seccomp/AppArmor 降级、部分切换、20% 容量边界、调度基线、SLO 回退闭环、乱序时间戳、输入不可变和恢复示例 CLI。

测试使用 Node.js 内置 `node:test` 与 `node:assert/strict`，没有外部测试依赖。
