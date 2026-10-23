# MiMoAuth 与 polkit：取代能力评估

结论先行：**在 AI 桌面/自研软件栈的提权场景中，MiMoAuth 可以完整取代 polkit**；
对依赖 polkit 生态的既有应用（`pkexec` 等），提供可选兼容 shim `mimoauth-polkit`。

## 一、已同级覆盖（核心授权模型）

| polkit 概念 | MiMoAuth | 说明 |
|---|---|---|
| `auth_admin` | `auth_admin` | 每次弹窗认证，不缓存 |
| `auth_admin_keep` | `auth_admin_keep` | 认证一次，短时缓存（keep_timeout） |
| `allow` / `deny` | `allow` / `deny` | 策略直接放行/拒绝 |
| 规则按用户/动作细化 | `rules.toml` glob + users | 后条覆盖前条 |
| 认证对话框（polkit agent） | GTK4 GUI + 终端 TUI | 指纹优先、三类来源区分、命令展示 |
| 授权缓存与撤销 | session cache + revoke + 锁屏清空 | 随会话销毁 |
| 会话集成 | systemd user service | 随图形会话自动启停 |

## 二、兼容 shim：`mimoauth-polkit`

在 **没有 polkitd** 的系统上安装后，提供：

```
org.freedesktop.PolicyKit1.Authority
  CheckAuthorization(subject, action_id, details, flags)
      → (is_authorized, is_challenge, details)
  RegisterAuthenticationAgent(...)   # 内联对话，无代理注册协议
  EnumerateActions()                 # 来自 rules.toml
```

- `flags & allow-user-interaction` → 直接走 MiMoAuth 弹窗（缓存命中免弹）
- 无该 flag → 只查询缓存，不打扰用户
- action_id 原样进入 MiMoAuth 规则引擎（`default = auth_admin` 兜底）

**安装（仅限无 polkit 的系统）**：

```bash
sudo install -m755 mimoauth-polkit /usr/local/bin/
sudo install -m644 data/dbus-1/org.freedesktop.PolicyKit1.conf \
  /etc/dbus-1/system.d/
# systemd 单元示例：
# [Service] ExecStart=/usr/local/bin/mimoauth-polkit
sudo systemctl restart dbus     # 或重启系统使 policy 生效
```

本机若已运行 polkitd，请勿安装（服务名冲突时 shim 会直接报错退出）。

## 三、尚未替代的部分

- `.policy` XML 行动注册生态（shim 用 rules.toml 直接映射 action id）
- polkit 的 AuthenticationAgent 注册协议（shim 采用内联弹窗，绕过 agent 注册）
- `system-bus-name`/`network` 等完整 subject 类型链（shim 以调用方/uid 为准）
- polkit localauthority 高级插件、`pkaction` 等工具链

这些属于 polkit 的历史包袱；新栈直接使用 MiMoAuth 原生接口（`mimoauthctl` / SKILL）即可。
