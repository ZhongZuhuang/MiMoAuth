# MiMoAuth 安装指南

本文档覆盖从源码、发行版包安装 MiMoAuth，以及 sudo 免密集成、配置与卸载。

## 1. 依赖

| 类别 | 要求 |
|---|---|
| 构建 | Rust（stable）、`pkg-config` |
| 运行 | GTK4 ≥ 4.10、libadwaita ≥ 1.4、PAM、D-Bus（user session） |
| 可选 | fprintd（指纹认证；无设备自动隐藏入口） |
| 系统 | systemd（user service）；无 systemd 时走 XDG autostart 兜底 |

Arch 示例：

```bash
sudo pacman -S gtk4 libadwaita pam fprintd base-devel
```

Debian/Ubuntu 示例：

```bash
sudo apt install libgtk-4-dev libadwaita-1-dev libpam0g-dev pkg-config build-essential
```

## 2. 源码安装（推荐）

安装分两级，**先用户级、再系统级**：

```bash
git clone https://github.com/ZhongZuhuang/MiMoAuth.git
cd MiMoAuth

# ① 用户级：编译二进制 → ~/.local/bin，装 systemd user service、配置模板、Agent 技能
./scripts/install.sh

# ② 系统级（需要 root）：/etc/pam.d/mimoauth、sudo 集成、/etc/mimoauth 配置
sudo bash ./scripts/install.sh
```

第 ② 步是幂等的：**不会覆盖**已存在的 `/etc/mimoauth/*` 与 `/etc/pam.d/*` 修改。

> 若 `~/.local/bin` 不在 PATH，把 `export PATH="$HOME/.local/bin:$PATH"` 加进 shell 配置。

## 3. 包安装

| 发行版 | 方式 |
|---|---|
| Debian / Ubuntu | `./packaging/debian/build-deb.sh` → `dist/mimoauth_*.deb` → `sudo apt install ./dist/*.deb` |
| Arch / AUR | `packaging/arch/PKGBUILD`（`makepkg -si`；PAM 集成按包内 howto 手动开启） |
| Fedora / RHEL | `packaging/rpm/mimoauth.spec`（`rpmbuild -ba`） |

包内自带：二进制、systemd user unit、`/etc/pam.d/mimoauth`、`/etc/mimoauth` 配置（均为 conffile，升级不覆盖本地修改）。

## 4. sudo 免密集成（可选，强烈推荐）

`scripts/install.sh`（root 模式）会自动完成；手动等价命令：

```bash
sudo cp /etc/pam.d/sudo /etc/pam.d/sudo.bak-mimoauth     # 备份
sudo sed -i '/^auth[[:space:]]\+include/a auth sufficient pam_exec.so '"$HOME"'/.local/bin/mimoauthctl pam-hook' /etc/pam.d/sudo
```

效果：终端执行 `sudo <cmd>` 时自动弹出 MiMoAuth 认证窗（显示目标命令），**指纹/密码通过即免密执行**；取消或超时自动回落传统密码输入——**不影响 sudo 可用性**。

回滚：

```bash
sudo cp /etc/pam.d/sudo.bak-mimoauth /etc/pam.d/sudo
```

## 5. 配置文件

系统级配置位于 **`/etc/mimoauth/`**（安装器不会覆盖已有修改）：

```toml
# /etc/mimoauth/config.toml
pam_service = "mimoauth"        # PAM 服务名（/etc/pam.d/mimoauth）
keep_timeout_secs = 300         # auth_admin_keep 缓存时长
prompt_timeout_secs = 60        # 弹窗默认等待
fingerprint_timeout_secs = 10   # 指纹未识别回落密码的秒数（1–120）
verbose = false
```

```toml
# /etc/mimoauth/rules.toml —— 策略规则（后条覆盖前条）
default = "auth_admin"          # allow | auth_admin | auth_admin_keep | deny

[[rule]]
action = "org.mimoauth.session.*"
effect = "allow"
```

无 root 时回退读取 `~/.config/mimoauth/{config,rules}.toml`（存在即用）。

## 6. 安装后验证

```bash
mimoauthctl ping          # → mimoauthd: ok
mimoauthctl rules         # 查看生效策略与规则来源路径
mimoauthctl request org.demo.test --description "测试" --source mimo --json
                          # 应弹出认证窗（指纹优先）
sudo whoami               # 若已装 sudo 集成：弹窗 → 指纹 → 输出 root
```

Agent 集成见 [`skills/mimoauth/SKILL.md`](../skills/mimoauth/SKILL.md)（安装到 `~/.claude/skills/mimoauth/`）。

## 7. 服务管理与开机自启

```bash
systemctl --user status mimoauthd
systemctl --user restart mimoauthd
journalctl --user -u mimoauthd -f
```

service 同时挂在 `default.target` 与 `graphical-session.target`：**开机即启动，注销/重登自动随会话拉起，无需手动操作**。

## 8. 卸载

```bash
# 停用并移除 user service
systemctl --user disable --now mimoauthd
rm -f ~/.config/systemd/user/mimoauthd.service
systemctl --user daemon-reload

# 恢复 sudo PAM（若做过集成）
sudo cp /etc/pam.d/sudo.bak-mimoauth /etc/pam.d/sudo

# 移除系统文件（确认不再需要时）
sudo rm -rf /etc/mimoauth /etc/pam.d/mimoauth
rm -rf ~/.local/bin/mimoauth{d,ctl,-gui,-tui} ~/.claude/skills/mimoauth
```

## 9. 故障排查

| 现象 | 查什么 |
|---|---|
| `mimoauthctl ping` 失败 | `systemctl --user status mimoauthd`；`journalctl --user -u mimoauthd` |
| 弹窗不出现 | `journalctl --user -u mimoauthd`（是否有 `falling back to GUI` / `agent` 错误）；`/run/user/$UID/mimoauth-gui.log` |
| sudo 不弹窗 / 要密码 | `/etc/pam.d/sudo` 首行是否为 `auth sufficient pam_exec.so … pam-hook`；`/tmp/pam-hook-*.log` |
| 指纹按钮不出现 | `fprintd-list $USER` 是否有已录手指；fprintd 服务是否运行 |
| 授权通过但缓存不生效 | `mimoauthctl status <action>`；锁屏会清空缓存属正常行为 |
| Wayland 下窗口不显示 | daemon 是否自动探测到 `wayland-*` socket（journal 中 `overriding child with …`） |

相关文档：[与 polkit 的比较](polkit-comparison.md) · [需求文档](requirements.md) · [界面截图](screenshots/)
