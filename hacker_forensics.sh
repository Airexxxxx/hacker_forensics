#!/bin/bash
#===============================================================================
# 脚本名称: hacker_forensics.sh
# 描述....: Linux 主机安全审计（黑客取证版）
#           - 无自动封禁，无配置修改，安全生产可用
#           - 检查 SSH 爆破、后门账户、异常进程/端口/计划任务/SUID/隐藏文件等
#           - 每次运行覆盖上一次的审计报告，只保留最新一份
# 运行权限: root
# 输出....: 终端 + /var/log/hacker_forensics.log （每次覆盖）
#===============================================================================

set -euo pipefail
IFS=$'\n\t'
umask 077

# -------------------- 基本配置 --------------------
HOSTNAME=$(hostname)
TIMESTAMP=$(date +"%Y-%m-%d %H:%M:%S")
REPORT_FILE="/var/log/hacker_forensics.log"
LOCK_FILE="/tmp/hacker_forensics.lock"
TMP_BASE="/tmp/.hacker_forensics_$$"
mkdir -p "$TMP_BASE"

# -------------------- 颜色定义 --------------------
if [ -t 1 ]; then
    RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'
    BLUE='\033[0;34m'; MAGENTA='\033[0;35m'; CYAN='\033[0;36m'
    NC='\033[0m'
else
    RED=''; GREEN=''; YELLOW=''; BLUE=''; MAGENTA=''; CYAN=''; NC=''
fi

# -------------------- 并发锁 --------------------
exec 200>"$LOCK_FILE"
flock -n 200 || { echo -e "${RED}[ABORT] 脚本已在运行${NC}"; exit 1; }

[[ $EUID -ne 0 ]] && { echo -e "${RED}[ABORT] 需要 root 权限${NC}"; exit 1; }

# -------------------- 输出重定向 --------------------
exec > >(tee "$REPORT_FILE") 2>&1

# -------------------- 工具函数 --------------------
section() {
    echo -e "\n${BLUE}============================================================${NC}"
    echo -e "${YELLOW}  $1${NC}"
    echo -e "${BLUE}============================================================${NC}"
}

crit()  { echo -e "${RED}[CRITICAL]${NC} $*"; }
warn()  { echo -e "${YELLOW}[WARNING]${NC} $*"; }
info()  { echo -e "${GREEN}[INFO]${NC} $*"; }

cmd_exists() { command -v "$1" &>/dev/null; }

# -------------------- 报告头 --------------------
echo "主机名   : $HOSTNAME"
echo "生成时间 : $TIMESTAMP"
echo "内核版本 : $(uname -r)"
echo "系统运行时间 : $(uptime -p)"
echo "报告文件 : $REPORT_FILE （每次运行覆盖）"

###############################################################################
# 1. 用户与认证审计
###############################################################################
section "1. 用户与认证审计"

info "检查 UID=0 的非 root 账户"
uid0_users=$(awk -F: '($3==0 && $1!="root") {print $0}' /etc/passwd)
if [[ -n "$uid0_users" ]]; then
    echo "$uid0_users" | while read -r line; do
        crit "发现 UID=0 的非 root 账户: $line"
    done
else
    info "未发现 UID=0 的非 root 账户"
fi

info "检查可登录的非系统账户 (UID>=1000)"
login_users=$(awk -F: '($3>=1000 && $7!~/(nologin|false)/) {printf "用户: %-10s UID: %-6s Shell: %s\n", $1, $3, $7}' /etc/passwd)
if [[ -n "$login_users" ]]; then
    echo "$login_users"
else
    info "未发现可登录的普通用户"
fi

info "检查空密码/锁定账户"
if [[ -r /etc/shadow ]]; then
    empty_pw=$(awk -F: '($2 == "" || $2 == "!" || $2 == "*") && $1 !~ /^(root|sync|shutdown|halt)$/ {print $1}' /etc/shadow)
    if [[ -n "$empty_pw" ]]; then
        echo "$empty_pw" | while read -r user; do
            warn "空密码或锁定账户: $user"
        done
    else
        info "未发现空密码高风险账户"
    fi
else
    warn "无权限读取 /etc/shadow，跳过空密码检查"
fi

info "检查 sudo 配置"
if cmd_exists sudo; then
    set +e
    sudo -l 2>/dev/null | grep -v "not allowed" || true
    set -e
else
    warn "sudo 未安装"
fi

###############################################################################
# 2. 网络与连接审计
###############################################################################
section "2. 网络与连接审计"

info "所有监听端口及对应进程"
ss -tlnp 2>/dev/null | awk 'NR>1' | while read -r line; do
    echo "  $line"
done

info "已建立的对外连接"
ss -tnp state established 2>/dev/null | awk 'NR>1' | while read -r line; do
    echo "  $line"
done

info "SSH 服务端口检查"
ss -tlnp | grep -i sshd | while read -r line; do
    port=$(echo "$line" | grep -oP '(:\d+)\s' | tr -d ': ')
    if [[ -n "$port" ]]; then
        if [[ "$port" != "22" ]]; then
            warn "SSH 监听在非标准端口: $port"
        else
            info "SSH 监听端口: 22 (标准)"
        fi
    fi
done

###############################################################################
# 3. 进程与隐藏检测
###############################################################################
section "3. 进程与隐藏检测"

info "对比 ps 输出与 /proc 目录中的 PID"

ps_list="$TMP_BASE/ps_pids.txt"
proc_list="$TMP_BASE/proc_pids.txt"

ps -eo pid= | awk '{print $1}' | LC_ALL=C sort -u > "$ps_list"
ls -d /proc/[0-9]* 2>/dev/null | awk -F/ '{print $3}' | LC_ALL=C sort -u > "$proc_list"

set +e
hidden=$(comm -13 "$ps_list" "$proc_list" 2>/dev/null)
comm_exit=$?
set -e

if [[ $comm_exit -ne 0 ]]; then
    warn "进程隐藏检测无法完成（排序或权限问题），但继续后续审计"
elif [[ -n "$hidden" ]]; then
    real_hidden=""
    for pid in $hidden; do
        if [[ -d "/proc/$pid" ]]; then
            if [[ -f "/proc/$pid/cmdline" ]]; then
                age=$(($(date +%s) - $(stat -c %Y "/proc/$pid" 2>/dev/null || echo 0)))
                if [[ $age -gt 5 ]]; then
                    cmdline=$(tr '\0' ' ' < "/proc/$pid/cmdline" 2>/dev/null)
                    real_hidden+="$pid:$cmdline\n"
                fi
            fi
        fi
    done
    if [[ -n "$real_hidden" ]]; then
        echo -e "$real_hidden" | while IFS=: read -r pid cmd; do
            crit "发现隐藏进程 PID=$pid  命令: $cmd"
        done
    else
        info "未发现真正隐藏的进程（排除瞬时PID）"
    fi
else
    info "未发现通过 PID 列表隐藏的进程"
fi

info "资源占用 TOP 10 进程"
ps -eo pid,ppid,user,%cpu,%mem,cmd --sort=-%cpu 2>/dev/null | head -11 | while read -r line; do
    echo "  $line"
done

###############################################################################
# 4. 文件与持久化审计
###############################################################################
section "4. 文件与持久化审计"

info "检查所有用户的 crontab"
for f in /var/spool/cron/crontabs/* /var/spool/cron/*; do
    [[ -f "$f" ]] && echo "Crontab: $f" && cat "$f" 2>/dev/null
done

info "系统 crontab"
cat /etc/crontab 2>/dev/null || echo "不存在 /etc/crontab"

info "系统 cron 目录内容"
for d in /etc/cron.hourly /etc/cron.daily /etc/cron.weekly /etc/cron.monthly /etc/cron.d; do
    if [[ -d "$d" ]]; then
        echo "--- $d ---"
        ls -la "$d" 2>/dev/null
    fi
done

if cmd_exists systemctl; then
    info "Systemd 定时器"
    set +e
    systemctl list-timers --all 2>/dev/null | head -20 || true
    set -e
fi

info "检查 /etc/rc.local"
if [[ -f /etc/rc.local ]]; then
    cat /etc/rc.local
else
    info "/etc/rc.local 不存在"
fi

info "检查 /tmp, /dev/shm 中的可执行文件"
find /tmp /dev/shm -type f -executable 2>/dev/null | head -20 | while read -r f; do
    warn "临时目录可执行文件: $f"
done

info "检查非标准路径的 SUID/SGID 文件"
set +e
suid_files=$(find / -path /proc -prune -o -type f \( -perm -4000 -o -perm -2000 \) -print 2>/dev/null | grep -vE '^(/usr/bin/|/bin/|/sbin/|/usr/sbin/|/lib|/usr/lib)')
set -e
if [[ -n "$suid_files" ]]; then
    echo "$suid_files" | head -20 | while read -r f; do
        crit "异常 SUID/SGID 文件: $f"
    done
else
    info "未发现异常 SUID/SGID 文件（标准路径外）"
fi

###############################################################################
# 5. SSH 暴力破解及登录审计（目标端口来自 sshd 配置）
###############################################################################
section "5. SSH 暴力破解及登录审计"

LOG_FILES=("/var/log/secure" "/var/log/auth.log")
TMP_LOG="$TMP_BASE/all_ssh.log"

for f in "${LOG_FILES[@]}"; do
    [[ -f "$f" ]] && cat "$f" >> "$TMP_LOG"
    for gz in ${f}-*; do
        [[ -f "$gz" ]] || continue
        if [[ "$gz" =~ \.gz$ ]]; then
            zcat "$gz" 2>/dev/null >> "$TMP_LOG"
        else
            cat "$gz" >> "$TMP_LOG"
        fi
    done
done

# ---------- 提取本机 SSH 目标端口（从 sshd_config） ----------
get_ssh_target_port() {
    local port="22"   # 默认
    if [[ -f /etc/ssh/sshd_config ]]; then
        # 提取第一个非注释的 Port 指令
        local p
        p=$(grep -E '^Port [0-9]+' /etc/ssh/sshd_config | head -1 | awk '{print $2}')
        if [[ -n "$p" ]]; then
            port="$p"
        fi
    fi
    echo "$port"
}
TARGET_PORT=$(get_ssh_target_port)

if [[ ! -s "$TMP_LOG" ]]; then
    warn "未收集到任何 SSH 日志"
else
    TOP_N=20

    # ---------- 统计（无端口） ----------
    awk -v top="$TOP_N" '
    BEGIN { OFS="\t" }
    /Failed password/ {
        # 提取纯 IPv4 地址
        if (match($0, /from ([0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3})/, arr)) {
            fail[arr[1]]++
        }

        # 提取用户名（两种格式）
        if (match($0, /for invalid user ([^ ]+) from/, arr2)) {
            users[arr2[1]]++
        } else if (match($0, /for ([^ ]+) from/, arr3)) {
            users[arr3[1]]++
        }
    }
    /Accepted/ {
        if (match($0, /from ([0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3})/, arr)) {
            success[arr[1]]++
        }
    }
    END {
        # 爆破 IP TOP
        print "\n===== 爆破 IP TOP " top " ====="
        PROCINFO["sorted_in"] = "@val_num_desc"
        cnt = 0
        for (i in fail) {
            if (cnt++ >= top) break
            print fail[i], i
        }

        # 爆破用户名 TOP
        print ""
        print "===== 爆破用户名 TOP " top " ====="
        cnt = 0
        for (u in users) {
            if (cnt++ >= top) break
            print users[u], u
        }

        # 成功登录 IP TOP
        print ""
        print "===== 成功登录 IP TOP " top " ====="
        cnt = 0
        for (s in success) {
            if (cnt++ >= top) break
            print success[s], s
        }
    }' "$TMP_LOG" 2>/dev/null || warn "SSH 日志分析出现错误，已继续"

    # ---------- 最近爆破明细（含目标端口） ----------
    info "最近 20 次 SSH 爆破尝试（时间 | 来源IP | 目标端口 | 尝试用户名）"
    grep -F "Failed password" "$TMP_LOG" | tail -20 | while read -r line; do
        t=$(echo "$line" | awk '{print $1, $2, $3}')
        ip=$(echo "$line" | grep -oP 'from \K[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+')
        user=$(echo "$line" | grep -oP 'for (invalid user )?\K[^ ]+(?= from)')
        printf "  %-15s  %-16s  %-8s  %s\n" "$t" "${ip:-?}" "$TARGET_PORT" "${user:-?}"
    done

    # ---------- 最近成功登录明细 ----------
    info "最近 20 次 SSH 成功登录（时间 | 用户名 | 来源IP）"
    grep "Accepted " "$TMP_LOG" | tail -20 | while read -r line; do
        t=$(echo "$line" | awk '{print $1, $2, $3}')
        user=$(echo "$line" | grep -oP 'Accepted \S+ for \K[^ ]+')
        ip=$(echo "$line" | grep -oP 'from \K[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+')
        printf "  %-15s  %-10s  %s\n" "$t" "${user:-?}" "${ip:-?}"
    done
fi

info "SSHD 配置关键项"
if [[ -f /etc/ssh/sshd_config ]]; then
    grep -E '^PermitRootLogin|^PasswordAuthentication|^PubkeyAuthentication|^Port ' /etc/ssh/sshd_config | while read -r line; do
        if [[ "$line" =~ yes ]]; then
            warn "$line"
        else
            info "$line"
        fi
    done
else
    warn "未找到 sshd_config 文件"
fi

###############################################################################
# 6. 历史命令与登录痕迹
###############################################################################
section "6. 历史命令与登录痕迹"

info "最近 20 次登录记录"
set +e
last -n 20 2>/dev/null || true
set -e

info "检查 .bash_history 中的可疑命令"
suspicious_pattern='wget.*|curl.*|nc\b|bash -i|python.*pty|rm -rf\b|dd if=.*of=.*'
for home in /root /home/*; do
    histfile="$home/.bash_history"
    if [[ -f "$histfile" ]]; then
        set +e
        suspicious=$(grep -Ei "$suspicious_pattern" "$histfile" 2>/dev/null | tail -10)
        grep_ret=$?
        set -e
        if [[ $grep_ret -eq 0 ]] && [[ -n "$suspicious" ]]; then
            warn "在 $histfile 中发现可疑命令:"
            echo "$suspicious" | while read -r l; do echo "    $l"; done
        fi
    fi
done

###############################################################################
# 7. 内核模块与 rootkit 特征
###############################################################################
section "7. 内核模块与 Rootkit 深度审计"

# --- 7.1 内核模块隐身检测 (lsmod vs /sys/module) ---
# 原理：Rootkit 常从 lsmod 列表删除自己，但很难在 /sys/module 彻底抹除踪迹
info "正在执行内核模块隐身检测 (LKM Stealth Check)..."

if [[ -f /proc/modules ]]; then
    # 1. 获取 lsmod 看到的模块
    lsmod_list=$(lsmod | awk 'NR>1 {print $1}' | sort)
    # 2. 获取内核文件系统里存在的模块目录
    sys_list=$(ls -1 /sys/module 2>/dev/null | sort)
    
    # 3. 对比差异 (存在于 sys 但不在 lsmod)
    potential_hidden=$(comm -13 <(echo "$lsmod_list") <(echo "$sys_list"))
    
    real_hidden_mods=""
    for mod in $potential_hidden; do
        # 【关键优化：排除内置模块】
        # 只有动态加载的模块（.ko）才会有 initstate 文件。
        # 如果没有 initstate，说明它是编译进内核的核心功能(Built-in)，不是 Rootkit。
        if [[ -f "/sys/module/$mod/initstate" ]]; then
            real_hidden_mods+="$mod "
        fi
    done

    if [[ -n "$real_hidden_mods" ]]; then
        crit "发现【隐身】内核模块 (lsmod不可见但实际运行中): $real_hidden_mods"
    else
        info "内核模块一致性检查通过 (未发现隐身模块)"
    fi
else
    warn "/proc/modules 不存在，无法进行模块比对"
fi

# --- 7.2 已知 Rootkit 静态特征扫描 ---
# 原理：匹配经典 Rootkit 的默认安装路径
info "检查已知 Rootkit 特征路径..."

suspicious_paths=(
    "/usr/src/.puta"      # Phalanx / Dyna-Root
    "/dev/ida/.help"      # Adore-ng
    "/usr/info/.t0rn"     # t0rn rootkit
    "/usr/lib/.fx"        # Heroin
    "/etc/.hide"          # 常见木马隐藏目录
    "/dev/.s"             # 常见隐藏后门路径
    "/usr/sbin/.rootkit"  # 通用特征
    "/dev/shm/.hide"      # 内存文件系统隐藏点
)

found_static=0
for path in "${suspicious_paths[@]}"; do
    if [ -e "$path" ]; then
        crit "发现明确 Rootkit 特征路径: $path"
        found_static=1
    fi
done

# --- 7.3 敏感目录异常隐藏文件扫描 (带白名单) ---
# 原理：扫描系统核心目录，查找带有恶意关键词的隐藏文件，同时排除掉系统正常的隐藏文件
info "扫描敏感目录异常隐藏文件 (排查后门迹象)..."

# 定义各目录的合法隐藏文件白名单 (正则排除)
declare -A whitelist
whitelist["/dev"]="\.udev|\.mdadm|\.systemd|\.ssh"
whitelist["/etc"]="\.pwd\.lock|\.updated|\.java|\.etckeeper"
whitelist["/bin"]="\.keep"
whitelist["/sbin"]="\.keep"

check_dirs=( "/etc" "/dev" "/bin" "/sbin" "/usr/bin" "/usr/sbin" )

found_dynamic=0
for d in "${check_dirs[@]}"; do
    if [ -d "$d" ]; then
        # 1. 列出所有隐藏文件 (以 . 开头)
        # 2. 排除白名单中的项
        # 3. 筛选包含关键词的异常项
        bad_files=$(ls -A "$d" 2>/dev/null | grep "^\." | \
                    grep -Ev "${whitelist[$d]:-NEVER_MATCH_ANYTHING}" | \
                    grep -Ei "backdoor|hide|rootkit|secret|shm|tmp|bin|lock" || true)
        
        if [[ -n "$bad_files" ]]; then
            for f in $bad_files; do
                crit "目录 $d 下发现异常隐藏文件: $f"
                found_dynamic=1
            done
        fi
    fi
done

# --- 7.4 审计小结 ---
if [[ $found_static -eq 0 && $found_dynamic -eq 0 ]]; then
    info "未发现已知 Rootkit 静态特征或异常隐藏文件"
fi

###############################################################################
# 8. 软件包完整性 (RPM)
###############################################################################
section "8. 软件包完整性 (RPM)"

if cmd_exists rpm; then
    info "验证已安装包的文件完整性 (rpm -Va)"
    set +e
    rpm -Va 2>/dev/null | head -30 | while read -r line; do
        warn "$line"
    done
    set -e
else
    info "非 RPM 系统，跳过"
fi

###############################################################################
# 最终汇总
###############################################################################
section "审计汇总"

crit_count=$(grep -c "\[CRITICAL\]" "$REPORT_FILE" 2>/dev/null || true)
warn_count=$(grep -c "\[WARNING\]" "$REPORT_FILE" 2>/dev/null || true)
echo "严重警告 (CRITICAL) : $crit_count"
echo "一般警告 (WARNING)  : $warn_count"
if [[ $crit_count -gt 0 ]]; then
    echo -e "${RED}建议立即深入调查${NC}"
else
    echo -e "${GREEN}未发现高危风险${NC}"
fi

rm -rf "$TMP_BASE"

echo -e "\n${GREEN}报告已保存至: $REPORT_FILE （已覆盖上次结果）${NC}"