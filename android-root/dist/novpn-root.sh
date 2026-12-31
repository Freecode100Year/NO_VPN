#!/system/bin/sh
# NO_VPN root 版（安卓）启动器 —— 基于 zapret2 的 nfqws2 + NFQUEUE
#
# 用法（需要 root / su）：
#   sh novpn-root.sh start     启动 DPI 去同步（拆分 ClientHello/发假包，连接保持直连）
#   sh novpn-root.sh stop      停止并清理 iptables 规则
#   sh novpn-root.sh restart   重启
#   sh novpn-root.sh status    查看运行状态
#
# 原理：用 iptables 把本机出站 tcp 80/443、udp 443(QUIC) 的头几个包丢进 NFQUEUE，
# 由 nfqws2 读取、改写（拆包/发假包）后放行。连接始终直连，不走任何代理。
# 需要内核带 NFQUEUE target（多数现代安卓 GKI 内核都有）。
#
# 安卓要点（已在模拟器 android15 内核 6.6.66 实测通过）：
# nfqws2 重发的原始包必须带「有效网络 netId」的 fwmark，否则被安卓 eBPF 出站
# 过滤(EPERM)丢弃。本脚本自动探测当前默认网络的 netId 并注入到每个 desync。
# 判别位固定用 0x40000000（iptables 规则据此排除重发包，避免回环）。

# ---- 可调参数 ----
QNUM=200
DESYNC_BIT=0x40000000    # 生成包判别位（固定，勿改）
PORTS_TCP="80,443"
CONNBYTES="1:8"          # 只拦每条连接前几个包，省 CPU（内核需 connbytes 模块）
# ------------------

DIR="$(cd "$(dirname "$0")" && pwd)"
PIDFILE="$DIR/nfqws2.pid"
LOGFILE="$DIR/nfqws2.log"

pick_bin() {
	abi="$(getprop ro.product.cpu.abi 2>/dev/null)"
	case "$abi" in
		arm64*)   echo "$DIR/bin/arm64-v8a/nfqws2" ;;
		armeabi*) echo "$DIR/bin/armeabi-v7a/nfqws2" ;;
		x86_64|x86) echo "$DIR/bin/x86_64/nfqws2" ;;
		*)        echo "$DIR/bin/arm64-v8a/nfqws2" ;;
	esac
}
NFQWS="$(pick_bin)"

# 探测当前默认网络的「显式 netId fwmark」（如 wifi=0x10065）。
# 取 `ip route get` 的 table，再在 `ip rule` 里找该 table 对应、带 0x10000 显式位的 fwmark。
detect_netid() {
	tbl="$(ip route get 1.1.1.1 2>/dev/null | grep -o 'table [^ ]*' | awk '{print $2}' | head -1)"
	[ -z "$tbl" ] && tbl="$(ip -4 route show default 2>/dev/null | grep -o 'table [^ ]*' | awk '{print $2}' | head -1)"
	[ -z "$tbl" ] && { echo ""; return; }
	# 该 table 下、带显式位(0x10000)的 fwmark 优先
	nid="$(ip rule 2>/dev/null | grep "iif lo lookup $tbl" | grep -oE 'fwmark 0x[0-9a-f]+/0x1ffff' | grep -oE '0x[0-9a-f]+' | grep -iE '^0x1[0-9a-f]{4}$' | head -1)"
	[ -z "$nid" ] && nid="$(ip rule 2>/dev/null | grep "lookup $tbl" | grep -oE 'fwmark 0x[0-9a-f]+/0x1ffff' | grep -oE '0x[0-9a-f]+' | head -1)"
	echo "$nid"
}

# 默认策略。$1 = 要注入到每个 desync 的 :fwmark（netId）；为空则不注入。
strategy() {
	fm=""
	[ -n "$1" ] && fm=":fwmark=$1"
	cat <<EOF
--filter-tcp=$PORTS_TCP --filter-l7=tls,http
--payload=tls_client_hello --lua-desync=fake:blob=fake_default_tls:tcp_md5:tls_mod=rnd,rndsni,dupsid$fm
--payload=http_req --lua-desync=fake:blob=fake_default_http:tcp_md5$fm
--payload=tls_client_hello,http_req --lua-desync=multisplit:pos=1,midsld:seqovl=5:seqovl_pattern=0x1603030000$fm
--new
--filter-udp=443 --filter-l7=quic
--payload=quic_initial --lua-desync=fake:blob=fake_default_quic:repeats=6$fm
EOF
}

apply_rules() {
	IPT="$1"; OP="$2"
	CB="-m connbytes --connbytes-dir=original --connbytes-mode=packets --connbytes $CONNBYTES"
	if [ "$OP" = "-I" ]; then
		if ! $IPT -t mangle -I OUTPUT -p tcp -m multiport --dports $PORTS_TCP $CB \
			-m mark ! --mark $DESYNC_BIT/$DESYNC_BIT -j NFQUEUE --queue-num $QNUM --queue-bypass 2>/dev/null; then
			CB=""
			$IPT -t mangle -I OUTPUT -p tcp -m multiport --dports $PORTS_TCP \
				-m mark ! --mark $DESYNC_BIT/$DESYNC_BIT -j NFQUEUE --queue-num $QNUM --queue-bypass
		fi
		$IPT -t mangle -I OUTPUT -p udp --dport 443 $CB \
			-m mark ! --mark $DESYNC_BIT/$DESYNC_BIT -j NFQUEUE --queue-num $QNUM --queue-bypass 2>/dev/null
	else
		for c in "$CB" ""; do
			$IPT -t mangle -D OUTPUT -p tcp -m multiport --dports $PORTS_TCP $c \
				-m mark ! --mark $DESYNC_BIT/$DESYNC_BIT -j NFQUEUE --queue-num $QNUM --queue-bypass 2>/dev/null
			$IPT -t mangle -D OUTPUT -p udp --dport 443 $c \
				-m mark ! --mark $DESYNC_BIT/$DESYNC_BIT -j NFQUEUE --queue-num $QNUM --queue-bypass 2>/dev/null
		done
	fi
}

is_running() { [ -f "$PIDFILE" ] && kill -0 "$(cat "$PIDFILE")" 2>/dev/null; }

do_start() {
	if is_running; then echo "已在运行 (pid $(cat "$PIDFILE"))"; return 0; fi
	[ -f "$NFQWS" ] || { echo "找不到 nfqws2：$NFQWS"; return 1; }
	chmod 755 "$NFQWS" 2>/dev/null

	NETID="$(detect_netid)"
	if [ -n "$NETID" ]; then
		echo "探测到当前网络 netId fwmark = $NETID"
	else
		echo "警告：未能探测 netId，重发包可能被安卓(EPERM)拦截。仍尝试启动。"
	fi

	echo "启动 nfqws2 ($NFQWS)"
	# shellcheck disable=SC2046
	nohup "$NFQWS" --qnum=$QNUM --fwmark=$DESYNC_BIT \
		--lua-init=@"$DIR/lua/zapret-lib.lua" \
		--lua-init=@"$DIR/lua/zapret-antidpi.lua" \
		$(strategy "$NETID") >"$LOGFILE" 2>&1 &
	echo $! > "$PIDFILE"
	sleep 1
	if ! is_running; then
		echo "nfqws2 启动失败，日志："; tail -n 20 "$LOGFILE"; rm -f "$PIDFILE"; return 1
	fi

	echo "添加 iptables 规则"
	apply_rules iptables -I
	command -v ip6tables >/dev/null 2>&1 && apply_rules ip6tables -I
	echo "已启动。日志：$LOGFILE"
}

do_stop() {
	echo "删除 iptables 规则"
	apply_rules iptables -D
	command -v ip6tables >/dev/null 2>&1 && apply_rules ip6tables -D
	if is_running; then
		kill "$(cat "$PIDFILE")" 2>/dev/null; sleep 1
		kill -9 "$(cat "$PIDFILE")" 2>/dev/null
	fi
	rm -f "$PIDFILE"
	echo "已停止"
}

do_status() {
	is_running && echo "运行中 (pid $(cat "$PIDFILE"))" || echo "未运行"
	echo "--- iptables mangle OUTPUT ---"
	iptables -t mangle -L OUTPUT -n 2>/dev/null | grep -i NFQUEUE || echo "(无规则)"
}

case "$1" in
	start)   do_start ;;
	stop)    do_stop ;;
	restart) do_stop; sleep 1; do_start ;;
	status)  do_status ;;
	*) echo "用法: $0 {start|stop|restart|status}"; exit 1 ;;
esac
