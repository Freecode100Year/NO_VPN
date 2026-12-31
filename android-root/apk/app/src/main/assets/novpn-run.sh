#!/system/bin/sh
# NO_VPN root 引擎控制脚本（被 App 以 su 调用）。
# 需要环境变量：
#   NFQWS2_BIN  nfqws2 可执行文件路径（App 的 nativeLibraryDir/libnfqws2.so）
#   LUA_DIR     lua 脚本目录（含 zapret-lib.lua / zapret-antidpi.lua）
#   WORKDIR     可写工作目录（放 pid 和日志）
# 用法: sh novpn-run.sh {start|stop|status}

QNUM=200
DESYNC_BIT=0x40000000
PORTS_TCP="80,443"
CONNBYTES="1:8"

: "${WORKDIR:=/data/local/tmp/novpn}"
PIDFILE="$WORKDIR/nfqws2.pid"
LOGFILE="$WORKDIR/nfqws2.log"
mkdir -p "$WORKDIR" 2>/dev/null

detect_netid() {
	tbl="$(ip route get 1.1.1.1 2>/dev/null | grep -o 'table [^ ]*' | awk '{print $2}' | head -1)"
	[ -z "$tbl" ] && tbl="$(ip -4 route show default 2>/dev/null | grep -o 'table [^ ]*' | awk '{print $2}' | head -1)"
	[ -z "$tbl" ] && { echo ""; return; }
	nid="$(ip rule 2>/dev/null | grep "iif lo lookup $tbl" | grep -oE 'fwmark 0x[0-9a-f]+/0x1ffff' | grep -oE '0x[0-9a-f]+' | grep -iE '^0x1[0-9a-f]{4}$' | head -1)"
	[ -z "$nid" ] && nid="$(ip rule 2>/dev/null | grep "lookup $tbl" | grep -oE 'fwmark 0x[0-9a-f]+/0x1ffff' | grep -oE '0x[0-9a-f]+' | head -1)"
	echo "$nid"
}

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
	if is_running; then echo "ALREADY_RUNNING pid=$(cat "$PIDFILE")"; return 0; fi
	[ -f "$NFQWS2_BIN" ] || { echo "ERR 找不到 nfqws2: $NFQWS2_BIN"; return 1; }
	chmod 755 "$NFQWS2_BIN" 2>/dev/null

	NETID="$(detect_netid)"
	if [ -n "$NETID" ]; then echo "netId=$NETID"; else echo "WARN 未探测到 netId，重发包可能被 EPERM 拦截"; fi

	# shellcheck disable=SC2046
	nohup "$NFQWS2_BIN" --qnum=$QNUM --fwmark=$DESYNC_BIT \
		--lua-init=@"$LUA_DIR/zapret-lib.lua" \
		--lua-init=@"$LUA_DIR/zapret-antidpi.lua" \
		$(strategy "$NETID") >"$LOGFILE" 2>&1 &
	echo $! > "$PIDFILE"
	sleep 1
	if ! is_running; then echo "ERR nfqws2 启动失败"; tail -n 15 "$LOGFILE"; rm -f "$PIDFILE"; return 1; fi

	apply_rules iptables -I
	command -v ip6tables >/dev/null 2>&1 && apply_rules ip6tables -I
	echo "STARTED pid=$(cat "$PIDFILE")"
}

do_stop() {
	apply_rules iptables -D
	command -v ip6tables >/dev/null 2>&1 && apply_rules ip6tables -D
	if is_running; then
		kill "$(cat "$PIDFILE")" 2>/dev/null; sleep 1
		kill -9 "$(cat "$PIDFILE")" 2>/dev/null
	fi
	pkill -x nfqws2 2>/dev/null
	rm -f "$PIDFILE"
	echo "STOPPED"
}

do_status() {
	is_running && echo "RUNNING pid=$(cat "$PIDFILE")" || echo "STOPPED"
}

case "$1" in
	start)  do_start ;;
	stop)   do_stop ;;
	status) do_status ;;
	*) echo "usage: $0 {start|stop|status}"; exit 1 ;;
esac
