//! Built in starting points shown in the preset list.

pub struct Preset {
    pub name: &'static str,
    pub text: &'static str,
}

pub const PRESETS: &[Preset] = &[
    Preset { name: "通用：HTTPS/HTTP 伪造 + 拆分，QUIC 伪造", text: include_str!("../../../examples/default.conf") },
    Preset {
        name: "保守：只拆分 HTTPS 的 ClientHello",
        text: "# 只把 TLS ClientHello 在域名中间拆成两段，不发送任何伪造包。\n\
               --wf-tcp-out=443\n\
               --filter-tcp=443\n\
               --payload=tls_client_hello\n\
               --lua-desync=multisplit:pos=1,midsld\n",
    },
    Preset {
        name: "较强：伪造包 + 乱序发送",
        text: "# 先发送校验和错误的伪造 ClientHello，再把真实数据倒序分段发送。\n\
               --wf-tcp-out=80,443\n\
               --filter-tcp=80,443\n\
               --payload=tls_client_hello,http_req\n\
               --lua-desync=fake:blob=fake_default_tls:badsum:repeats=3\n\
               --lua-desync=multidisorder:pos=1,midsld\n",
    },
    Preset {
        name: "实时伪造：克隆指纹的伪造包，QUIC 加密伪造，拦截注入的 RST",
        text: "# 伪造的 ClientHello 由本次连接的真实 ClientHello 现场生成，只把域名换成随机域名，\n\
               # 指纹和浏览器完全一致。QUIC（HTTP/3）的伪造包被加密成真正的 Initial，\n\
               # 会解密 Initial 的 DPI 也能读到。rstguard 丢弃 TTL 与服务器不符的 RST。\n\
               --wf-tcp-out=80,443\n\
               --wf-udp-out=443\n\
               --name=web\n\
               --filter-tcp=80,443\n\
               --payload=tls_client_hello\n\
               --lua-desync=fake:clone:tls_mod=rndsni:tcp_md5:repeats=2\n\
               --payload=http_req\n\
               --lua-desync=fake:blob=fake_default_http:tcp_md5:repeats=2\n\
               --payload=tls_client_hello,http_req\n\
               --lua-desync=multisplit:pos=1,midsld\n\
               --lua-desync=rstguard\n\
               --new=quic\n\
               --filter-udp=443\n\
               --filter-l7=quic\n\
               --payload=quic_initial\n\
               --lua-desync=fake:clone:tls_mod=rndsni:repeats=4\n",
    },
    Preset {
        name: "自动：只处理被发现受阻的网站",
        text: "# 连接被重置或超时重传达到阈值时，自动把域名写入 autohostlist.txt，\n\
               # 之后只对列表里的网站使用策略。文件放在程序所在目录。\n\
               --wf-tcp-out=80,443\n\
               --wf-tcp-in=80,443\n\
               --filter-tcp=80,443\n\
               --hostlist-auto=autohostlist.txt\n\
               --payload=tls_client_hello,http_req\n\
               --lua-desync=fake:blob=fake_default_tls:tcp_md5:repeats=2\n\
               --lua-desync=multisplit:pos=1,midsld\n",
    },
];

#[cfg(test)]
mod tests {
    use super::PRESETS;

    #[test]
    fn presets_parse() {
        let dir = std::env::temp_dir().join(format!("novpn-presets-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::env::set_current_dir(&dir).unwrap();
        for p in PRESETS {
            let args = novpn_cli::config::split_config(p.text).unwrap();
            let cfg = novpn_cli::config::parse(&args).unwrap_or_else(|e| panic!("{}: {e}", p.name));
            assert!(cfg.strategy.profiles.iter().any(|p| !p.instances.is_empty()), "{}", p.name);
            cfg.wf.build().unwrap();
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
