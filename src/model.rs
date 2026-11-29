//! 代理的唯一标识：ip + port + 协议。

use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct Key {
    pub ip: String,
    pub port: u16,
    /// http | socks4 | socks4a | socks5 | socks5h
    pub protocol: String,
}

impl Key {
    pub fn new(ip: impl Into<String>, port: u16, protocol: impl Into<String>) -> Self {
        Key {
            ip: ip.into(),
            port,
            protocol: protocol.into(),
        }
    }

    /// 解析 "1.2.3.4:8080:http"
    pub fn parse(text: &str) -> Option<Key> {
        let (rest, protocol) = text.rsplit_once(':')?;
        let (ip, port) = rest.rsplit_once(':')?;
        Some(Key {
            ip: ip.to_string(),
            port: port.parse().ok()?,
            protocol: protocol.to_string(),
        })
    }

    pub fn wire(&self) -> String {
        format!("{}:{}:{}", self.ip, self.port, self.protocol)
    }

    /// 给 reqwest 用的代理 URL；未知协议一律按 http 代理处理。
    pub fn proxy_url(&self) -> String {
        let scheme = match self.protocol.as_str() {
            "socks4" | "socks4a" | "socks5" | "socks5h" => self.protocol.as_str(),
            _ => "http",
        };
        format!("{scheme}://{}:{}", self.ip, self.port)
    }
}

impl std::fmt::Display for Key {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.wire())
    }
}
