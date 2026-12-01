//! 代理的唯一标识：ip + port + 协议 + 可选认证。

use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct Key {
    pub ip: String,
    pub port: u16,
    /// http | socks4 | socks4a | socks5 | socks5h
    pub protocol: String,
    /// 形如 "user:pass"，无认证时为 None
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth: Option<String>,
}

impl Key {
    pub fn new(
        ip: impl Into<String>,
        port: u16,
        protocol: impl Into<String>,
        auth: Option<String>,
    ) -> Self {
        Key {
            ip: ip.into(),
            port,
            protocol: protocol.into(),
            auth,
        }
    }

    /// 解析 "user:pass@1.2.3.4:8080:http"
    pub fn parse(text: &str) -> Option<Key> {
        let (rest, protocol) = text.rsplit_once(':')?;
        let (rest, port) = rest.rsplit_once(':')?;
        let (auth, ip) = match rest.rsplit_once('@') {
            Some((prefix, host)) => (Some(prefix.to_string()), host),
            None => (None, rest),
        };
        Some(Key {
            ip: ip.to_string(),
            port: port.parse().ok()?,
            protocol: protocol.to_string(),
            auth,
        })
    }

    pub fn wire(&self) -> String {
        match &self.auth {
            Some(auth) => format!("{}@{}:{}:{}", auth, self.ip, self.port, self.protocol),
            None => format!("{}:{}:{}", self.ip, self.port, self.protocol),
        }
    }

    /// IPv6 字面量必须加方括号，否则 `ip:port` 无法区分端口和地址本身。
    pub fn host(&self) -> String {
        if self.ip.contains(':') {
            format!("[{}]", self.ip)
        } else {
            self.ip.clone()
        }
    }

    pub fn endpoint(&self) -> String {
        format!("{}:{}", self.host(), self.port)
    }

    fn scheme(&self) -> &str {
        match self.protocol.as_str() {
            "socks4" | "socks4a" | "socks5" | "socks5h" => self.protocol.as_str(),
            _ => "http",
        }
    }

    /// 给 reqwest 用的代理 URL（认证部分做了百分号转义）
    pub fn proxy_url(&self) -> String {
        match &self.auth {
            Some(auth) => {
                let (user, pass) = auth.split_once(':').unwrap_or((auth.as_str(), ""));
                format!(
                    "{}://{}:{}@{}:{}",
                    self.scheme(),
                    encode_userinfo(user),
                    encode_userinfo(pass),
                    self.host(),
                    self.port
                )
            }
            None => format!("{}://{}:{}", self.scheme(), self.host(), self.port),
        }
    }

    /// txt 产物里的写法：http 无认证用裸 ip:port，其余带完整前缀。
    pub fn txt_line(&self) -> String {
        match (&self.auth, self.protocol.as_str()) {
            (None, "http") => self.endpoint(),
            (None, _) => format!("{}://{}", self.protocol, self.endpoint()),
            (Some(auth), _) => format!("{}://{}@{}", self.scheme(), auth, self.endpoint()),
        }
    }
}

impl std::fmt::Display for Key {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.wire())
    }
}

fn encode_userinfo(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for byte in input.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                out.push(byte as char)
            }
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ipv6_is_bracketed_in_urls() {
        let key = Key::new("2001:db8::1", 1080, "socks5", None);
        assert_eq!(key.host(), "[2001:db8::1]");
        assert_eq!(key.endpoint(), "[2001:db8::1]:1080");
        assert_eq!(key.proxy_url(), "socks5://[2001:db8::1]:1080");
        assert_eq!(key.txt_line(), "socks5://[2001:db8::1]:1080");
    }

    #[test]
    fn ipv6_with_auth_round_trips() {
        let key = Key::new("2001:db8::1", 8080, "http", Some("u:p".to_string()));
        assert_eq!(key.proxy_url(), "http://u:p@[2001:db8::1]:8080");
        assert_eq!(Key::parse(&key.wire()).unwrap(), key);
    }
}
