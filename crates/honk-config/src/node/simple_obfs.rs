//! Client wire options shared by subscription admission and the TCP dialer.
pub enum SimpleObfs {
    Http {
        host: String,
        method: String,
        uri: String,
    },
    Tls {
        host: String,
    },
}

impl SimpleObfs {
    pub fn is_plugin(name: &str) -> bool {
        ["obfs-local", "simple-obfs", "simpleobfs"]
            .iter()
            .any(|alias| name.eq_ignore_ascii_case(alias))
    }

    pub fn parse(options: &str) -> Result<Self, &'static str> {
        let mut mode = None;
        let mut host = None;
        let mut uri = None;
        let mut method = None;
        let mut chars = options.chars();
        while !chars.as_str().is_empty() {
            let mut field = String::new();
            while let Some(c) = chars.next() {
                match c {
                    ';' => break,
                    '\\' => field.push(chars.next().ok_or("incomplete simple-obfs escape")?),
                    _ => field.push(c),
                }
            }
            if field.is_empty() {
                continue;
            }
            let (key, value) = field.split_once('=').ok_or("missing simple-obfs value")?;
            let slot = match key.to_ascii_lowercase().as_str() {
                "obfs" | "mode" => &mut mode,
                "obfs-host" | "host" => &mut host,
                "obfs-uri" | "obfs-path" | "path" => &mut uri,
                "http-method" => &mut method,
                _ => return Err("unsupported simple-obfs option"),
            };
            if value.is_empty() || slot.replace(value.to_owned()).is_some() {
                return Err("empty or repeated simple-obfs option");
            }
        }
        let mut host = host.unwrap_or_else(|| "cloudfront.net".into());
        if host.parse::<std::net::Ipv6Addr>().is_ok() {
            host = format!("[{host}]");
        }
        let authority = host
            .parse::<http::uri::Authority>()
            .map_err(|_| "invalid obfs-host")?;
        if host.len() > 255
            || host.contains('@')
            || authority.host().is_empty()
            || (host.len() != authority.host().len() && authority.port_u16().is_none())
        {
            return Err("invalid obfs-host");
        }
        match mode.as_deref() {
            Some("tls") if method.is_none() && uri.is_none() && authority.port().is_none() => {
                Ok(Self::Tls { host })
            }
            Some("http") => {
                let method = method.unwrap_or_else(|| "GET".into());
                let mut uri = uri.unwrap_or_else(|| "/".into());
                if !uri.starts_with('/') {
                    uri.insert(0, '/');
                }
                if method.len() > 64
                    || method.parse::<http::Method>().is_err()
                    || uri.len() > 4096
                    || uri.contains('#')
                    || !uri.bytes().all(|b| b.is_ascii_graphic())
                    || uri.parse::<http::uri::PathAndQuery>().is_err()
                {
                    return Err("invalid simple-obfs HTTP request line");
                }
                Ok(Self::Http { host, method, uri })
            }
            _ => Err("invalid simple-obfs mode or incompatible options"),
        }
    }
}
