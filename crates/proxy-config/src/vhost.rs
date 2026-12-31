//! A host's server block, the same as `nginxconf.js` wrote.

use crate::config::Config;
use crate::feed::Host;

/// The first line of every file this service writes.
pub const MARKER: &str = "# Written by proxy-config. Do not edit: it is overwritten.";

/// The three files a host can have.
pub fn file_names(host: &str) -> [String; 3] {
    [format!("{host}.crt"), format!("{host}.key"), format!("{host}.conf")]
}

/// The default host this one is under, when that one's `*.` already serves it.
pub fn covered_by<'a>(cfg: &'a Config, host: &str) -> Option<&'a str> {
    cfg.default_hosts.iter().map(String::as_str).find(|d| host.strip_suffix(d).is_some_and(|rest| rest.ends_with('.')))
}

/// Whether `conf` (the file `<host>.conf`) was made by this service or by `nginxconf.js`: only
/// those may be deleted. Someone's own file in the same folder is never touched.
pub fn is_ours(host: &str, conf: &str) -> bool {
    conf.starts_with(MARKER)
        || (conf.contains("proxy_set_header X-clientCode") && conf.lines().any(|l| l.split_whitespace().collect::<Vec<_>>().starts_with(&["server_name", &format!("{host};")])))
}

pub fn render(cfg: &Config, h: &Host) -> String {
    let name = &h.name;
    let gateway = &cfg.gateway;
    let first = cfg.default_hosts.first() == Some(name);
    let is_default_host = cfg.default_hosts.contains(name);
    let default = if first { " default_server" } else { "" };
    let server_name = if is_default_host { format!("{name} *.{name}") } else { name.clone() };
    let headers = format!(
        "proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header X-appCode {};
        proxy_set_header X-clientCode {};
        proxy_set_header X-Full-URL $scheme://$host$request_uri;",
        h.app, h.client
    );
    let http = format!("listen 80{default};\n    listen [::0]:80{default};");
    let dir = cfg.conf_dir.display();

    let (redirect, listen) = if h.certificate.is_some() {
        let redirect = format!(
            "
server {{
    {http}
    server_name {server_name};

    location ^~ /.well-known/acme-challenge/ {{
        proxy_pass http://{gateway};
        {headers}
    }}

    location / {{
        return {} https://$host$request_uri;
    }}
}}
",
            cfg.https_redirect
        );
        let https = format!(
            "listen 443 ssl http2{default};
    listen [::0]:443 ssl http2{default};
    ssl_certificate {dir}/{name}.crt;
    ssl_certificate_key {dir}/{name}.key;
    ssl_protocols TLSv1 TLSv1.1 TLSv1.2 TLSv1.3;
    ssl_ciphers HIGH:!aNULL:!MD5;"
        );
        (redirect, https)
    } else {
        (String::new(), http)
    };

    // The cross-app sign-in beacon is served by the authzump app only, and SSR has no answer for it.
    let beacon = if name.starts_with("authzump.") || name.ends_with(".authzump.ai") { "|/hassso" } else { "" };
    let body_size = if is_default_host || name.ends_with("adzump.ai") { "2G" } else { "40M" };
    // Only /api/files/ takes the large uploads; the files service answers once the file is stored.
    let files = if cfg.large_upload_apps.contains(&h.app) {
        format!(
            "
    location ~ /api/files/ {{
        client_max_body_size 2G;
        proxy_pass http://{gateway};
        {headers}
        proxy_read_timeout 600s;
        proxy_send_timeout 600s;
    }}
"
        )
    } else {
        String::new()
    };

    format!(
        r#"{MARKER}
{redirect}
server {{
    {listen}

    server_name {server_name};

    gzip on;
    gzip_vary on;
    gzip_min_length 512;
    gzip_proxied any;
    gzip_comp_level 6;
    gzip_buffers 16 8k;

    gzip_types application/atom+xml application/geo+json application/javascript application/x-javascript application/json application/ld+json application/manifest+json application/rdf+xml application/rss+xml application/xhtml+xml application/xml font/eot font/otf font/ttf image/svg+xml text/css text/javascript text/plain text/xml;

    gzip_disable "MSIE [1-6]\.";

    client_max_body_size {body_size};

    include /etc/nginx/snippets/block-attacks.conf;

    location ~/actuator {{
        deny all;
    }}

    location ~/internal {{
        deny all;
    }}

    # AI answers are streams: unbuffered, and open for as long as the agent works (QA-0464).
    location ~* /api/ai/ {{
        proxy_pass http://{gateway};
        proxy_http_version 1.1;
        proxy_set_header Connection '';
        proxy_buffering off;
        proxy_cache off;
        proxy_read_timeout 3600s;
        proxy_send_timeout 3600s;
        {headers}
    }}

    location ~* /api/core/function/ {{
        proxy_pass http://{gateway};
        {headers}
        proxy_read_timeout 300s;
        proxy_send_timeout 300s;
    }}
{files}
    location ~ /api/ {{
        proxy_pass http://{gateway};
        {headers}
    }}

    location ~ ^(/.well-known/acme-challenge/|/sso{beacon}|/(robots\.txt|sitemap\.xml|llms\.txt|indexnow\.txt)$) {{
        proxy_pass http://{gateway};
        {headers}
    }}

    location / {{
        proxy_pass http://ssr;
        {headers}
    }}
}}
"#
    )
}

/// The directives alone, so that two files that differ only in comments and spacing are equal.
pub fn directives(conf: &str) -> String {
    let words: Vec<&str> = conf.lines().filter(|l| !l.trim_start().starts_with('#')).flat_map(str::split_whitespace).collect();
    words.join(" ").replace(" ;", ";")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::feed::Certificate;

    fn cfg() -> Config {
        Config { gateway: "g:8080".into(), default_hosts: vec!["modlix.com".into(), "sitezump.ai".into()], ..Default::default() }
    }

    fn host(name: &str, app: &str, cert: bool) -> Host {
        let certificate = cert.then(|| Certificate { chain: "c".into(), key: "k".into() });
        Host { name: name.into(), client: "CL".into(), app: app.into(), certificate }
    }

    #[test]
    fn with_and_without_a_certificate() {
        let c = cfg();
        let plain = render(&c, &host("a.com", "x", false));
        assert!(plain.contains("listen 80;") && !plain.contains("443") && !plain.contains("return 308"));
        let tls = render(&c, &host("a.com", "x", true));
        assert!(tls.contains("ssl_certificate /etc/nginx/conf.d/a.com.crt;") && tls.contains("return 308 https://$host$request_uri;"));
        assert!(!tls.contains("default_server") && tls.contains("client_max_body_size 40M;") && !tls.contains("/api/files/"));
    }

    #[test]
    fn what_differs_by_host_and_app() {
        let c = cfg();
        let first = render(&c, &host("modlix.com", "x", true));
        assert!(first.contains("listen 443 ssl http2 default_server;") && first.contains("server_name modlix.com *.modlix.com;"));
        let second = render(&c, &host("sitezump.ai", "x", true));
        assert!(!second.contains("default_server") && second.contains("*.sitezump.ai") && second.contains("client_max_body_size 2G;"));
        assert!(render(&c, &host("app.a.com", "cxzump", false)).contains("location ~ /api/files/"));
        assert!(render(&c, &host("stage.authzump.ai", "x", false)).contains("|/sso|/hassso|"));
    }

    #[test]
    fn subdomains_of_the_default_hosts_are_covered() {
        let c = cfg();
        assert_eq!(covered_by(&c, "x.modlix.com"), Some("modlix.com"));
        assert_eq!(covered_by(&c, "modlix.com"), None);
        assert_eq!(covered_by(&c, "notmodlix.com"), None, "another domain that only ends alike");
    }

    #[test]
    fn only_generated_files_are_ours() {
        let c = cfg();
        assert!(is_ours("a.com", &render(&c, &host("a.com", "x", true))));
        let old = "\n   server {\n  listen 80 ;\n  server_name a.com;\n  proxy_set_header X-clientCode CL;\n }";
        assert!(is_ours("a.com", old) && !is_ours("b.com", old));
        assert!(!is_ours("a.com", "server { server_name a.com; return 444; }"), "someone's own file");
        assert_eq!(directives("# x\n listen 80 ;\n\n  a   b;"), directives("listen 80;\na b;"));
    }
}
