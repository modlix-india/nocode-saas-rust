//! `proxy-config` runs on every reverse proxy, next to nginx, and owns the server block and
//! certificate files of the hosts in security's client URLs.
//!
//! security-admin posts the names of the hosts that changed ([`server`]). For each one this
//! service asks security what the host should be now ([`feed`]), writes or deletes its files
//! ([`vhost`]), checks the result with `nginx -t`, and reloads nginx ([`nginx`]). A change nginx
//! refuses is taken back, so one bad host never stops the others or the server.
//!
//! The whole list is compared at start and every ten minutes ([`sync`]), so a change that was never
//! delivered still arrives.
//!
//! It replaces `nginxconf.js`, which asked security every five minutes, rewrote every file and
//! stopped and started nginx.

pub mod config;
pub mod feed;
pub mod nginx;
pub mod realip;
pub mod server;
pub mod sync;
pub mod vhost;
