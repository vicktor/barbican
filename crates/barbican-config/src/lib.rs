//! Byte-preserving nginx configuration syntax and bounded include loading.
//!
//! Parsing does not establish runtime directive compatibility. Original source
//! bytes and spans are retained for future marker-scoped administration edits.
#![forbid(unsafe_code)]

mod access;
mod response_header;
pub use response_header::ResponseHeader;
mod alias;
mod ast;
mod cidr;
pub mod compatibility;
mod condition;
pub use condition::ConditionalReturn;
mod duration;
mod error_log;
mod fastcgi;
mod gateway;
mod geo;
pub use error_log::{ErrorLog, LogLevel};
pub use fastcgi::{
    FastcgiEndpoint, FastcgiParam, FastcgiPass, FastcgiValue, MAX_FASTCGI_IDLE, ScriptCheck,
};
pub use gateway::{GatewayKind, GatewayPass};
mod error_page;
mod lexer;
mod loader;
mod parser;
pub use error_page::{ErrorPage, ErrorStatus};
mod http_map;
pub use http_map::{HttpMaps, MapCache, MapSession};
mod proxy_header;
pub use proxy_header::{ProxyHeader, ProxyHeaderValue, ProxyProtocolField};
mod proxy_temp;
pub use proxy_temp::ProxyTempPath;
mod proxy_retry;
pub use proxy_retry::{RetryCondition, RetryPolicy};
mod proxy_pass;
pub use proxy_pass::{ProxyBuffers, ProxyPass, ProxyRedirect};
mod rate_limit;
pub use rate_limit::{ConnectionZone, LimitConn, LimitReq, RateZone};
mod real_ip;
pub use access::AddressAccess;
pub use real_ip::RealIp;
mod rewrite;
pub use rewrite::{Replacement, RewriteFlag, RewriteRule};
mod rewrite_step;
pub use rewrite_step::{RequestExpression, RewriteStep};
mod return_rule;
mod routing;
mod static_config;
mod static_policy;
pub use return_rule::ReturnRule;
pub use static_policy::{Expires, GzipStatic};
mod upstream_keepalive;
pub use upstream_keepalive::Keepalive;
mod upstream;
pub use upstream::{Balance, Endpoint, Peer, UpstreamGroup};
mod try_files;
pub use try_files::{Fallback, PathExpression, TryFiles};

pub use alias::{AliasError, StaticAlias};
pub use ast::{Argument, ConfigError, Directive, Document, Limits, Position, Source, Span};
pub use lexer::{Token, TokenKind, lex};
pub use loader::{LoadedConfig, expand_fragment, load, load_with_globals};
pub use parser::{parse, parse_with_limits};
pub use routing::StaticServer;
pub use static_config::BasicAuth;
pub use static_config::{
    AcmePolicy, ClientAuth, ClientVerification, SessionZone, StaticConfig, StaticFiles,
    StaticListener, TlsCipher, TlsIdentity, TlsPolicy, TlsVersions, compile_static,
};

mod stream;
pub use stream::{StreamServer, StreamTransport};
mod stream_routes;
pub use stream_routes::StreamRoute;
