//! Name lookups for iroh. A proxy in "fake IP" mode answers with addresses that only mean something
//! to itself, but iroh's packets go past it: such an answer is looked up again where the proxy can't
//! change it.

use iroh::dns::{BoxIter, DnsError, DnsResolver, NameserverConfig, Resolver, TxtRecordData};
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::pin::Pin;
use std::time::Duration;

const WAIT: Duration = Duration::from_secs(4);

type Answer<T> = Pin<Box<dyn Future<Output = Result<BoxIter<T>, DnsError>> + Send>>;

#[derive(Debug, Clone)]
struct Names {
    usual: DnsResolver,
    encrypted: DnsResolver,
}

pub fn resolver() -> DnsResolver {
    let servers = [(Ipv4Addr::new(223, 5, 5, 5), "dns.alidns.com"), (Ipv4Addr::new(1, 1, 1, 1), "cloudflare-dns.com")];
    let servers = servers.map(|(ip, name)| NameserverConfig::https(ip.into()).with_tls_server_name(name));
    DnsResolver::custom(Names { usual: DnsResolver::new(), encrypted: DnsResolver::builder().add_nameserver_configs(servers).build() })
}

/// 198.18.0.0/15, which proxies give out.
pub fn fake(ip: &Ipv4Addr) -> bool {
    ip.octets()[0] == 198 && ip.octets()[1] & 0xFE == 18
}

async fn v4(names: &DnsResolver, host: &str) -> Result<Vec<Ipv4Addr>, DnsError> {
    let all = names.lookup_ipv4(host, WAIT).await?;
    Ok(all.filter_map(|a| if let IpAddr::V4(a) = a { Some(a) } else { None }).collect())
}

impl Resolver for Names {
    fn lookup_ipv4(&self, host: String) -> Answer<Ipv4Addr> {
        let me = self.clone();
        Box::pin(async move {
            let found = match v4(&me.usual, &host).await {
                Ok(a) if !a.iter().any(fake) => a,
                _ => v4(&me.encrypted, &host).await?,
            };
            Ok(Box::new(found.into_iter()) as BoxIter<_>)
        })
    }

    fn lookup_ipv6(&self, host: String) -> Answer<Ipv6Addr> {
        let me = self.clone();
        Box::pin(async move {
            let all = me.usual.lookup_ipv6(host, WAIT).await?;
            let all: Vec<_> = all.filter_map(|a| if let IpAddr::V6(a) = a { Some(a) } else { None }).collect();
            Ok(Box::new(all.into_iter()) as BoxIter<_>)
        })
    }

    fn lookup_txt(&self, host: String) -> Answer<TxtRecordData> {
        let me = self.clone();
        Box::pin(async move {
            // (Some routers and proxies answer nothing but addresses.)
            let all: Vec<_> = match me.usual.lookup_txt(host.clone(), WAIT / 2).await {
                Ok(all) => all.collect(),
                Err(e @ DnsError::NxDomain { .. }) => return Err(e),
                Err(_) => me.encrypted.lookup_txt(host, WAIT).await?.collect(),
            };
            Ok(Box::new(all.into_iter()) as BoxIter<_>)
        })
    }

    fn clear_cache(&self) {
        self.usual.clear_cache();
        self.encrypted.clear_cache();
    }

    fn reset(&self) -> Box<dyn Resolver> {
        let me = self.clone();
        me.usual.reset();
        me.encrypted.reset();
        Box::new(me)
    }
}
