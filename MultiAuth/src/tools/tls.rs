use openssl::ssl::{
    Ssl, SslContext, SslContextBuilder, SslFiletype, SslMethod, SslVerifyMode, SslVersion,
};
use openssl::x509::X509;
use std::{fs, io, path::Path, pin::Pin};
use tokio::net::TcpStream;
use tokio_openssl::SslStream;

pub struct Transport {
    context: SslContext,
    certificates: Vec<X509>,
}

impl Transport {
    pub fn load(dir: &Path, id: usize, n: usize) -> io::Result<Self> {
        let mut context = SslContextBuilder::new(SslMethod::tls())?;
        context.set_min_proto_version(Some(SslVersion::TLS1_3))?;
        context.set_ca_file(dir.join("ca.pem"))?;
        // One listener serves clients and peers. Require a verified, pinned
        // certificate for every nonzero ID before admitting the connection.
        context.set_verify(SslVerifyMode::PEER);
        if id != 0 {
            context
                .set_certificate_file(dir.join(format!("server-{id:03}.pem")), SslFiletype::PEM)?;
            context
                .set_private_key_file(dir.join(format!("server-{id:03}.key")), SslFiletype::PEM)?;
            context.check_private_key()?;
        }
        let mut certificates = Vec::with_capacity(n);
        for peer in 1..=n {
            certificates.push(X509::from_pem(&fs::read(
                dir.join(format!("server-{peer:03}.pem")),
            )?)?);
        }
        Ok(Self {
            context: context.build(),
            certificates,
        })
    }

    pub async fn handshake(
        &self,
        stream: TcpStream,
        target: Option<usize>,
    ) -> io::Result<(SslStream<TcpStream>, usize)> {
        let mut ssl = Ssl::new(&self.context)?;
        if let Some(peer) = target {
            let name = format!("server-{peer:03}.example.test");
            ssl.set_hostname(&name)?;
            ssl.param_mut().set_host(&name)?;
        }
        let mut tls = SslStream::new(ssl, stream)?;
        if target.is_some() {
            Pin::new(&mut tls)
                .connect()
                .await
                .map_err(io::Error::other)?;
        } else {
            Pin::new(&mut tls)
                .accept()
                .await
                .map_err(io::Error::other)?;
        }
        let identity = match tls.ssl().peer_certificate() {
            None if target.is_none() => 0,
            Some(cert) => self
                .certificates
                .iter()
                .position(|known| known == &cert)
                .map(|i| i + 1)
                .ok_or_else(|| io::Error::other("unknown peer certificate"))?,
            None => return Err(io::Error::other("missing server certificate")),
        };
        Ok((tls, identity))
    }
}
